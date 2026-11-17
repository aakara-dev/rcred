#!/usr/bin/env bash
# jq programs are single-quoted on purpose: $vars there are jq variables.
# shellcheck disable=SC2016
# Export an inventory of credential METADATA (names, ids, created/rotated/expiry
# dates) for one Azure subscription, as input for a rotation exercise.
#
# Read-only. Never fetches or writes secret values: every az call projects an
# allow-list of fields with --query, Kubernetes secrets are read with jsonpath
# that selects metadata only, and Databricks APIs used here return no values.
#
# Usage: SUBSCRIPTION_ID=<id> ./export-credential-inventory.sh [--only a,b] [--out DIR]
# Collectors: entra storage acr keyvault cosmos sas postgres other databricks eck activity (+ entra-all, opt-in)
set -euo pipefail

usage() {
  sed -n '4,12p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

SUB="${SUBSCRIPTION_ID:-}"
ONLY=""
OUT_BASE="./out"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --subscription)
      SUB="$2"
      shift 2
      ;;
    --only)
      ONLY="$2"
      shift 2
      ;;
    --out)
      OUT_BASE="$2"
      shift 2
      ;;
    -h | --help) usage 0 ;;
    *)
      echo "unknown argument: $1" >&2
      usage 1
      ;;
  esac
done
[[ -n "$SUB" ]] || {
  echo "SUBSCRIPTION_ID (or --subscription) is required" >&2
  exit 1
}
for bin in az jq; do
  command -v "$bin" >/dev/null || {
    echo "$bin is required" >&2
    exit 1
  }
done

WORK="$(mktemp -d)"
cleanup() {
  # Tokens, kubeconfigs and the isolated az login all live under WORK.
  rm -rf "$WORK"
  unset AZURE_CLIENT_SECRET DBX_TOKEN ARM_TOKEN
}
trap cleanup EXIT

# Log in as the SP in an isolated config dir so the caller's own az login is
# untouched and the session disappears with WORK. az only accepts the secret
# via -p, so it is briefly visible in the local process list.
if [[ -n "${AZURE_CLIENT_ID:-}" && -n "${AZURE_CLIENT_SECRET:-}" && -n "${AZURE_TENANT_ID:-}" ]]; then
  export AZURE_CONFIG_DIR="$WORK/azcfg"
  az login --service-principal -u "$AZURE_CLIENT_ID" -p "$AZURE_CLIENT_SECRET" \
    --tenant "$AZURE_TENANT_ID" --output none
  unset AZURE_CLIENT_SECRET
fi

ACCOUNT_JSON="$(az account show --subscription "$SUB" -o json)"
SUB_ID="$(jq -r .id <<<"$ACCOUNT_JSON")"
TENANT_ID="$(jq -r .tenantId <<<"$ACCOUNT_JSON")"
LOGIN_TYPE="$(jq -r .user.type <<<"$ACCOUNT_JSON")"

OUT="$OUT_BASE/${SUB_ID}-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
ROWS="$WORK/rows.jsonl"
EVENTS="$WORK/activity.json"
ERR="$OUT/errors.log"
: >"$ROWS"
: >"$ERR"
echo '[]' >"$EVENTS"

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
err() {
  printf '%s\t%s\n' "$1" "$2" >>"$ERR"
  log "WARN [$1] $(cut -c1-160 <<<"$2")"
}

# try LABEL cmd... : run cmd, print stdout; on failure log stderr to errors.log
# and return 1 so the caller can skip that resource without aborting the run.
try() {
  local label="$1"
  shift
  local out
  if out="$("$@" 2>"$WORK/stderr")"; then
    printf '%s' "$out"
  else
    err "$label" "$(head -c 400 "$WORK/stderr" | tr '\n\t' '  ')"
    return 1
  fi
}

# Append rows. Input is a JSON array/stream; FILTER must yield objects using
# the keys of the CSV header below (missing keys become empty cells).
emit() { jq -c "$1" >>"$ROWS"; }

wanted() { [[ -z "$ONLY" || ",$ONLY," == *",$1,"* ]]; }

# --- Entra ID: app registrations and service principals --------------------
# Requires Graph Application.Read.All on the runner SP; Azure RBAC Contributor
# does not grant directory reads. The `hint` field is never projected.
ENTRA_CREDS='pw:passwordCredentials[].{keyId:keyId,name:displayName,start:startDateTime,end:endDateTime},
  kc:keyCredentials[].{keyId:keyId,name:displayName,start:startDateTime,end:endDateTime,type:type,usage:usage}'
# Input: array of {id, appId, name, pw, kc, extra?}; $kind is entra-app or entra-sp.
ENTRA_ROWS='
  .[] | . as $o
  | (($o.pw // [])[] | {category:($kind+"-secret"), resource_name:$o.name,
      credential_name:(.name // ""), credential_id:.keyId,
      created:.start, last_rotated:.start, expires:.end, date_source:"api",
      notes:("appId=" + $o.appId + ($o.extra // "")), resource_id:$o.id}),
    (($o.kc // [])[] | {category:($kind+"-cert"), resource_name:$o.name,
      credential_name:(.name // ""), credential_id:.keyId,
      created:.start, last_rotated:.start, expires:.end, date_source:"api",
      notes:("appId=" + $o.appId + " type=" + (.type // "") + " usage=" + (.usage // "") + ($o.extra // "")),
      resource_id:$o.id})'

# Default: only the principals this subscription references. A tenant-wide
# listing does not scale (hundreds of thousands of apps) and is mostly noise.
# Sources: service principals with a role assignment at or below the
# subscription (including inherited from management groups), and object ids
# in Key Vault access policies. Not seen: apps that reach resources only via
# keys/SAS, Databricks workspace-local SPs, and apps that only call Graph.
collect_entra() {
  local refs="$WORK/entra-refs.jsonl" via="$WORK/entra-via.json" sps="$WORK/entra-sps.jsonl"
  local resolved="$WORK/entra-resolved.json" body="$WORK/entra-ids.json"
  local json vaults name rg n i oid appid extra
  : >"$refs"
  : >"$sps"

  if json="$(try entra-rbac az role assignment list --all --include-inherited --subscription "$SUB" -o json \
    --query "[?principalType=='ServicePrincipal'].{oid:principalId,role:roleDefinitionName,scope:scope}")"; then
    jq -c '.[] | {oid, via:("rbac:" + (.role // "?") + "@"
      + ((.scope // "") | sub("^/subscriptions/[^/]+"; "") | if . == "" then "/" else . end))}' <<<"$json" >>"$refs"
  fi

  # Access policies are ignored on RBAC-mode vaults, so only legacy vaults count.
  if vaults="$(try entra-kv az keyvault list --subscription "$SUB" -o json \
    --query "[?type=='Microsoft.KeyVault/vaults'].{name:name,rg:resourceGroup}")"; then
    while IFS=$'\t' read -r -u 3 name rg; do
      json="$(try "entra-kv-policy:$name" az keyvault show -n "$name" -g "$rg" --subscription "$SUB" -o json \
        --query '{rbac:properties.enableRbacAuthorization,oids:properties.accessPolicies[].objectId}')" || continue
      jq -c --arg v "$name" 'select(.rbac != true) | (.oids // [])[] | {oid:., via:("kv-policy:" + $v)}' \
        <<<"$json" >>"$refs"
    done 3< <(jq -r '.[] | [.name, .rg] | @tsv' <<<"$vaults")
  fi

  # oid -> short "why it is in scope" string, capped so notes stay readable.
  jq -s 'group_by(.oid) | map({key:.[0].oid, value:(map(.via) | unique
    | (.[:5] | join("; ")) + (if length > 5 then " (+\(length - 5) more)" else "" end))}) | from_entries' \
    "$refs" >"$via"
  n="$(jq length "$via")"
  log "entra: $n principal ids referenced by this subscription"
  [[ "$n" -gt 0 ]] || return 0

  # Resolve in batches of 1000 (getByIds limit). Users and groups from access
  # policies are dropped by the type filter; deleted principals do not resolve.
  local sp_q="{id:id,appId:appId,name:displayName,owner:appOwnerOrganizationId,type:servicePrincipalType,$ENTRA_CREDS}"
  for ((i = 0; i < n; i += 1000)); do
    jq --argjson i "$i" '{ids:(keys | .[$i:$i + 1000]), types:["servicePrincipal"]}' "$via" >"$body"
    if json="$(try "entra-getbyids:$i" az rest --method post \
      --url https://graph.microsoft.com/v1.0/directoryObjects/getByIds \
      --headers Content-Type=application/json --body "@$body" -o json --query "value[].$sp_q")"; then
      jq -c '.[]' <<<"$json" >>"$sps"
    else
      # Fallback, one call per id. Non-SP ids fail by design, so not logged per id.
      while read -r oid; do
        az ad sp show --id "$oid" -o json --query "$sp_q" 2>/dev/null >>"$sps" || true
      done < <(jq -r '.ids[]' "$body")
    fi
  done

  # Managed identity credentials are rotated by Azure; nothing to do there.
  jq -s --slurpfile v "$via" --arg t "$TENANT_ID" '
    unique_by(.id) | map(select(.type != "ManagedIdentity")
      | .extra = (" via=" + ($v[0][.id] // "?")
          + (if .owner != $t then " appOwnerTenant=" + (.owner // "unknown")
               + " (app registration is in another tenant; only SP-level credentials are ours)"
             else "" end)))' "$sps" >"$resolved"
  log "entra: $(jq -s 'unique_by(.id) | length' "$sps") service principals resolved," \
    "$(jq length "$resolved") after excluding managed identities"
  jq -c --arg kind entra-sp "$ENTRA_ROWS" "$resolved" >>"$ROWS"

  # Secrets usually live on the app registration, which exists only in the owning tenant.
  while IFS=$'\t' read -r -u 3 appid extra; do
    json="$(try "entra-app:$appid" az ad app show --id "$appid" -o json \
      --query "{id:id,appId:appId,name:displayName,$ENTRA_CREDS}")" || continue
    jq -c --arg x "$extra" '.extra = $x | [.]' <<<"$json" | jq -c --arg kind entra-app "$ENTRA_ROWS" >>"$ROWS"
  done 3< <(jq -r --arg t "$TENANT_ID" '.[] | select(.owner == $t) | [.appId, .extra] | @tsv' "$resolved")
}

# Opt-in (--only entra-all): every app registration in the tenant, plus SPs
# owned by this tenant. Slow on large tenants; does not depend on SUBSCRIPTION_ID.
collect_entra_all() {
  local fields="{id:id,appId:appId,name:displayName,$ENTRA_CREDS}" apps sps
  if apps="$(try entra-apps az ad app list --all --query "[].$fields" -o json)"; then
    jq --arg kind entra-app "$ENTRA_ROWS" -c <<<"$apps" >>"$ROWS"
  fi
  # Only SPs owned by this tenant; first-party Microsoft SPs are not ours to rotate.
  if sps="$(try entra-sps az ad sp list --all \
    --query "[?appOwnerOrganizationId=='$TENANT_ID'].$fields" -o json)"; then
    jq --arg kind entra-sp "$ENTRA_ROWS" -c <<<"$sps" >>"$ROWS"
  fi
}

# --- Storage account keys ---------------------------------------------------
# keyCreationTime is updated on regenerate, so it is also the last rotation.
# `keys list` is never called: no key values are fetched.
collect_storage() {
  local json
  json="$(try storage az storage account list --subscription "$SUB" -o json --query \
    '[].{id:id,name:name,rg:resourceGroup,k1:keyCreationTime.key1,k2:keyCreationTime.key2,
         days:keyPolicy.keyExpirationPeriodInDays,shared:allowSharedKeyAccess,
         sas:sasPolicy.sasExpirationPeriod}')" || return 0
  emit '
    def epoch: sub("\\.[0-9]+"; "") | sub("\\+00:00$"; "Z") | fromdateiso8601;
    .[] | . as $s
    | ({k:"key1", t:$s.k1}, {k:"key2", t:$s.k2})
    | {category:"storage-account-key", resource_group:$s.rg, resource_name:$s.name,
       credential_name:.k, created:(.t // ""), last_rotated:(.t // ""),
       expires:(if .t and $s.days then ((try ((.t | epoch) + $s.days * 86400 | todate) catch "")) else "" end),
       date_source:(if .t then "api" else "none" end),
       notes:("allowSharedKeyAccess=" + (if $s.shared == null then "true(default)" else ($s.shared | tostring) end)
              + (if $s.days then " keyPolicyDays=" + ($s.days|tostring) else " no key expiry policy" end)
              + (if $s.sas then " sasExpirationPeriod=" + $s.sas else "" end)),
       resource_id:$s.id}' <<<"$json"
}

# --- Container registries ----------------------------------------------------
collect_acr() {
  local regs id name rg toks
  regs="$(try acr az acr list --subscription "$SUB" -o json \
    --query '[].{id:id,name:name,rg:resourceGroup,admin:adminUserEnabled,sku:sku.name}')" || return 0
  emit '.[] | select(.admin == true)
    | {category:"acr-admin-user", resource_group:.rg, resource_name:.name,
       credential_name:"admin password + password2", date_source:"none",
       notes:("sku=" + .sku + " admin user enabled"), resource_id:.id}' <<<"$regs"

  while IFS=$'\t' read -r -u 3 id name rg; do
    toks="$(try "acr-tokens:$name" az acr token list -r "$name" -g "$rg" --subscription "$SUB" -o json \
      --query '[].{id:id,name:name,status:status,created:creationDate,
                   pw:credentials.passwords[].{name:name,created:creationTime,expiry:expiry}}')" || continue
    jq -c --arg reg "$name" --arg rg "$rg" '
      .[] | . as $t
      | if (($t.pw // []) | length) == 0 then
          {category:"acr-token", resource_group:$rg, resource_name:$reg, credential_name:$t.name,
           created:($t.created // ""), date_source:"api",
           notes:("status=" + ($t.status // "") + " no passwords generated"), resource_id:$t.id}
        else ($t.pw[] |
          {category:"acr-token-password", resource_group:$rg, resource_name:$reg,
           credential_name:($t.name + "/" + .name), created:(.created // ""),
           last_rotated:(.created // ""), expires:(.expiry // ""), date_source:"api",
           notes:("status=" + ($t.status // "")), resource_id:$t.id})
        end' <<<"$toks" >>"$ROWS"
  done 3< <(jq -r '.[] | [.id, .name, .rg] | @tsv' <<<"$regs")
}

# --- Key Vault (data plane) -----------------------------------------------------
# Needs Key Vault Reader/Secrets User (RBAC vaults) or a list access policy, and
# network reach if the vault firewall is on. `created` of the current version is
# the last value change; `updated` can be an attribute-only change.
collect_keyvault() {
  local vaults id name rg json
  vaults="$(try keyvault az keyvault list --subscription "$SUB" -o json \
    --query "[?type=='Microsoft.KeyVault/vaults'].{id:id,name:name,rg:resourceGroup}")" || return 0

  while IFS=$'\t' read -r -u 3 id name rg; do
    local common='{resource_group:$rg, resource_name:$v, created:(.created // ""),
      last_rotated:(.created // ""), expires:(.expires // ""), date_source:"api"}'
    if json="$(try "kv-secrets:$name" az keyvault secret list --vault-name "$name" -o json \
      --query '[].{id:id,name:name,created:attributes.created,updated:attributes.updated,
                     expires:attributes.expires,enabled:attributes.enabled,ct:contentType}')"; then
      jq -c --arg v "$name" --arg rg "$rg" --arg vid "$id" ".[] | $common + {category:\"keyvault-secret\",
        credential_name:.name, credential_id:.id, resource_id:\$vid,
        notes:(\"updated=\" + (.updated // \"\") + \" enabled=\" + (.enabled|tostring)
               + (if .ct then \" contentType=\" + .ct else \"\" end))}" <<<"$json" >>"$ROWS"
    fi
    if json="$(try "kv-keys:$name" az keyvault key list --vault-name "$name" -o json \
      --query '[].{id:kid,name:name,created:attributes.created,updated:attributes.updated,
                     expires:attributes.expires,enabled:attributes.enabled}')"; then
      jq -c --arg v "$name" --arg rg "$rg" --arg vid "$id" ".[] | $common + {category:\"keyvault-key\",
        credential_name:.name, credential_id:.id, resource_id:\$vid,
        notes:(\"updated=\" + (.updated // \"\") + \" enabled=\" + (.enabled|tostring))}" <<<"$json" >>"$ROWS"
    fi
    if json="$(try "kv-certs:$name" az keyvault certificate list --vault-name "$name" -o json \
      --query '[].{id:id,name:name,created:attributes.created,updated:attributes.updated,
                     expires:attributes.expires,enabled:attributes.enabled}')"; then
      jq -c --arg v "$name" --arg rg "$rg" --arg vid "$id" ".[] | $common + {category:\"keyvault-certificate\",
        credential_name:.name, credential_id:.id, resource_id:\$vid,
        notes:(\"updated=\" + (.updated // \"\") + \" enabled=\" + (.enabled|tostring))}" <<<"$json" >>"$ROWS"
    fi
  done 3< <(jq -r '.[] | [.id, .name, .rg] | @tsv' <<<"$vaults")
}

# --- Cosmos DB account keys -------------------------------------------------
collect_cosmos() {
  local json
  json="$(try cosmos az cosmosdb list --subscription "$SUB" -o json \
    --query '[].{id:id,name:name,rg:resourceGroup,km:keysMetadata,local:disableLocalAuth}')" || return 0
  emit '.[] | . as $c | ($c.km // {} | to_entries[])
    | {category:"cosmosdb-key", resource_group:$c.rg, resource_name:$c.name,
       credential_name:.key, created:(.value.generationTime // ""),
       last_rotated:(.value.generationTime // ""),
       date_source:(if .value.generationTime then "api" else "none" end),
       notes:("disableLocalAuth=" + ($c.local | tostring)), resource_id:$c.id}' <<<"$json"
}

# --- Service Bus / Event Hubs namespace SAS rules ---------------------------------
# No timestamps in the API; the activity-log pass may fill last_rotated.
# Entity-level rules (queues, topics, event hubs) are not enumerated.
collect_sas() {
  local svc cat nss id name rg rules
  for svc in servicebus eventhubs; do
    cat="${svc}-sas-rule"
    nss="$(try "$svc" az "$svc" namespace list --subscription "$SUB" -o json \
      --query '[].{id:id,name:name,rg:resourceGroup,local:disableLocalAuth}')" || continue
    while IFS=$'\t' read -r -u 3 id name rg local_auth; do
      rules="$(try "$svc-rules:$name" az "$svc" namespace authorization-rule list \
        -g "$rg" --namespace-name "$name" --subscription "$SUB" -o json \
        --query '[].{id:id,name:name,rights:rights}')" || continue
      jq -c --arg cat "$cat" --arg ns "$name" --arg rg "$rg" --arg la "$local_auth" '.[]
        | {category:$cat, resource_group:$rg, resource_name:$ns, credential_name:.name,
           credential_id:.id, date_source:"none",
           notes:("rights=" + (.rights | join("|")) + " disableLocalAuth=" + $la
                  + " (entity-level rules not listed)"),
           resource_id:.id}' <<<"$rules" >>"$ROWS"
    done 3< <(jq -r '.[] | [.id, .name, .rg, (.local|tostring)] | @tsv' <<<"$nss")
  done
}

# --- PostgreSQL flexible servers (ARM metadata only, no DB connection) ------------
collect_postgres() {
  local json id name rg admins
  json="$(try postgres az postgres flexible-server list --subscription "$SUB" -o json \
    --query '[].{id:id,name:name,rg:resourceGroup,admin:administratorLogin,
                 pw:authConfig.passwordAuth,aad:authConfig.activeDirectoryAuth,ver:version}')" || return 0
  emit '.[] | {category:"postgres-admin-password", resource_group:.rg, resource_name:.name,
       credential_name:(.admin // "(none)"), date_source:"none",
       notes:("passwordAuth=" + (.pw // "") + " entraAuth=" + (.aad // "") + " version=" + (.ver // "")
              + " | flexibleServers/write events do not isolate password changes; db roles not inspected"),
       resource_id:.id}' <<<"$json"

  while IFS=$'\t' read -r -u 3 id name rg; do
    admins="$(try "postgres-entra-admins:$name" az postgres flexible-server microsoft-entra-admin list \
      -g "$rg" -s "$name" --subscription "$SUB" -o json \
      --query '[].{name:principalName,type:principalType,oid:objectId}')" || continue
    jq -c --arg s "$name" --arg rg "$rg" --arg sid "$id" '.[]
      | {category:"postgres-entra-admin", resource_group:$rg, resource_name:$s,
         credential_name:.name, credential_id:.oid, date_source:"n/a",
         notes:("principalType=" + (.type // "") + " (no password; rotate the principal itself)"),
         resource_id:$sid}' <<<"$admins" >>"$ROWS"
  done 3< <(jq -r '.[] | select(.aad == "Enabled") | [.id, .name, .rg] | @tsv' <<<"$json")
}

# --- Resources whose keys/passwords carry no timestamp in the API -------------------
# Listed so nothing is forgotten; VMs are included only when the name or tags
# suggest Elasticsearch, since self-hosted Elastic on VMs is invisible to ARM.
collect_other() {
  local json
  json="$(try other az resource list --subscription "$SUB" -o json \
    --query '[].{id:id,name:name,rg:resourceGroup,type:type,tags:tags}')" || return 0
  emit '
    {
      "microsoft.cache/redis": "access keys",
      "microsoft.cache/redisenterprise": "access keys",
      "microsoft.cognitiveservices/accounts": "key1/key2",
      "microsoft.search/searchservices": "admin + query keys",
      "microsoft.sql/servers": "SQL admin password",
      "microsoft.dbformysql/flexibleservers": "admin password",
      "microsoft.appconfiguration/configurationstores": "access keys",
      "microsoft.operationalinsights/workspaces": "shared keys",
      "microsoft.signalrservice/signalr": "access keys",
      "microsoft.signalrservice/webpubsub": "access keys",
      "microsoft.devices/iothubs": "shared access policies",
      "microsoft.relay/namespaces": "SAS rules",
      "microsoft.notificationhubs/namespaces": "SAS rules",
      "microsoft.batch/batchaccounts": "account keys",
      "microsoft.maps/accounts": "keys",
      "microsoft.communication/communicationservices": "access keys",
      "microsoft.eventgrid/topics": "access keys",
      "microsoft.eventgrid/domains": "access keys"
    } as $types
    | .[] | (.type | ascii_downcase) as $t
    | if $types[$t] then
        {category:("other:" + .type), resource_group:.rg, resource_name:.name,
         credential_name:$types[$t], date_source:"none", notes:"", resource_id:.id}
      elif $t == "microsoft.compute/virtualmachines"
           and ((.name + " " + (.tags // {} | tostring)) | test("elastic|kibana|logstash|opensearch"; "i")) then
        {category:"elastic-vm", resource_group:.rg, resource_name:.name,
         credential_name:"elastic built-in users / API keys", date_source:"none",
         notes:"manual: check Elasticsearch keystore, built-in users and _security/api_key on the VM",
         resource_id:.id}
      else empty end' <<<"$json"
}

# --- Databricks: PATs (all users) and secret scope entries ----------------------
# Needs workspace admin. An SP that holds Contributor on the workspace resource
# but was never added to it authenticates via the management-token headers.
DBX_RESOURCE="2ff814a6-3304-4ab8-85cb-cd0e6f879c1d" # AzureDatabricks first-party app id

dbx_get() { # host path -> JSON on stdout; tokens go through curl -K stdin, never argv
  local host="$1" path="$2" wsid="$3"
  {
    printf 'header = "Authorization: Bearer %s"\n' "$DBX_TOKEN"
    if [[ "$LOGIN_TYPE" == "servicePrincipal" ]]; then
      printf 'header = "X-Databricks-Azure-SP-Management-Token: %s"\n' "$ARM_TOKEN"
      printf 'header = "X-Databricks-Azure-Workspace-Resource-Id: %s"\n' "$wsid"
    fi
  } | curl -sS --fail-with-body --max-time 60 -K - "https://${host}${path}"
}

collect_databricks() {
  command -v curl >/dev/null || {
    err databricks "curl not installed; skipped"
    return 0
  }
  local ws id name rg host json scope backend
  ws="$(try databricks az resource list --subscription "$SUB" -o json \
    --resource-type Microsoft.Databricks/workspaces --query '[].{id:id,name:name,rg:resourceGroup}')" || return 0
  [[ "$(jq length <<<"$ws")" -gt 0 ]] || return 0

  DBX_TOKEN="$(try databricks-token az account get-access-token --resource "$DBX_RESOURCE" \
    --query accessToken -o tsv)" || return 0
  ARM_TOKEN="$(try arm-token az account get-access-token --resource https://management.core.windows.net/ \
    --query accessToken -o tsv)" || return 0

  while IFS=$'\t' read -r -u 3 id name rg; do
    host="$(try "databricks-url:$name" az resource show --ids "$id" \
      --query properties.workspaceUrl -o tsv)" || continue

    if json="$(try "databricks-pats:$name" dbx_get "$host" /api/2.0/token-management/tokens "$id")"; then
      jq -c --arg ws "$name" --arg rg "$rg" --arg wid "$id" '(.token_infos // [])[]
        | {category:"databricks-pat", resource_group:$rg, resource_name:$ws,
           credential_name:(.comment // ""), credential_id:.token_id,
           created:(.creation_time / 1000 | floor | todate),
           last_rotated:(.creation_time / 1000 | floor | todate),
           expires:(if (.expiry_time // -1) <= 0 then "never" else (.expiry_time / 1000 | floor | todate) end),
           date_source:"api", notes:("owner=" + (.created_by_username // (.owner_id|tostring))),
           resource_id:$wid}' <<<"$json" >>"$ROWS"
    fi

    json="$(try "databricks-scopes:$name" dbx_get "$host" /api/2.0/secrets/scopes/list "$id")" || continue
    while IFS=$'\t' read -r -u 4 scope backend; do
      local enc secrets
      enc="$(jq -rn --arg s "$scope" '$s|@uri')"
      secrets="$(try "databricks-secrets:$name/$scope" dbx_get "$host" "/api/2.0/secrets/list?scope=$enc" "$id")" || continue
      jq -c --arg ws "$name" --arg rg "$rg" --arg wid "$id" --arg sc "$scope" --arg be "$backend" '(.secrets // [])[]
        | {category:"databricks-secret", resource_group:$rg, resource_name:$ws,
           credential_name:($sc + "/" + .key),
           created:"", last_rotated:(if .last_updated_timestamp then (.last_updated_timestamp / 1000 | floor | todate) else "" end),
           date_source:"api", notes:("backend=" + $be), resource_id:$wid}' <<<"$secrets" >>"$ROWS"
    done 4< <(jq -r '(.scopes // [])[] | [.name, (.backend_type // "")] | @tsv' <<<"$json")
  done 3< <(jq -r '.[] | [.id, .name, .rg] | @tsv' <<<"$ws")
}

# --- Elastic on AKS (ECK or Helm) ------------------------------------------------
# jsonpath selects metadata only, so secret data never leaves kubectl. For TLS
# secrets only the public tls.crt is read, to get the expiry date.
ELASTIC_RE='elastic|kibana|logstash|beat|-es-|-kb-|opensearch'

collect_eck() {
  command -v kubectl >/dev/null || {
    err eck "kubectl not installed; skipped"
    return 0
  }
  local clusters id name rg aad nolocal kc listing
  clusters="$(try aks az aks list --subscription "$SUB" -o json \
    --query '[].{id:id,name:name,rg:resourceGroup,aad:aadProfile!=null,nolocal:disableLocalAccounts}')" || return 0

  while IFS=$'\t' read -r -u 3 id name rg aad nolocal; do
    kc="$WORK/kubeconfig-$name"
    try "aks-creds:$name" az aks get-credentials -g "$rg" -n "$name" --subscription "$SUB" \
      --file "$kc" --overwrite-existing >/dev/null || continue
    if [[ "$aad" == "true" ]]; then
      if command -v kubelogin >/dev/null; then
        kubelogin convert-kubeconfig -l azurecli --kubeconfig "$kc" 2>>"$ERR" || true
      elif [[ "$nolocal" != "true" ]]; then
        # Contributor holds listClusterAdminCredential; used only for reads.
        try "aks-admin-creds:$name" az aks get-credentials -g "$rg" -n "$name" --subscription "$SUB" \
          --admin --file "$kc" --overwrite-existing >/dev/null || continue
      else
        err "eck:$name" "Entra-only cluster and kubelogin not installed; skipped"
        continue
      fi
    fi

    listing="$(try "eck-secrets:$name" kubectl --kubeconfig "$kc" --request-timeout=30s get secrets -A \
      -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.type}{"\t"}{.metadata.creationTimestamp}{"\t"}{.metadata.labels.common\.k8s\.elastic\.co/type}{"\n"}{end}')" || continue

    while IFS=$'\t' read -r -u 4 ns sname stype created eslabel; do
      [[ "$stype" == "helm.sh/release.v1" || "$stype" == "kubernetes.io/service-account-token" ]] && continue
      [[ -n "$eslabel" ]] || grep -Eqi "$ELASTIC_RE" <<<"$sname" || continue
      local cat="elastic-k8s-secret" expires="" note="creationTimestamp; in-place edits are not reflected"
      if [[ "$stype" == "kubernetes.io/tls" || "$sname" == *-certs-public ]]; then
        cat="elastic-k8s-tls-cert"
        expires="$(kubectl --kubeconfig "$kc" --request-timeout=30s get secret -n "$ns" "$sname" \
          -o jsonpath='{.data.tls\.crt}' 2>/dev/null | base64 -d 2>/dev/null |
          openssl x509 -noout -enddate 2>/dev/null | sed 's/^notAfter=//')" || expires=""
        note="expires is the public certificate notAfter"
      fi
      jq -cn --arg c "$cat" --arg rg "$rg" --arg r "$name/$ns" --arg n "$sname" --arg t "$created" \
        --arg e "$expires" --arg note "$note type=$stype${eslabel:+ eck=$eslabel}" --arg rid "$id" \
        '{category:$c, resource_group:$rg, resource_name:$r, credential_name:$n, created:$t,
          last_rotated:$t, expires:$e, date_source:"api", notes:$note, resource_id:$rid}' >>"$ROWS"
    done 4<<<"$listing"
  done 3< <(jq -r '.[] | [.id, .name, .rg, (.aad|tostring), (.nolocal|tostring)] | @tsv' <<<"$clusters")
}

# --- Activity log: key regenerations in the last 90 days (retention limit) --------
collect_activity() {
  local json
  json="$(try activity az monitor activity-log list --subscription "$SUB" --offset 90d \
    --max-events 200000 --status Succeeded -o json \
    --query "[?contains(operationName.value, 'egenerate')].{op:operationName.value,rid:resourceId,ts:eventTimestamp,caller:caller}")" || return 0
  printf '%s' "$json" >"$EVENTS"
  emit '.[] | {category:"activity-log-regenerate", resource_name:(.rid | split("/") | last),
     credential_name:.op, last_rotated:.ts, date_source:"activity-log",
     notes:("by " + (.caller // "")), resource_id:.rid}' <<<"$json"
}

for c in entra entra-all storage acr keyvault cosmos sas postgres other databricks eck activity; do
  # entra-all walks the whole tenant; run it only when named explicitly.
  if [[ "$c" == entra-all && ",$ONLY," != *",entra-all,"* ]]; then
    continue
  fi
  if wanted "$c"; then
    log "collecting $c"
    "collect_${c//-/_}" || err "$c" "collector failed unexpectedly"
  fi
done

# --- Merge activity-log dates into rows that have none, then write CSVs ----------
MERGED="$WORK/merged.json"
jq -s --slurpfile ev "$EVENTS" '
  ($ev[0] | group_by(.rid | ascii_downcase)
   | map({key:(.[0].rid | ascii_downcase), value:(max_by(.ts))}) | from_entries) as $last
  | map(
      if .date_source == "none" then
        ($last[(.resource_id // "") | ascii_downcase]) as $e
        | if $e then .last_rotated = $e.ts | .date_source = "activity-log"
                     | .notes = ((.notes // "") + " | regenerated by " + ($e.caller // ""))
          else .notes = ((.notes // "") + " | rotate anyway; no timestamp exposed") end
      else . end)' "$ROWS" >"$MERGED"

COLS='["category","resource_group","resource_name","credential_name","credential_id","created","last_rotated","expires","date_source","notes","resource_id"]'
to_csv() { jq -r --argjson cols "$COLS" '$cols, (.[] | [$cols[] as $k | (.[$k] // "" | tostring)]) | @csv'; }

to_csv <"$MERGED" >"$OUT/all.csv"
while read -r cat; do
  jq --arg c "$cat" 'map(select(.category == $c))' "$MERGED" | to_csv >"$OUT/$(tr ':/' '__' <<<"$cat").csv"
done < <(jq -r 'map(.category) | unique[]' "$MERGED")

log "summary (rows per category):"
jq -r 'group_by(.category)[] | "  \(.[0].category): \(length)"' "$MERGED" >&2
log "output: $OUT  (errors: $(wc -l <"$ERR" | tr -d ' ') lines in errors.log)"
