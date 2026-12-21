//! Templates for the kinds of credential rcred knows about.

use crate::vault::{Field, Item, Secret};

pub struct FieldSpec {
    pub name: &'static str,
    pub secret: bool,
    /// Variable set by `rcred run`.
    pub env: Option<&'static str>,
    pub multiline: bool,
}

pub struct Kind {
    pub id: &'static str,
    pub label: &'static str,
    pub icon: &'static str,
    pub fields: &'static [FieldSpec],
    /// Should have an expiry date; `audit` reports items without one.
    pub rotates: bool,
}

const fn plain(name: &'static str) -> FieldSpec {
    FieldSpec {
        name,
        secret: false,
        env: None,
        multiline: false,
    }
}
const fn env(name: &'static str, var: &'static str) -> FieldSpec {
    FieldSpec {
        name,
        secret: false,
        env: Some(var),
        multiline: false,
    }
}
const fn secret(name: &'static str, var: &'static str) -> FieldSpec {
    FieldSpec {
        name,
        secret: true,
        env: Some(var),
        multiline: false,
    }
}
const fn text(name: &'static str) -> FieldSpec {
    FieldSpec {
        name,
        secret: true,
        env: None,
        multiline: true,
    }
}

pub const KINDS: &[Kind] = &[
    Kind {
        id: "web",
        label: "Web",
        icon: "◍",
        rotates: false,
        fields: &[
            env("USERNAME", "WEB_USERNAME"),
            secret("PASSWORD", "WEB_PASSWORD"),
            plain("URL"),
        ],
    },
    Kind {
        id: "api",
        label: "API tokens",
        icon: "⌁",
        rotates: true,
        fields: &[
            plain("USERNAME"),
            secret("TOKEN", "API_TOKEN"),
            env("URL", "API_URL"),
            plain("SCOPES"),
        ],
    },
    Kind {
        id: "azure-sp",
        label: "Azure SP",
        icon: "◆",
        rotates: true,
        fields: &[
            env("CLIENT_ID", "ARM_CLIENT_ID"),
            secret("CLIENT_SECRET", "ARM_CLIENT_SECRET"),
            env("TENANT_ID", "ARM_TENANT_ID"),
            env("SUBSCRIPTION_ID", "ARM_SUBSCRIPTION_ID"),
        ],
    },
    Kind {
        id: "azure-storage",
        label: "Azure storage",
        icon: "▤",
        rotates: true,
        fields: &[
            env("ACCOUNT", "AZURE_STORAGE_ACCOUNT"),
            secret("ACCESS_KEY", "AZURE_STORAGE_KEY"),
            secret("SAS_TOKEN", "AZURE_STORAGE_SAS_TOKEN"),
            plain("SUBSCRIPTION_ID"),
            plain("RESOURCE_GROUP"),
        ],
    },
    Kind {
        id: "databricks",
        label: "Databricks",
        icon: "◈",
        rotates: true,
        fields: &[
            // The service principal's application id. It sets no
            // DATABRICKS_CLIENT_ID: next to a token the databricks CLI
            // refuses to choose between two ways of signing in.
            plain("CLIENT_ID"),
            secret("TOKEN", "DATABRICKS_TOKEN"),
            env("HOST", "DATABRICKS_HOST"),
        ],
    },
    Kind {
        id: "database",
        label: "Databases",
        icon: "▣",
        rotates: true,
        // Variable names depend on the engine, see `env_name`.
        fields: &[
            plain("ENGINE"),
            env("HOST", "DB_HOST"),
            env("PORT", "DB_PORT"),
            env("DATABASE", "DB_NAME"),
            env("USERNAME", "DB_USER"),
            secret("PASSWORD", "DB_PASSWORD"),
        ],
    },
    Kind {
        id: "service",
        label: "Apps / services",
        icon: "⚙",
        rotates: true,
        fields: &[
            env("USERNAME", "SVC_USERNAME"),
            secret("PASSWORD", "SVC_PASSWORD"),
            plain("DOMAIN"),
            plain("USED_BY"),
            plain("URL"),
        ],
    },
    Kind {
        id: "ssh",
        label: "SSH keys",
        icon: "⚿",
        rotates: false,
        fields: &[
            text("PRIVATE_KEY"),
            secret("PASSPHRASE", "SSH_PASSPHRASE"),
            plain("PUBLIC_KEY"),
        ],
    },
    Kind {
        id: "file",
        label: "Files",
        icon: "▭",
        rotates: false,
        fields: &[plain("FILENAME"), plain("ENCODING"), text("CONTENT")],
    },
    Kind {
        id: "note",
        label: "Secure notes",
        icon: "✎",
        rotates: false,
        fields: &[text("NOTE")],
    },
    Kind {
        id: "custom",
        label: "Other",
        icon: "•",
        rotates: false,
        fields: &[plain("USERNAME"), secret("SECRET", "SECRET")],
    },
];

/// The kind with this id; unknown ids (from a newer rcred) act as "custom".
pub fn get(id: &str) -> &'static Kind {
    find(id).unwrap_or(&KINDS[KINDS.len() - 1])
}

pub fn find(id: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.id == id)
}

pub fn ids() -> Vec<&'static str> {
    KINDS.iter().map(|k| k.id).collect()
}

impl Kind {
    pub fn spec(&self, field: &str) -> Option<&'static FieldSpec> {
        self.fields
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(field))
    }

    /// Name of the main secret field.
    pub fn primary(&self) -> &'static str {
        self.fields
            .iter()
            .find(|f| f.secret)
            .map_or("SECRET", |f| f.name)
    }

    pub fn blank(&self) -> Item {
        Item {
            kind: self.id.into(),
            fields: self
                .fields
                .iter()
                .map(|f| Field {
                    name: f.name.into(),
                    value: Secret::default(),
                    secret: f.secret,
                    env: None,
                })
                .collect(),
            ..Default::default()
        }
    }
}

/// Gives fields the kind knows their current spelling (older items have
/// lower-case names, and renamed ones such as a Databricks `pat`).
pub fn normalize(item: &mut Item) {
    let kind = get(&item.kind);
    let renamed: &[(&str, &str)] = match kind.id {
        "databricks" => &[("pat", "TOKEN"), ("sp_id", "CLIENT_ID")],
        "azure-storage" => &[("subscription", "SUBSCRIPTION_ID")],
        _ => &[],
    };
    let canon = |name: &str| {
        let name = renamed
            .iter()
            .find(|(old, _)| old.eq_ignore_ascii_case(name))
            .map_or(name, |(_, new)| new);
        kind.spec(name).map(|s| s.name)
    };
    for f in &mut item.fields {
        if let Some(c) = canon(&f.name) {
            f.name = c.into();
        }
    }
    for o in &mut item.history {
        if let Some(c) = canon(&o.field) {
            o.field = c.into();
        }
    }
}

/// Holds a file or key rather than something to paste.
pub fn is_file(item: &Item) -> bool {
    item.kind == "file" || item.kind == "ssh"
}

/// The variable `rcred run` sets for a field, if any.
pub fn env_name(item: &Item, f: &Field) -> Option<String> {
    if let Some(e) = &f.env {
        return Some(e.clone()).filter(|e| !e.is_empty());
    }
    if item.kind == "database" {
        let names: &[(&str, &str)] =
            match item.value("ENGINE").unwrap_or("").to_lowercase().as_str() {
                "postgres" | "postgresql" | "pg" => &[
                    ("HOST", "PGHOST"),
                    ("PORT", "PGPORT"),
                    ("DATABASE", "PGDATABASE"),
                    ("USERNAME", "PGUSER"),
                    ("PASSWORD", "PGPASSWORD"),
                ],
                "mysql" | "mariadb" => &[
                    ("HOST", "MYSQL_HOST"),
                    ("PORT", "MYSQL_TCP_PORT"),
                    ("DATABASE", "MYSQL_DATABASE"),
                    ("USERNAME", "MYSQL_USER"),
                    ("PASSWORD", "MYSQL_PWD"),
                ],
                _ => &[],
            };
        if let Some((_, v)) = names.iter().find(|(n, _)| n.eq_ignore_ascii_case(&f.name)) {
            return Some((*v).into());
        }
    }
    get(&item.kind).spec(&f.name)?.env.map(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_field_names_take_the_current_spelling() {
        let mut i = Item {
            kind: "databricks".into(),
            ..Default::default()
        };
        i.set("pat", Secret::new("a"), true, 0);
        i.set("pat", Secret::new("b"), true, 1);
        i.set("host", Secret::new("h"), false, 0);
        i.set("workspace", Secret::new("w"), false, 0);
        normalize(&mut i);
        let names: Vec<_> = i.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["TOKEN", "HOST", "workspace"]);
        assert_eq!(i.history[0].field, "TOKEN");
        assert_eq!(i.primary().unwrap().value.expose(), "b");
        assert_eq!(
            env_name(&i, i.field("token").unwrap()).as_deref(),
            Some("DATABRICKS_TOKEN")
        );
    }
}
