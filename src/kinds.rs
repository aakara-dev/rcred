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
            env("username", "WEB_USERNAME"),
            secret("password", "WEB_PASSWORD"),
            plain("url"),
        ],
    },
    Kind {
        id: "api",
        label: "API tokens",
        icon: "⌁",
        rotates: true,
        fields: &[
            plain("username"),
            secret("token", "API_TOKEN"),
            env("url", "API_URL"),
            plain("scopes"),
        ],
    },
    Kind {
        id: "azure-sp",
        label: "Azure SP",
        icon: "◆",
        rotates: true,
        fields: &[
            env("client_id", "ARM_CLIENT_ID"),
            secret("client_secret", "ARM_CLIENT_SECRET"),
            env("tenant_id", "ARM_TENANT_ID"),
            env("subscription_id", "ARM_SUBSCRIPTION_ID"),
        ],
    },
    Kind {
        id: "azure-storage",
        label: "Azure storage",
        icon: "▤",
        rotates: true,
        fields: &[
            env("account", "AZURE_STORAGE_ACCOUNT"),
            secret("access_key", "AZURE_STORAGE_KEY"),
            plain("subscription_id"),
            plain("resource_group"),
        ],
    },
    Kind {
        id: "databricks",
        label: "Databricks",
        icon: "◈",
        rotates: true,
        fields: &[
            // No DATABRICKS_CLIENT_ID: next to a token the databricks CLI
            // refuses to choose between two ways of signing in.
            plain("sp_id"),
            secret("pat", "DATABRICKS_TOKEN"),
            env("host", "DATABRICKS_HOST"),
        ],
    },
    Kind {
        id: "database",
        label: "Databases",
        icon: "▣",
        rotates: true,
        // Variable names depend on the engine, see `env_name`.
        fields: &[
            plain("engine"),
            env("host", "DB_HOST"),
            env("port", "DB_PORT"),
            env("database", "DB_NAME"),
            env("username", "DB_USER"),
            secret("password", "DB_PASSWORD"),
        ],
    },
    Kind {
        id: "service",
        label: "Apps / services",
        icon: "⚙",
        rotates: true,
        fields: &[
            env("username", "SVC_USERNAME"),
            secret("password", "SVC_PASSWORD"),
            plain("domain"),
            plain("used_by"),
            plain("url"),
        ],
    },
    Kind {
        id: "ssh",
        label: "SSH keys",
        icon: "⚿",
        rotates: false,
        fields: &[
            text("private_key"),
            secret("passphrase", "SSH_PASSPHRASE"),
            plain("public_key"),
        ],
    },
    Kind {
        id: "file",
        label: "Files",
        icon: "▭",
        rotates: false,
        fields: &[plain("filename"), plain("encoding"), text("content")],
    },
    Kind {
        id: "note",
        label: "Notes",
        icon: "✎",
        rotates: false,
        fields: &[text("note")],
    },
    Kind {
        id: "custom",
        label: "Other",
        icon: "•",
        rotates: false,
        fields: &[plain("username"), secret("secret", "SECRET")],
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
        self.fields.iter().find(|f| f.name == field)
    }

    /// Name of the main secret field.
    pub fn primary(&self) -> &'static str {
        self.fields
            .iter()
            .find(|f| f.secret)
            .map_or("secret", |f| f.name)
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
            match item.value("engine").unwrap_or("").to_lowercase().as_str() {
                "postgres" | "postgresql" | "pg" => &[
                    ("host", "PGHOST"),
                    ("port", "PGPORT"),
                    ("database", "PGDATABASE"),
                    ("username", "PGUSER"),
                    ("password", "PGPASSWORD"),
                ],
                "mysql" | "mariadb" => &[
                    ("host", "MYSQL_HOST"),
                    ("port", "MYSQL_TCP_PORT"),
                    ("database", "MYSQL_DATABASE"),
                    ("username", "MYSQL_USER"),
                    ("password", "MYSQL_PWD"),
                ],
                _ => &[],
            };
        if let Some((_, v)) = names.iter().find(|(n, _)| *n == f.name) {
            return Some((*v).into());
        }
    }
    get(&item.kind).spec(&f.name)?.env.map(Into::into)
}
