mod clipboard;
mod commands;
mod config;
mod date;
mod env_run;
mod generate;
mod health;
mod import_csv;
mod import_yaml;
mod keychain;
mod kinds;
mod search;
mod tui;
mod vault;

use std::path::PathBuf;

use clap::{Args, CommandFactory, Parser, Subcommand};

/// Test-only switches; always off in release builds.
pub fn test_hook(name: &str) -> Option<std::ffi::OsString> {
    if cfg!(debug_assertions) {
        std::env::var_os(name)
    } else {
        None
    }
}

/// Keyboard-driven local credential manager. No command opens the TUI.
#[derive(Parser)]
#[command(name = "rcred", version)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the vault, or set this machine up from an existing one
    Init(InitArgs),
    /// Check the vault, keys, sync and tools
    Doctor,
    /// Add a credential; asks for what you leave out (no PATH: opens the form)
    Add(AddArgs),
    /// Change a credential (only PATH: opens the form)
    Edit(EditArgs),
    /// Replace the main secret, keeping the old one in the item's history
    Rotate(RotateArgs),
    /// Rename a credential
    Mv { from: String, to: String },
    /// Delete a credential (asks first)
    Rm {
        path: String,
        #[arg(short, long)]
        yes: bool,
    },
    /// Revert the last change; repeat to go further back
    Undo,
    /// List credentials, best match first; never shows secrets
    #[command(visible_alias = "ls")]
    List {
        query: Vec<String>,
        /// Only this project (the first part of the path)
        #[arg(short, long)]
        project: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show a credential with its secrets masked
    Show {
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Copy the main secret, or one field, to the clipboard
    Get {
        path: String,
        field: Option<String>,
        /// Print it instead of copying (for scripts)
        #[arg(long)]
        stdout: bool,
    },
    /// Run a command with secrets as environment variables
    #[command(override_usage = "rcred run <PATH>... -- <COMMAND>...")]
    Run {
        #[arg(required = true)]
        paths: Vec<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Generate a password and copy it
    Gen {
        #[arg(default_value_t = generate::DEFAULT_LEN)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
        /// Print it instead of copying
        #[arg(long)]
        stdout: bool,
    },
    /// Credentials expiring soon
    Expiring { days: Option<i64> },
    /// Expired, weak, reused and undated credentials
    Audit,
    /// Exchange changes with the remote
    Sync,
    /// Show or set the git remote: a URL, or a folder such as one in iCloud Drive
    Remote { target: Option<String> },
    /// The offline key that opens the vault if all else is lost
    #[command(subcommand)]
    Recovery(RecoveryCmd),
    /// The public keys that can read the vault
    Recipients {
        #[command(subcommand)]
        command: Option<RecipientsCmd>,
    },
    /// Store or restore a whole file
    #[command(subcommand)]
    File(FileCmd),
    /// Store an SSH key, or load one into ssh-agent
    #[command(subcommand)]
    Ssh(SshCmd),
    /// Import credentials
    #[command(subcommand)]
    Import(ImportCmd),
    /// Clear the clipboard and forget the unlock key until the password is typed
    Lock,
    /// Whether the unlock key is kept in the OS keychain
    Keychain {
        #[arg(value_parser = ["on", "off", "status"], default_value = "status")]
        mode: String,
    },
    /// Print shell completions
    Completions { shell: clap_complete::Shell },
    #[command(name = "__clipboard", hide = true)]
    Clipboard { data: PathBuf, seconds: u64 },
}

#[derive(Args)]
pub struct InitArgs {
    /// Existing vault to use: a git URL or folder
    #[arg(long, requires = "identity")]
    pub from: Option<String>,
    /// identity.age copied from the other machine
    #[arg(long, requires = "from")]
    pub identity: Option<PathBuf>,
    /// Also create a recovery key in this new file
    #[arg(long, conflicts_with = "from")]
    pub recovery: Option<PathBuf>,
    /// Read the master password from stdin
    #[arg(long)]
    pub password_stdin: bool,
}

#[derive(Args)]
pub struct Meta {
    /// Non-secret field, e.g. -f username=ada (repeatable)
    #[arg(short, long = "field", value_name = "NAME=VALUE")]
    pub fields: Vec<String>,
    /// YYYY-MM-DD, or days from now such as 90d
    #[arg(long)]
    pub expires: Option<String>,
    /// Label to read, e.g. "Ingest deployer SP"
    #[arg(long)]
    pub name: Option<String>,
    /// Comma-separated other names; the path's last part is always the first
    #[arg(long)]
    pub aliases: Option<String>,
    /// Variable that `rcred run` sets for a field (repeatable)
    #[arg(long, value_name = "FIELD=VAR")]
    pub env: Vec<String>,
}

#[derive(Args)]
pub struct AddArgs {
    pub path: Option<String>,
    /// web, api, azure-sp, azure-storage, databricks, database, service, note or custom
    #[arg(short, long, default_value = "web")]
    pub kind: String,
    #[command(flatten)]
    pub meta: Meta,
    /// Generate the main secret
    #[arg(short, long, conflicts_with = "stdin")]
    pub generate: bool,
    /// Read the main secret from stdin
    #[arg(long)]
    pub stdin: bool,
}

#[derive(Args)]
pub struct EditArgs {
    pub path: String,
    #[command(flatten)]
    pub meta: Meta,
    /// Set a secret field, typed at a hidden prompt (repeatable)
    #[arg(long, value_name = "FIELD")]
    pub secret: Vec<String>,
    /// Remove a field (repeatable)
    #[arg(long, value_name = "FIELD")]
    pub remove: Vec<String>,
    /// Remove the expiry date
    #[arg(long, conflicts_with = "expires")]
    pub no_expiry: bool,
}

#[derive(Args)]
pub struct RotateArgs {
    pub path: String,
    /// Field to replace instead of the main secret
    pub field: Option<String>,
    #[arg(short, long, conflicts_with = "stdin")]
    pub generate: bool,
    #[arg(long)]
    pub stdin: bool,
    /// New expiry: YYYY-MM-DD, or days from now such as 90d
    #[arg(long)]
    pub expires: Option<String>,
}

#[derive(Subcommand)]
pub enum RecoveryCmd {
    /// Create a recovery key file and let it read the vault
    New { file: PathBuf },
    /// Let an existing age public key (age1pq1...) read the vault
    Add { public_key: String },
    /// Check that a recovery key file opens every item
    Check { file: PathBuf },
}

#[derive(Subcommand)]
pub enum RecipientsCmd {
    /// Accept a changed list of keys, by the name shown in the warning
    Accept { id: String },
}

#[derive(Subcommand)]
pub enum FileCmd {
    /// Encrypt a file into the vault; the original is left in place
    Put { file: PathBuf, path: String },
    /// Write a stored file; never overwrites
    Get { path: String, dest: PathBuf },
}

#[derive(Subcommand)]
pub enum SshCmd {
    /// Store a private key, and its .pub if present
    Import { key: PathBuf, path: String },
    /// Load a key into ssh-agent without writing it to disk
    Load {
        path: String,
        /// How long the agent keeps it, e.g. 30m or 8h
        #[arg(long, default_value = "8h")]
        ttl: String,
    },
}

#[derive(Subcommand)]
pub enum ImportCmd {
    /// A CSV with `path` and `password` columns
    Csv {
        file: PathBuf,
        /// Update credentials that already exist instead of skipping them
        #[arg(long)]
        overwrite: bool,
    },
    /// A YAML file of credentials of any kind; see examples/import.yaml.
    /// Existing ones are updated.
    Yaml {
        file: PathBuf,
        /// Show what would change, without changing anything
        #[arg(long)]
        dry_run: bool,
    },
}

fn main() {
    commands::disable_core_dumps();
    if let Err(e) = run(Cli::parse()) {
        eprintln!("rcred: {e:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let Some(cmd) = cli.command else {
        return commands::ui(tui::Start::List);
    };
    match cmd {
        Cmd::Init(a) => commands::init(a),
        Cmd::Doctor => commands::doctor(),
        Cmd::Add(a) => commands::add(a),
        Cmd::Edit(a) => commands::edit(a),
        Cmd::Rotate(a) => commands::rotate(a),
        Cmd::Mv { from, to } => commands::mv(&from, &to),
        Cmd::Rm { path, yes } => commands::rm(&path, yes),
        Cmd::Undo => commands::undo(),
        Cmd::List {
            query,
            project,
            json,
        } => commands::list(&query.join(" "), project.as_deref(), json),
        Cmd::Show { path, json } => commands::show(&path, json),
        Cmd::Get {
            path,
            field,
            stdout,
        } => commands::get(&path, field.as_deref(), stdout),
        Cmd::Run { paths, command } => commands::run(&paths, &command),
        Cmd::Gen {
            length,
            no_symbols,
            stdout,
        } => commands::generate(length, !no_symbols, stdout),
        Cmd::Expiring { days } => commands::expiring(days),
        Cmd::Audit => commands::audit(),
        Cmd::Sync => commands::sync(),
        Cmd::Remote { target } => commands::remote(target.as_deref()),
        Cmd::Recovery(c) => commands::recovery(c),
        Cmd::Recipients { command } => commands::recipients(command),
        Cmd::File(c) => commands::file(c),
        Cmd::Ssh(c) => commands::ssh(c),
        Cmd::Import(ImportCmd::Csv { file, overwrite }) => commands::import(&file, overwrite),
        Cmd::Import(ImportCmd::Yaml { file, dry_run }) => commands::import_yaml(&file, dry_run),
        Cmd::Lock => commands::lock(),
        Cmd::Keychain { mode } => commands::keychain(&mode),
        Cmd::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "rcred", &mut std::io::stdout());
            Ok(())
        }
        Cmd::Clipboard { data, seconds } => clipboard::helper(&data, seconds),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_is_consistent_and_rejects_typos() {
        Cli::command().debug_assert();
        assert!(Cli::try_parse_from(["rcred", "lits"]).is_err());
        assert!(Cli::try_parse_from(["rcred", "run", "a", "b", "--", "env", "-x"]).is_ok());
    }
}
