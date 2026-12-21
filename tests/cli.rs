//! Runs the real binary against a throwaway home, keychain and clipboard.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

const PW: &str = "correct horse battery";

struct Home {
    dir: TempDir,
}

impl Home {
    fn empty() -> Home {
        Home {
            dir: TempDir::new().unwrap(),
        }
    }
    fn new() -> Home {
        let h = Home::empty();
        h.ok_in(&["init", "--password-stdin"], PW);
        h
    }
    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }
    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rcred"));
        c.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.dir.path())
            .env("RCRED_TEST_KEYCHAIN", self.path("keychain"))
            .env("RCRED_TEST_CLIPBOARD", self.path("clipboard"))
            .env("RCRED_TEST_FAST_SCRYPT", "1")
            .current_dir(self.dir.path());
        // No controlling terminal, like cron: a prompt must fail, not hang.
        unsafe {
            use std::os::unix::process::CommandExt;
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        c
    }
    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut p = self
            .cmd()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = p.stdin.take().unwrap().write_all(stdin.as_bytes());
        p.wait_with_output().unwrap()
    }
    fn ok_in(&self, args: &[&str], stdin: &str) -> String {
        let o = self.run(args, stdin);
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    }
    fn ok(&self, args: &[&str]) -> String {
        self.ok_in(args, "")
    }
    fn err(&self, args: &[&str]) -> String {
        let o = self.run(args, "");
        assert!(!o.status.success(), "{args:?} should fail");
        String::from_utf8(o.stderr).unwrap()
    }
    fn data(&self) -> PathBuf {
        self.path(".local/share/rcred")
    }
    fn clipboard(&self) -> String {
        std::fs::read_to_string(self.path("clipboard")).unwrap_or_default()
    }
    fn config(&self, text: &str) {
        std::fs::create_dir_all(self.path(".config/rcred")).unwrap();
        std::fs::write(self.path(".config/rcred/config.yml"), text).unwrap();
    }
}

fn wait_for(mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn grep(dir: &Path, what: &str) -> String {
    let o = Command::new("grep")
        .args(["-r", "-a", "-l", what])
        .arg(dir)
        .output()
        .unwrap();
    String::from_utf8(o.stdout).unwrap()
}

#[test]
fn add_get_rotate_undo() {
    let h = Home::new();
    h.ok_in(
        &[
            "add",
            "azure/dev/my app",
            "-k",
            "azure-sp",
            "-f",
            "client_id=cid",
            "--aliases",
            "app",
            "--stdin",
        ],
        "s3cret value\n",
    );
    assert_eq!(
        h.ok(&["get", "azure/dev/my app", "--stdout"]),
        "s3cret value"
    );
    assert_eq!(h.ok(&["get", "app", "client_id", "--stdout"]), "cid");
    h.ok_in(&["rotate", "app", "--stdin"], "second");
    assert_eq!(h.ok(&["get", "app", "--stdout"]), "second");
    h.ok(&["undo"]);
    assert_eq!(h.ok(&["get", "app", "--stdout"]), "s3cret value");
    h.ok(&["mv", "app", "azure/dev/renamed"]);
    h.ok(&["rm", "azure/dev/renamed", "--yes"]);
    assert_eq!(h.ok(&["ls"]), "");
    h.ok(&["undo"]);
    assert!(h.ok(&["ls", "renam"]).contains("azure/dev/renamed"));
}

#[test]
fn never_asks_for_the_password_until_locked() {
    let h = Home::new();
    h.ok_in(&["add", "web/a", "--stdin"], "x");
    for args in [
        &["ls"][..],
        &["show", "web/a"],
        &["get", "web/a"],
        &["run", "web/a", "--", "true"],
        &["doctor"],
    ] {
        h.ok(args);
    }
    h.ok(&["lock"]);
    assert_eq!(h.clipboard(), "");
    let start = Instant::now();
    let e = h.err(&["get", "web/a", "--stdout"]);
    assert!(e.contains("no terminal"), "{e}");
    assert!(start.elapsed() < Duration::from_secs(5));
    // With keychain off nothing is kept either.
    let h = Home::empty();
    h.config("keychain: false\n");
    h.ok_in(&["init", "--password-stdin"], PW);
    assert!(h.err(&["ls"]).contains("no terminal"));
    assert!(!h.path("keychain").exists());
}

#[test]
fn run_passes_secrets_by_environment_only() {
    let h = Home::new();
    h.ok_in(
        &[
            "add",
            "db/pg",
            "-k",
            "database",
            "-f",
            "engine=postgres",
            "-f",
            "username=ada",
            "--stdin",
        ],
        "p w$`\"",
    );
    h.ok_in(&["add", "api/x", "-k", "api", "--stdin"], "tok");
    let script = "printf '%s|%s|%s' \"$PGUSER\" \"$PGPASSWORD\" \"$API_TOKEN\"; ps -o command= -p $$ | grep -c 'p[ ]w' ; exit 3";
    let o = h.run(&["run", "db/pg", "api/x", "--", "sh", "-c", script], "");
    assert_eq!(String::from_utf8_lossy(&o.stdout), "ada|p w$`\"|tok0\n");
    assert_eq!(o.status.code(), Some(3), "passes the exit code on");
    h.ok(&["edit", "api/x", "--env", "token=MY_TOKEN"]);
    assert_eq!(
        h.ok(&["run", "api/x", "--", "sh", "-c", "printf %s \"$MY_TOKEN\""]),
        "tok"
    );
    assert!(
        h.err(&["edit", "api/x", "--env", "token=LD_PRELOAD"])
            .contains("cannot be used")
    );
}

#[test]
fn clipboard_clears_itself_but_not_a_newer_value() {
    let h = Home::new();
    h.config("clipboard_seconds: 1\n");
    h.ok_in(&["add", "web/a", "--stdin"], "first");
    h.ok(&["get", "web/a"]);
    assert_eq!(h.clipboard(), "first");
    assert!(wait_for(|| h.clipboard().is_empty()));

    h.ok(&["get", "web/a"]);
    std::fs::write(h.path("clipboard"), "typed by hand").unwrap();
    std::thread::sleep(Duration::from_millis(1600));
    assert_eq!(h.clipboard(), "typed by hand");

    // Copying again restarts the countdown instead of keeping the old one.
    h.config("clipboard_seconds: 2\n");
    h.ok(&["get", "web/a"]);
    std::thread::sleep(Duration::from_millis(1300));
    h.ok(&["get", "web/a"]);
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(h.clipboard(), "first");
    assert!(wait_for(|| h.clipboard().is_empty()));
}

#[test]
fn secrets_never_leak() {
    let h = Home::new();
    let m = "MARKER";
    h.ok_in(
        &[
            "add",
            "web/a",
            "-f",
            "username=u",
            "--name",
            "hi",
            "--stdin",
        ],
        "MARKER-one",
    );
    h.ok_in(
        &["add", "api/b", "-k", "api", "--expires", "5d", "--stdin"],
        "MARKER-one",
    );
    h.ok_in(&["rotate", "web/a", "--stdin"], "MARKER-two");
    std::fs::write(h.path("f.bin"), b"MARKER\xff\x00").unwrap();
    h.ok(&["file", "put", "f.bin", "files/f"]);
    std::fs::remove_file(h.path("f.bin")).unwrap();
    for args in [
        &["ls"][..],
        &["ls", "--json"],
        &["show", "web/a"],
        &["show", "web/a", "--json"],
        &["audit"],
        &["expiring"],
        &["doctor"],
        &["recipients"],
        &["mv", "web/a", "web/c"],
        &["undo"],
        &["keychain"],
    ] {
        let o = h.run(args, "");
        assert!(o.status.success(), "{args:?}");
        for s in [o.stdout, o.stderr] {
            assert!(!String::from_utf8_lossy(&s).contains(m), "{args:?}");
        }
    }
    let e = h.err(&["add", "web/z", "-f", "password=MARKER-arg"]);
    assert!(e.contains("is secret") && !e.contains(m), "{e}");
    let o = h.run(&["get", "web/a"], "");
    assert!(!String::from_utf8_lossy(&o.stderr).contains(m));
    std::fs::remove_file(h.path("clipboard")).unwrap();
    assert_eq!(grep(h.dir.path(), m), "", "plaintext on disk");
    let log = Command::new("git")
        .arg("-C")
        .arg(h.data().join("vault"))
        .args(["log", "--format=%B"])
        .output()
        .unwrap();
    let log = String::from_utf8(log.stdout).unwrap();
    assert!(!log.contains("web/") && log.contains("rcred-id"), "{log}");
}

#[test]
fn recovery_key_works_with_the_plain_age_tool() {
    let h = Home::empty();
    h.ok_in(&["init", "--password-stdin", "--recovery", "rec.txt"], PW);
    h.ok_in(&["add", "web/a", "--stdin"], "x");
    h.ok(&["recovery", "check", "rec.txt"]);
    assert!(
        h.err(&["recovery", "new", "rec.txt"]).contains("rec.txt"),
        "never overwrites"
    );
    assert!(
        h.err(&["recovery", "new", ".local/share/rcred/r.txt"])
            .contains("synced")
    );
    h.ok(&["recovery", "new", "rec2.txt"]);
    h.ok(&["recovery", "check", "rec2.txt"]);
    if Command::new("age").arg("--version").output().is_err() {
        eprintln!("age is not installed; skipped the cross-check");
        return;
    }
    for e in std::fs::read_dir(h.data().join("vault/items")).unwrap() {
        let o = Command::new("age")
            .args(["-d", "-i"])
            .arg(h.path("rec.txt"))
            .arg(e.unwrap().path())
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        assert!(String::from_utf8_lossy(&o.stdout).contains("\"web/a\""));
    }
}

#[test]
fn files_and_keys_round_trip() {
    use std::os::unix::fs::PermissionsExt;
    let h = Home::new();
    let bin = [0u8, 255, 10, 13, 0];
    std::fs::write(h.path("a.pfx"), bin).unwrap();
    h.ok(&["file", "put", "a.pfx", "certs/a"]);
    h.ok(&["file", "get", "certs/a", "out.pfx"]);
    assert_eq!(std::fs::read(h.path("out.pfx")).unwrap(), bin);
    assert_eq!(
        std::fs::metadata(h.path("out.pfx"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(
        h.err(&["file", "get", "certs/a", "out.pfx"])
            .contains("out.pfx"),
        "never overwrites"
    );
    assert!(h.err(&["get", "certs/a"]).contains("binary"));
    std::fs::write(h.path("notkey"), "hello").unwrap();
    assert!(
        h.err(&["ssh", "import", "notkey", "ssh/x"])
            .contains("not a private key")
    );
}

#[test]
fn csv_import() {
    let h = Home::new();
    std::fs::write(
        h.path("s.csv"),
        "path,password,kind,username\nweb/a b,one,web,ada\nweb/c,two,web,bob\n",
    )
    .unwrap();
    assert!(h.ok(&["import", "csv", "s.csv"]).contains("added 2"));
    std::fs::write(
        h.path("t.csv"),
        "path,password\nweb/a b,changed\nweb/d,new\n",
    )
    .unwrap();
    assert!(
        h.ok(&["import", "csv", "t.csv"])
            .contains("added 1, updated 0, skipped 1")
    );
    assert_eq!(
        h.ok(&["get", "web/a b", "--stdout"]),
        "one",
        "not overwritten"
    );
    h.ok(&["import", "csv", "t.csv", "--overwrite"]);
    assert_eq!(h.ok(&["get", "web/a b", "--stdout"]), "changed");
    assert_eq!(h.ok(&["get", "web/a b", "username", "--stdout"]), "ada");
    std::fs::write(h.path("u.csv"), "path,password\nx,1\nx,2\n").unwrap();
    assert!(
        h.err(&["import", "csv", "u.csv"])
            .contains("also on line 2")
    );
    assert!(h.err(&["get", "x"]).contains("no credential"));
}

#[test]
fn second_machine() {
    let a = Home::new();
    a.ok_in(&["add", "web/a", "--stdin"], "x");
    let remote = a.path("cloud/store.git");
    a.ok(&["remote", remote.to_str().unwrap()]);
    a.ok(&["sync"]);
    let b = Home::empty();
    let id = a.data().join("identity.age");
    let args = [
        "init",
        "--from",
        remote.to_str().unwrap(),
        "--identity",
        id.to_str().unwrap(),
        "--password-stdin",
    ];
    assert!(!b.run(&args, "wrong password").status.success());
    b.ok_in(&args, PW);
    assert_eq!(b.ok(&["get", "web/a", "--stdout"]), "x");
    // A folder relative to where the command runs, not to the vault.
    let c = Home::empty();
    std::os::unix::fs::symlink(a.path("cloud"), c.path("cloud")).unwrap();
    let rel = [
        "init",
        "--from",
        "cloud/store.git",
        "--identity",
        id.to_str().unwrap(),
        "--password-stdin",
    ];
    c.ok_in(&rel, PW);
    c.ok(&["sync"]);
    b.ok_in(&["rotate", "web/a", "--stdin"], "y");
    b.ok(&["sync"]);
    a.ok(&["sync"]);
    assert_eq!(a.ok(&["get", "web/a", "--stdout"]), "y");
}

#[test]
fn friendly_failures() {
    let h = Home::empty();
    assert!(h.err(&["ls"]).contains("rcred init"));
    assert!(h.err(&["lits"]).contains("unrecognized"));
    assert!(
        !h.run(&["init", "--password-stdin"], "short")
            .status
            .success()
    );
    let h = Home::new();
    assert!(h.err(&["init", "--password-stdin"]).contains("already"));
    h.ok_in(&["add", "web/jira", "--stdin"], "x");
    // The path's last part is an alias, so a near miss suggests it.
    assert!(h.err(&["get", "jir"]).contains("web/jira"), "suggests");
    assert!(h.err(&[]).contains("terminal"));
    h.config("thme: nord\n");
    assert!(h.err(&["ls"]).contains("thme"));
}

#[test]
fn sync_merges_without_a_git_identity() {
    let a = Home::new();
    // Makes git refuse to guess a name, as it does on a bare Linux box.
    std::fs::write(a.path(".gitconfig"), "[user]\n\tuseConfigOnly = true\n").unwrap();
    let b = Home::empty();
    std::fs::copy(a.path(".gitconfig"), b.path(".gitconfig")).unwrap();
    a.ok_in(&["add", "web/a", "--stdin"], "x");
    let remote = a.path("store.git");
    let remote = remote.to_str().unwrap();
    a.ok(&["remote", remote]);
    a.ok(&["sync"]);
    let id = a.data().join("identity.age");
    let id = id.to_str().unwrap();
    b.ok_in(
        &[
            "init",
            "--from",
            remote,
            "--identity",
            id,
            "--password-stdin",
        ],
        PW,
    );
    a.ok_in(&["rotate", "web/a", "--stdin"], "from-a");
    b.ok_in(&["rotate", "web/a", "--stdin"], "from-b");
    a.ok(&["sync"]);
    assert!(b.ok(&["sync"]).contains("changed on both machines"));
    assert_eq!(b.ok(&["ls"]).lines().count(), 2);
}

#[test]
fn projects_and_the_default_tenant() {
    let h = Home::new();
    h.config("tenant_id: tenant-x\n");
    h.ok_in(&["add", "ingest/dev/sp", "-k", "azure-sp", "--stdin"], "s1");
    h.ok_in(
        &["add", "core/prod/pat", "-k", "databricks", "--stdin"],
        "s2",
    );
    assert_eq!(
        h.ok(&["get", "ingest/dev/sp", "tenant_id", "--stdout"]),
        "tenant-x"
    );
    assert_eq!(h.ok(&["get", "core/prod/pat", "--stdout"]), "s2");
    let out = h.ok(&["list", "--project", "ingest"]);
    assert!(
        out.contains("ingest/dev/sp") && !out.contains("core/"),
        "{out}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&h.ok(&["list", "-p", "core", "--json"])).unwrap();
    assert_eq!(json[0]["project"], "core");
    assert_eq!(json[0]["env"], "prod");
    assert_eq!(json[0]["alias"], "pat");
    assert_eq!(json[0]["secret_fields"][0], "TOKEN");
}

#[test]
fn yaml_import_adds_then_updates() {
    let h = Home::new();
    let example = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/import.yaml");
    let out = h.ok(&["import", "yaml", example, "--dry-run"]);
    assert!(out.contains("would add ingest/dev/sp-deployer"), "{out}");
    assert!(h.ok(&["ls"]).is_empty(), "a dry run writes nothing");

    let out = h.ok(&["import", "yaml", example]);
    assert!(
        out.contains("11 new, 0 changed") && out.contains("delete it"),
        "{out}"
    );
    assert_eq!(h.ok(&["get", "tools/github", "--stdout"]), "replace-me");
    assert_eq!(h.ok(&["get", "gh", "USERNAME", "--stdout"]), "ci-bot");
    // The same alias in two envs is ambiguous, so it is not guessed.
    assert!(h.err(&["get", "sp-deployer"]).contains("several"));
    let out = h.ok(&["import", "yaml", example]);
    assert!(out.contains("0 new, 0 changed, 11 unchanged"), "{out}");

    std::fs::write(
        h.path("u.yaml"),
        "project: ingest\nenv: dev\nitems:\n\
         - {kind: azure-sp, alias: sp-deployer, fields: {CLIENT_SECRET: rotated}}\n",
    )
    .unwrap();
    let out = h.ok(&["import", "yaml", "u.yaml"]);
    assert!(
        out.contains("updated ingest/dev/sp-deployer  (CLIENT_SECRET)"),
        "{out}"
    );
    assert_eq!(
        h.ok(&["get", "ingest/dev/sp-deployer", "--stdout"]),
        "rotated"
    );
    // The old secret is kept, so undo brings it back.
    h.ok(&["undo"]);
    assert_eq!(
        h.ok(&["get", "ingest/dev/sp-deployer", "--stdout"]),
        "replace-me"
    );

    std::fs::write(
        h.path("k.yaml"),
        "items:\n- {kind: api, project: ingest, env: dev, alias: sp-deployer, fields: {TOKEN: t}}\n",
    )
    .unwrap();
    assert!(
        h.err(&["import", "yaml", "k.yaml"])
            .contains("is azure-sp in the vault")
    );
}
