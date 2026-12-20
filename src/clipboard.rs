//! Copying with automatic clearing.
//!
//! A detached helper (`rcred __clipboard`) owns the copy, so clearing works
//! after a CLI command returns or the TUI quits, and so Linux, where the
//! clipboard dies with its owner, keeps working. The value reaches the helper
//! on stdin, never as an argument.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use crate::vault::{Secret, crypto};

/// Names the newest copy; a helper whose copy is no longer the newest leaves
/// the clipboard alone, even if the same value was copied again.
const TOKEN: &str = "clipboard-token";

pub fn copy(data: &Path, value: &Secret, seconds: u64) -> Result<()> {
    let mut child = Command::new(std::env::current_exe()?)
        .arg("__clipboard")
        .arg(data)
        .arg(seconds.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("starting the clipboard helper")?;
    child
        .stdin
        .take()
        .context("helper stdin")?
        .write_all(value.expose().as_bytes())?;
    let mut line = String::new();
    BufReader::new(child.stdout.take().context("helper stdout")?).read_line(&mut line)?;
    // Reaps the helper when it ends while the TUI is still open.
    std::thread::spawn(move || child.wait());
    match line.trim() {
        "ok" => Ok(()),
        "" => bail!("the clipboard helper stopped unexpectedly"),
        e => bail!("no clipboard: {e}"),
    }
}

pub fn helper(data: &Path, seconds: u64) -> Result<()> {
    // Outlives the terminal window the copy was made in.
    // SAFETY: no arguments; failing (already a leader) is harmless.
    unsafe { libc::setsid() };
    let mut value = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut value)?;
    let hash = crypto::sha256(value.as_bytes());
    let token = crypto::random_hex(8);
    let mut board = match Board::new().and_then(|mut b| b.set(&value).map(|_| b)) {
        Ok(b) => b,
        Err(e) => {
            println!("{e:#}");
            return Ok(());
        }
    };
    drop(value);
    crate::vault::write_atomic(data, &data.join(TOKEN), token.as_bytes())?;
    println!("ok");
    let newest = || std::fs::read_to_string(data.join(TOKEN)).is_ok_and(|t| t == token);
    if seconds == 0 {
        // On Linux the copy lives only as long as its owner.
        while cfg!(target_os = "linux") && newest() {
            std::thread::sleep(Duration::from_secs(1));
        }
        return Ok(());
    }
    std::thread::sleep(Duration::from_secs(seconds));
    if newest()
        && board
            .get()
            .is_some_and(|t| crypto::sha256(t.as_bytes()) == hash)
    {
        board.clear()?;
    }
    Ok(())
}

pub fn clear() -> Result<()> {
    Board::new()?.clear()
}

enum Board {
    Os(Box<arboard::Clipboard>),
    File(std::path::PathBuf),
}

impl Board {
    fn new() -> Result<Board> {
        match crate::test_hook("RCRED_TEST_CLIPBOARD") {
            Some(f) => Ok(Board::File(f.into())),
            None => Ok(Board::Os(Box::new(arboard::Clipboard::new()?))),
        }
    }

    fn set(&mut self, text: &str) -> Result<()> {
        match self {
            Board::Os(c) => {
                // Asks clipboard managers not to record it.
                #[cfg(target_os = "macos")]
                use arboard::SetExtApple;
                #[cfg(target_os = "linux")]
                use arboard::SetExtLinux;
                Ok(c.set().exclude_from_history().text(text)?)
            }
            Board::File(f) => Ok(std::fs::write(f, text)?),
        }
    }

    fn get(&mut self) -> Option<Zeroizing<String>> {
        match self {
            Board::Os(c) => c.get_text().ok(),
            Board::File(f) => std::fs::read_to_string(f).ok(),
        }
        .map(Zeroizing::new)
    }

    fn clear(&mut self) -> Result<()> {
        match self {
            Board::Os(c) => Ok(c.clear()?),
            Board::File(f) => Ok(std::fs::write(f, "")?),
        }
    }
}
