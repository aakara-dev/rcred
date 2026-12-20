//! Keeps the unlock key in the macOS Keychain (Secret Service on Linux), so
//! everyday commands never ask for the master password.

use anyhow::{Result, anyhow};

use crate::vault::{Secret, crypto};

const SERVICE: &str = "rcred";

/// One entry per vault, named after its public key.
fn account(public: &str) -> String {
    crypto::sha256(public.trim().as_bytes())[..16].to_owned()
}

pub fn get(public: &str) -> Result<Option<Secret>> {
    let acc = account(public);
    if let Some(dir) = crate::test_hook("RCRED_TEST_KEYCHAIN") {
        return Ok(
            std::fs::read_to_string(std::path::Path::new(&dir).join(acc))
                .ok()
                .map(Secret::new),
        );
    }
    match keyring::Entry::new(SERVICE, &acc).and_then(|e| e.get_password()) {
        Ok(s) => Ok(Some(Secret::new(s))),
        Err(keyring::Error::NoEntry) => Ok(None),
        // Not {e:?}: some variants carry the stored bytes.
        Err(e) => Err(anyhow!("keychain: {e}")),
    }
}

pub fn set(public: &str, key: &Secret) -> Result<()> {
    let acc = account(public);
    if let Some(dir) = crate::test_hook("RCRED_TEST_KEYCHAIN") {
        std::fs::create_dir_all(&dir)?;
        return Ok(std::fs::write(
            std::path::Path::new(&dir).join(acc),
            key.expose(),
        )?);
    }
    keyring::Entry::new(SERVICE, &acc)
        .and_then(|e| e.set_password(key.expose()))
        .map_err(|e| anyhow!("keychain: {e}"))
}

pub fn delete(public: &str) -> Result<()> {
    let acc = account(public);
    if let Some(dir) = crate::test_hook("RCRED_TEST_KEYCHAIN") {
        let _ = std::fs::remove_file(std::path::Path::new(&dir).join(acc));
        return Ok(());
    }
    match keyring::Entry::new(SERVICE, &acc).and_then(|e| e.delete_credential()) {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(anyhow!("keychain: {e}")),
    }
}
