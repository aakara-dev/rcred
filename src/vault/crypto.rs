//! age encryption. Files are ordinary age files: `age -d -i KEY FILE` reads them.

use std::io::{Read, Write};

use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{Context, Result, anyhow, bail};
use zeroize::Zeroizing;

use super::item::Secret;

/// The private key that opens the vault.
#[derive(Clone)]
pub struct Identity {
    key: age::pq::Identity,
    text: Secret,
}

impl Identity {
    pub fn generate() -> Self {
        let key = age::pq::Identity::generate();
        let text = Secret::new(key.to_string().expose_secret());
        Identity { key, text }
    }

    /// Reads a key file as written by rcred or `age-keygen` (comments allowed).
    pub fn parse(text: &str) -> Result<Self> {
        let line = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .context("no age key found")?;
        let key = line
            .parse()
            .map_err(|_| anyhow!("not a post-quantum age key (AGE-SECRET-KEY-PQ-1...)"))?;
        Ok(Identity {
            key,
            text: Secret::new(line),
        })
    }

    pub fn secret(&self) -> &Secret {
        &self.text
    }

    pub fn public(&self) -> String {
        self.key.to_public().to_string()
    }

    /// Key file text, encrypted with the passphrase.
    pub fn wrap(&self, passphrase: &Secret) -> Result<Vec<u8>> {
        let mut r = age::scrypt::Recipient::new(SecretString::from(passphrase.expose().to_owned()));
        if cfg!(test) || crate::test_hook("RCRED_TEST_FAST_SCRYPT").is_some() {
            r.set_work_factor(4);
        }
        let text = Zeroizing::new(format!("{}\n", self.text.expose()));
        seal([&r as &dyn age::Recipient].into_iter(), text.as_bytes())
    }

    pub fn unwrap(data: &[u8], passphrase: &Secret) -> Result<Self> {
        let id = age::scrypt::Identity::new(SecretString::from(passphrase.expose().to_owned()));
        let text = open(&id, data).map_err(|e| match e {
            age::DecryptError::DecryptionFailed | age::DecryptError::NoMatchingKeys => {
                anyhow!("wrong master password")
            }
            e => anyhow!("cannot open the key file: {e}"),
        })?;
        Self::parse(std::str::from_utf8(&text)?)
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        open(&self.key, data).map_err(|e| anyhow!("cannot decrypt: {e}"))
    }
}

pub fn check_recipient(s: &str) -> Result<()> {
    if s.starts_with("age1") && !s.starts_with("age1pq1") {
        bail!("that is a classic age key; make a post-quantum one with `rcred recovery new FILE`");
    }
    s.parse::<age::pq::Recipient>()
        .map(|_| ())
        .map_err(|_| anyhow!("not an age public key (age1pq1...)"))
}

pub fn encrypt(recipients: &[String], data: &[u8]) -> Result<Vec<u8>> {
    let keys = recipients
        .iter()
        .map(|r| {
            check_recipient(r)?;
            r.parse::<age::pq::Recipient>()
                .map_err(|_| anyhow!("bad recipient"))
        })
        .collect::<Result<Vec<_>>>()?;
    seal(keys.iter().map(|k| k as &dyn age::Recipient), data)
}

fn seal<'a>(to: impl Iterator<Item = &'a dyn age::Recipient>, data: &[u8]) -> Result<Vec<u8>> {
    let enc = age::Encryptor::with_recipients(to).map_err(|e| anyhow!("cannot encrypt: {e}"))?;
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out)?;
    w.write_all(data)?;
    w.finish()?;
    Ok(out)
}

fn open(id: &dyn age::Identity, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, age::DecryptError> {
    let mut r = age::Decryptor::new_buffered(data)?.decrypt(std::iter::once(id))?;
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    r.read_to_end(&mut out)?;
    Ok(out)
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("the OS random source works");
    hex(&buf)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha256(data: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_for_every_recipient() {
        let (a, b, c) = (
            Identity::generate(),
            Identity::generate(),
            Identity::generate(),
        );
        let data = encrypt(&[a.public(), b.public()], b"hi").unwrap();
        assert_eq!(&a.decrypt(&data).unwrap()[..], b"hi");
        assert_eq!(&b.decrypt(&data).unwrap()[..], b"hi");
        assert!(c.decrypt(&data).is_err());
    }

    #[test]
    fn passphrase_wrap() {
        let a = Identity::generate();
        let w = a.wrap(&Secret::new("correct")).unwrap();
        let back = Identity::unwrap(&w, &Secret::new("correct")).unwrap();
        assert_eq!(a.public(), back.public());
        let err = Identity::unwrap(&w, &Secret::new("nope")).err().unwrap();
        assert_eq!(err.to_string(), "wrong master password");
    }

    #[test]
    fn classic_keys_are_explained() {
        let e = check_recipient("age1lvyvwawkr0mcnnnncaghunadrqkmuf9e6507x9y920xxpp866cnql7dp2z");
        assert!(e.unwrap_err().to_string().contains("classic"));
    }
}
