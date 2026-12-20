//! The encrypted vault on disk.
//!
//! ```text
//! <data>/identity.age         private key, encrypted with the master password
//! <data>/identity.pub         its public key
//! <data>/trusted-recipients   public keys this machine encrypts to
//! <data>/vault/               git repo, the only part that syncs
//! ```

pub mod crypto;
pub mod git;
pub mod item;
pub mod recipients;
mod store;
mod sync;

pub use crypto::Identity;
pub use item::{Field, Item, Secret};
pub use store::{Vault, create_new, write_atomic};
pub use sync::{SyncReport, clone_remote, set_remote};

#[cfg(test)]
mod tests;
