//! An SSH key entry. Shared between the vault key list and host links.
#[derive(Clone, Debug)]
pub struct KeyEntry {
    pub id: String,
    pub label: String,
    pub private_key: Option<String>,
    pub passphrase: Option<String>,
    pub has_passphrase: bool,
    pub linked: bool,
}

/// A host entry with resolved secrets (username/password/key from the
/// host, then group chain, per normalize.py).
#[derive(Clone, Debug)]
pub struct Host {
    pub id: String,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub group: String,
    pub tags: Vec<String>,
    pub key: Option<KeyEntry>,
    pub password: Option<String>,
}

/// The decrypted, normalized vault.
pub struct VaultModel {
    pub hosts: Vec<Host>,
    pub keys: Vec<KeyEntry>,
    pub source: String,
    pub stats: serde_json::Map<String, serde_json::Value>,
}
