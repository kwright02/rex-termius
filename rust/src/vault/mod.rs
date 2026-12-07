//! Termius vault reader: LevelDB IndexedDB → decrypt → normalized model.
//! Port of bin/termius_vault.py + bin/vendor/termius_export/*.

pub mod crypto;
pub mod envelope;
pub mod idb;
pub mod localkey;
pub mod model;
pub mod normalize;

use std::path::Path;

use serde_json::{Map, Value};

use crypto::Decryptor;
use idb::Tables;

pub use model::{Host, KeyEntry, VaultModel};

/// Errors that terminate a vault load, mapped to the Python exit codes.
#[derive(Debug)]
pub enum VaultError {
    /// LevelDB dir missing / vault unreadable → exit 3.
    NotFound(String),
    /// No localKey candidate could decrypt the vault → exit 3.
    LocalKeyNotFound(String),
    /// Decryption failed outright → exit 4.
    DecryptFailed(String),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::NotFound(m) | VaultError::LocalKeyNotFound(m) | VaultError::DecryptFailed(m) => {
                f.write_str(m)
            }
        }
    }
}

impl std::error::Error for VaultError {}

/// Load and decrypt the vault. Port of termius_vault.py load().
pub fn load(
    data_dir: Option<&str>,
    local_key_file: Option<&str>,
    copy: bool,
) -> Result<VaultModel, VaultError> {
    let data_dir = match data_dir.map(str::to_owned).or_else(default_data_dir) {
        Some(dir) => dir,
        None => return Err(VaultError::NotFound("APPDATA not set; pass --data-dir".into())),
    };
    let found = idb::locate_leveldb_opt(&data_dir)
        .ok_or_else(|| VaultError::NotFound(idb::not_found_message(&data_dir)))?;

    // --copy exists because Termius holds the LevelDB open: read a snapshot instead.
    let snapshot = if copy {
        let target = temp_snapshot_dir(&found)?;
        copy_tree(&found, &target).map_err(|e| {
            VaultError::NotFound(format!("Failed to copy {}: {e}", found.display()))
        })?;
        Some(target)
    } else {
        None
    };
    let read_from = snapshot.as_ref().unwrap_or(&found);

    let tables = idb::read_tables_result(read_from)?;
    // The snapshot is encrypted data, and everything needed is now in memory.
    if let Some(temp) = &snapshot {
        let _ = std::fs::remove_dir_all(temp);
    }

    let dec = obtain_decryptor(&tables, local_key_file)?;
    let mut model = normalize::build_model(&tables, &dec);
    // build_model cannot fail; the first field that failed to decrypt recorded the reason.
    if let Some(msg) = dec.take_error() {
        return Err(VaultError::DecryptFailed(msg));
    }
    model.source = source_string(&tables, &dec);
    Ok(model)
}

/// The platform default: `%APPDATA%\Termius` on Windows (as termius_vault.py does), the
/// install-type candidates of datadir.py everywhere else.
fn default_data_dir() -> Option<String> {
    if cfg!(windows) {
        return std::env::var("APPDATA")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|appdata| format!(r"{}\Termius", appdata.trim_end_matches(['\\', '/'])));
    }
    let home = dirs::home_dir()?;
    for candidate in [
        "snap/termius-app/current/.config/Termius",
        ".config/Termius",
        "Library/Application Support/Termius",
        "AppData/Roaming/Termius",
    ] {
        let p = home.join(candidate);
        if p.is_dir() {
            return Some(p.to_string_lossy().into_owned());
        }
    }
    // App Store builds keep their data inside a container named after the bundle id. Sorted,
    // so a machine with two matches resolves the same way every run.
    let mut matches: Vec<String> = home
        .join("Library/Containers")
        .read_dir()
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.contains("ermius"))
                })
                .map(|p| {
                    p.join("Data")
                        .join("Library")
                        .join("Application Support")
                        .join("Termius")
                })
                .filter(|p| p.is_dir())
                .map(|p| p.to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    matches.sort();
    matches.into_iter().next()
}

/// `obtain_decryptor`: an explicit key file wins outright; otherwise the keyring is asked, and
/// each candidate is tried against a real field before it is believed.
fn obtain_decryptor(tables: &Tables, local_key_file: Option<&str>) -> Result<Decryptor, VaultError> {
    if let Some(path) = local_key_file {
        let text = std::fs::read_to_string(path)
            .map_err(|e| VaultError::NotFound(format!("{path}: {e}")))?;
        return Decryptor::from_base64(&text).map_err(VaultError::DecryptFailed);
    }

    let sample = sample_ciphertext(tables).ok_or_else(|| {
        VaultError::DecryptFailed("no encrypted fields found in vault".into())
    })?;

    // find_local_key hands candidates over as base64 strings, as read from the keyring.
    let validate = |candidate: &str| -> bool {
        Decryptor::from_base64(candidate).is_ok_and(|dec| dec.field(&sample).is_ok())
    };

    let (key_b64, _source) = localkey::find_local_key(&validate).map_err(|exc| {
        VaultError::LocalKeyNotFound(format!(
            "{exc}\nfallback: bin/get-localkey.ps1 > file, then --local-key-file"
        ))
    })?;
    Decryptor::from_base64(&key_b64).map_err(VaultError::DecryptFailed)
}

/// One encrypted field from the vault, used to test a candidate localKey. Tables are visited
/// in the order they were read, so the sample is the same field python would pick.
fn sample_ciphertext(tables: &Tables) -> Option<String> {
    for name in idb::WANTED_DATABASES {
        if !tables.tables.contains_key(name) {
            continue;
        }
        for row in tables.get(name) {
            for value in row.values() {
                if let Some(ct) = envelope::first_ciphertext(value) {
                    return Some(ct);
                }
            }
        }
    }
    None
}

/// `Model.source`, which the frozen model carries as a string. Carries the same fields python
/// prints plus the LevelDB path, which is the one thing the python dict leaves implicit.
fn source_string(tables: &Tables, dec: &Decryptor) -> String {
    let mut root = Map::new();
    root.insert("app".into(), Value::from("termius"));
    let mut rows = Map::new();
    for (name, count) in &tables.counts_before_dedup {
        rows.insert(name.clone(), Value::from(*count as u64));
    }
    root.insert("rows_before_dedup".into(), Value::Object(rows));
    let (decrypted, plain, failed) = dec.stats();
    let mut stats = Map::new();
    stats.insert("decrypted".into(), Value::from(decrypted));
    stats.insert("plain".into(), Value::from(plain));
    stats.insert("failed".into(), Value::from(failed));
    root.insert("decrypt_stats".into(), Value::Object(stats));
    // python's `termius_vault.py` passes no `source_info`, so these three keys are the whole
    // dict; the LevelDB path stays out of it to keep the shape identical.
    serde_json::to_string(&root).unwrap_or_default()
}

/// `tempfile.mkdtemp(prefix="termius-vault-")` plus the copy's target name.
fn temp_snapshot_dir(found: &Path) -> Result<std::path::PathBuf, VaultError> {
    let name = found
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "indexeddb.leveldb".to_string());
    let base = std::env::temp_dir();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    for attempt in 0..16 {
        let candidate = base.join(format!(
            "termius-vault-{}-{}-{nonce}-{attempt}",
            std::process::id(),
            attempt
        ));
        if std::fs::create_dir(&candidate).is_ok() {
            return Ok(candidate.join(name));
        }
    }
    Err(VaultError::NotFound(format!(
        "Could not create a temporary directory under {}",
        base.display()
    )))
}

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Delete decrypted *.json cache files directly inside the cache dir.
/// Port of termius_vault.py purge_cache(); never touches anything else.
pub fn purge_cache(dir: Option<&Path>) {
    let roots: Vec<std::path::PathBuf> = match dir {
        Some(d) => vec![d.to_path_buf()],
        None => {
            // Python default was <project>/.cache relative to bin/. From the
            // executable's location, check one and two levels up.
            let mut v = Vec::new();
            if let Ok(exe) = std::env::current_exe() {
                let mut dir = exe.parent().map(|p| p.to_path_buf());
                for _ in 0..2 {
                    if let Some(d) = dir {
                        v.push(d.join(".cache"));
                        dir = d.parent().map(|p| p.to_path_buf());
                    } else {
                        break;
                    }
                }
            }
            v
        }
    };
    for root in roots {
        let Ok(rd) = std::fs::read_dir(&root) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().is_some_and(|x| x == "json") {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}
