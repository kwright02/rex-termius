//! Vault CLI, port of bin/termius_vault.py command handling.
//!
//! JSON output reproduces python json.dump(ensure_ascii=False) byte for
//! byte: ", " / ": " separators, no trailing newline.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::vault::{self, VaultError};

/// Entry point for `termius-rs hosts|keys|key|keyfile|stats|purge-cache`.
pub fn vault_main(argv: &[String]) -> i32 {
    // argparse-compatible: known options anywhere, positionals in order.
    let mut data_dir = std::env::var("TERMIUS_DATA").ok().filter(|s| !s.is_empty());
    let mut local_key_file: Option<String> = None;
    let mut copy = false;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "--copy" {
            copy = true;
            i += 1;
        } else if a == "--data-dir" || a == "--local-key-file" {
            if i + 1 >= argv.len() {
                eprintln!("error: option {a} requires an argument");
                return 2;
            }
            let v = argv[i + 1].clone();
            if a == "--data-dir" {
                data_dir = Some(v);
            } else {
                local_key_file = Some(v);
            }
            i += 2;
        } else if let Some(v) = a.strip_prefix("--data-dir=") {
            data_dir = Some(v.to_string());
            i += 1;
        } else if let Some(v) = a.strip_prefix("--local-key-file=") {
            local_key_file = Some(v.to_string());
            i += 1;
        } else {
            pos.push(argv[i].clone());
            i += 1;
        }
    }

    let command = pos[0].as_str();
    if command == "purge-cache" {
        vault::purge_cache(pos.get(1).map(Path::new));
        return 0;
    }

    let model = match vault::load(data_dir.as_deref(), local_key_file.as_deref(), copy) {
        Ok(m) => m,
        Err(VaultError::DecryptFailed(msg)) => {
            eprintln!("{msg}");
            return 4;
        }
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };

    match command {
        "hosts" => {
            let out: Vec<Value> = model
                .hosts
                .iter()
                .map(|h| {
                    let mut m = Map::new();
                    m.insert("id".into(), Value::String(h.id.clone()));
                    m.insert("label".into(), Value::String(h.label.clone()));
                    m.insert("address".into(), Value::String(h.address.clone()));
                    m.insert("port".into(), Value::from(h.port));
                    m.insert("username".into(), Value::String(h.username.clone()));
                    m.insert("group".into(), Value::String(h.group.clone()));
                    m.insert(
                        "tags".into(),
                        Value::Array(h.tags.iter().cloned().map(Value::String).collect()),
                    );
                    m.insert(
                        "keyId".into(),
                        h.key.as_ref().map(|k| Value::String(k.id.clone())).unwrap_or(Value::Null),
                    );
                    m.insert(
                        "keyLabel".into(),
                        h.key.as_ref().map(|k| Value::String(k.label.clone())).unwrap_or(Value::Null),
                    );
                    m.insert(
                        "hasPassword".into(),
                        Value::Bool(h.password.as_ref().is_some_and(|p| !p.is_empty())),
                    );
                    Value::Object(m)
                })
                .collect();
            print_json(&Value::Array(out));
            0
        }
        "keys" => {
            let out: Vec<Value> = model
                .keys
                .iter()
                .map(|k| {
                    let mut m = Map::new();
                    m.insert("id".into(), Value::String(k.id.clone()));
                    m.insert("label".into(), Value::String(k.label.clone()));
                    m.insert("hasPrivateKey".into(), Value::Bool(k.private_key.is_some()));
                    m.insert("hasPassphrase".into(), Value::Bool(k.has_passphrase));
                    m.insert("linked".into(), Value::Bool(k.linked));
                    Value::Object(m)
                })
                .collect();
            print_json(&Value::Array(out));
            0
        }
        "key" => {
            let Some(needle) = pos.get(1) else {
                eprintln!("key command needs an id or label");
                return 2;
            };
            cmd_key(&model, needle)
        }
        "keyfile" => {
            let (Some(needle), Some(path)) = (pos.get(1), pos.get(2)) else {
                eprintln!("keyfile command needs an id and a path");
                return 2;
            };
            cmd_keyfile(&model, needle, path)
        }
        _ => {
            let mut m = Map::new();
            m.insert("stats".into(), Value::Object(model.stats.clone()));
            // python emits source as a dict; model keeps the raw JSON text,
            // so embed it as a value and only fall back to a string if unparsable.
            let source = serde_json::from_str::<Value>(&model.source)
                .unwrap_or_else(|_| Value::String(model.source.clone()));
            m.insert("source".into(), source);
            print_json(&Value::Object(m));
            0
        }
    }
}

fn find_key<'a>(model: &'a vault::VaultModel, needle: &str) -> Option<&'a vault::KeyEntry> {
    let mut matches: Vec<&vault::KeyEntry> = model
        .keys
        .iter()
        .filter(|k| k.id == needle || k.label.eq_ignore_ascii_case(needle))
        .collect();
    if matches.len() > 1 {
        let with_priv: Vec<&vault::KeyEntry> =
            matches.iter().copied().filter(|k| k.private_key.is_some()).collect();
        if !with_priv.is_empty() {
            matches = with_priv;
        }
    }
    matches.first().copied()
}

fn key_not_found(needle: &str) -> i32 {
    eprintln!("no key matches {needle:?}");
    2
}

fn no_private_material(label: &str) -> i32 {
    eprintln!("key {label:?} has no private key material");
    2
}

fn cmd_key(model: &vault::VaultModel, needle: &str) -> i32 {
    let Some(k) = find_key(model, needle) else { return key_not_found(needle) };
    let Some(pem) = &k.private_key else { return no_private_material(&k.label) };
    let mut out = std::io::stdout();
    let _ = out.write_all(pem.trim_end_matches('\n').as_bytes());
    let _ = out.write_all(b"\n");
    if let Some(pass) = &k.passphrase {
        eprintln!("passphrase: {pass}");
    }
    0
}

fn cmd_keyfile(model: &vault::VaultModel, needle: &str, path: &str) -> i32 {
    let Some(k) = find_key(model, needle) else { return key_not_found(needle) };
    let Some(pem) = &k.private_key else { return no_private_material(&k.label) };
    let target = PathBuf::from(path);
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                eprintln!("{e}");
                return 1;
            }
        }
    }
    let bytes = format!("{}\n", pem.trim_end_matches('\n')).into_bytes();
    if let Err(e) = std::fs::write(&target, &bytes) {
        eprintln!("{e}");
        return 1;
    }
    lock_readonly(&target);
    println!("{}", target.display());
    0
}

/// Windows: strip inheritance and grant the current user read-only, matching
/// the python `icacls /inheritance:r /grant:r USER:R` (CREATE_NO_WINDOW).
#[cfg(windows)]
fn lock_readonly(path: &Path) {
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default();
    if user.is_empty() {
        return;
    }
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &format!("{user}:R")])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

#[cfg(not(windows))]
fn lock_readonly(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400));
}

fn print_json(v: &Value) {
    let mut s = String::new();
    dump(v, &mut s);
    let mut out = std::io::stdout();
    let _ = out.write_all(s.as_bytes());
    let _ = out.flush();
}

/// json.dump(obj, ensure_ascii=False) equivalent.
fn dump(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&serde_json::to_string(s).unwrap_or_default()),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dump(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push_str(": ");
                dump(val, out);
            }
            out.push('}');
        }
    }
}
