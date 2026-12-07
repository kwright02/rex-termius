//! localKey discovery from OS credential stores (port of localkey.py).

//!
//! Storage location differs per platform, and the **service name depends on how Termius was
//! installed**: Termius uses the executable name as the keyring service, so a snap install
//! stores it under `termius-app` while macOS uses `Termius`. Looking up "Termius" on a snap
//! install finds nothing - an easy trap.
//!
//! The Windows path reads the generic credential keytar writes through `CredReadW`, exactly as
//! python does through ctypes. Credential Manager declares no encoding for the blob, so
//! candidate encodings are disambiguated by the key's known shape (32 bytes of base64) and the
//! one that worked is reported in the failure text.

#[cfg(test)]
use std::collections::HashMap;

use super::envelope;

/// Tried in order. The first entry covers Linux/snap, the rest cover macOS and older builds.
pub const CANDIDATE_SERVICES: [&str; 5] = [
    "termius-app",
    "Termius",
    "Termius (MAS)",
    "termius",
    "com.termius-dmg.mac",
];

pub const ACCOUNT: &str = "localKey";

/// localKey is a NaCl secretbox key: base64 of exactly 32 bytes.
pub const LOCAL_KEY_BYTES: usize = 32;

/// Raised when the keyring cannot produce a usable key. The three failure modes are reported
/// separately on purpose - "no client installed", "client holds no such entry", and "entries
/// exist but none fit this data" need completely different fixes.
#[derive(Debug, Clone)]
pub struct LocalKeyNotFound(pub String);

impl std::fmt::Display for LocalKeyNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LocalKeyNotFound {}

/// `base64.b64decode(value, validate=True)` yielding exactly 32 bytes.
#[must_use]
pub fn looks_like_local_key(value: &str) -> bool {
    envelope::decode_strict(value).is_some_and(|b| b.len() == LOCAL_KEY_BYTES)
}

/// Decode a Windows CredentialBlob into `(key, encoding_label)`.
///
/// keytar writes UTF-8, but that cannot be confirmed without a Windows machine, so rather than
/// assume, the encodings are tried in python's order and judged by the key's known shape. The
/// label is reported so the first real run turns it from an assumption into a measurement.
fn decode_credential_blob(blob: &[u8]) -> (String, String) {
    for (label, decoded) in [
        ("utf-8", std::str::from_utf8(blob).ok().map(str::to_owned)),
        ("utf-16-le", utf16_le(blob)),
    ] {
        if let Some(candidate) = decoded.map(|s| s.trim().to_string()) {
            if looks_like_local_key(&candidate) {
                return (candidate, label.to_string());
            }
        }
    }
    (
        String::from_utf8_lossy(blob).trim().to_string(),
        "utf-8 (unvalidated)".to_string(),
    )
}

/// `bytes.decode("utf-16-le")`: an odd length is an error, as are lone surrogates.
fn utf16_le(blob: &[u8]) -> Option<String> {
    if blob.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = blob
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

#[derive(Clone)]
enum Kind {
    SecretTool,
    MacOSKeychain,
    WindowsCredentialManager,
    #[cfg(test)]
    Test(HashMap<String, (String, Option<String>)>),
}

#[derive(Clone)]
struct Backend {
    name: &'static str,
    kind: Kind,
}

impl Backend {
    /// The key stored for `service`, plus the blob encoding label when the backend has one.
    fn fetch(&self, service: &str) -> Option<(String, Option<String>)> {
        match &self.kind {
            Kind::SecretTool => from_secret_tool(service),
            Kind::MacOSKeychain => from_macos_keychain(service),
            Kind::WindowsCredentialManager => from_credential_manager(service),
            #[cfg(test)]
            Kind::Test(map) => map.get(service).cloned(),
        }
    }
}

/// Which backends this machine actually offers. Mirrors python's `_available_backends`,
/// including its quirk of offering `secret-tool` wherever it is on PATH.
fn available_backends() -> Vec<Backend> {
    let mut backends = Vec::new();
    if which("secret-tool") {
        backends.push(Backend { name: "secret-tool", kind: Kind::SecretTool });
    }
    if cfg!(target_os = "macos") && which("security") {
        backends.push(Backend {
            name: "macOS keychain",
            kind: Kind::MacOSKeychain,
        });
    }
    if cfg!(windows) {
        // advapi32 ships with Windows, so this backend is always available.
        backends.push(Backend {
            name: "Windows Credential Manager",
            kind: Kind::WindowsCredentialManager,
        });
    }
    backends
}

fn which(program: &str) -> bool {
    let Ok(path) = std::env::var("PATH") else {
        return false;
    };
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into())
            .split(';')
            .map(str::to_lowercase)
            .collect()
    } else {
        vec![String::new()]
    };
    path.split(std::path::MAIN_SEPARATOR).any(|dir| {
        exts.iter().any(|ext| {
            std::path::Path::new(dir)
                .join(format!("{program}{ext}"))
                .is_file()
        })
    })
}

/// Linux: the freedesktop Secret Service (implemented by GNOME Keyring and KWallet).
fn from_secret_tool(service: &str) -> Option<(String, Option<String>)> {
    run(["secret-tool", "lookup", "service", service, "account", ACCOUNT])
}

/// macOS: the login keychain entry keytar wrote.
fn from_macos_keychain(service: &str) -> Option<(String, Option<String>)> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    run([
        "security",
        "find-generic-password",
        "-s",
        service,
        "-a",
        ACCOUNT,
        "-w",
    ])
}

fn run<const N: usize>(argv: [&str; N]) -> Option<(String, Option<String>)> {
    let mut cmd = std::process::Command::new(argv[0]);
    cmd.args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!text.is_empty()).then(|| (text, None))
}

/// Windows: read the generic credential keytar writes.
///
/// The target format is keytar's, measured on a real install: `Termius/localKey`.
#[cfg(windows)]
fn from_credential_manager(service: &str) -> Option<(String, Option<String>)> {
    use windows::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };
    use windows::core::{HSTRING, PCWSTR};

    let target = HSTRING::from(format!("{service}/{ACCOUNT}"));
    let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
    if unsafe { CredReadW(PCWSTR(target.as_ptr()), CRED_TYPE_GENERIC, 0, &mut cred) }.is_err() {
        // ERROR_NOT_FOUND and friends all mean "this service holds nothing"; python returns
        // None for every failure alike.
        return None;
    }
    if cred.is_null() {
        return None;
    }
    let blob = unsafe {
        let cred = &*cred;
        let len = cred.CredentialBlobSize as usize;
        if cred.CredentialBlob.is_null() || len == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(cred.CredentialBlob, len).to_vec()
        }
    };
    // CredFree must run on every path, as python's `finally` does.
    unsafe { CredFree(cred as *const core::ffi::c_void) };

    let (value, encoding) = decode_credential_blob(&blob);
    if value.is_empty() {
        return None;
    }
    Some((value, Some(encoding)))
}

#[cfg(not(windows))]
fn from_credential_manager(_service: &str) -> Option<(String, Option<String>)> {
    None
}

/// The "a backend works but holds no key" message, per platform.
fn not_found_message(backend_names: &[&str]) -> String {
    let tried = backend_names.join(", ");
    if cfg!(windows) {
        let targets = CANDIDATE_SERVICES
            .iter()
            .map(|s| format!("{s}/{ACCOUNT}"))
            .collect::<Vec<_>>()
            .join(", ");
        return format!(
            "A credential backend is available ({tried}) but it holds no Termius localKey.\n\
             Tried target names: {targets}.\n\
             \n\
             Most likely causes:\n\
             \x20 - Termius has never been launched on this machine (the key is created on first run)\n\
             \x20 - the export is running as a different Windows user than the one that runs Termius\n\
             \x20 - Termius stores it under a target name not in the list above\n\
             \n\
             Check by hand, in PowerShell:\n\
             \x20 cmdkey /list | Select-String termius\n\
             \n\
             If the target name differs from those tried above, please report it. Otherwise\n\
             read the key out yourself and pass it in via --local-key-file."
        );
    }
    format!(
        "A keyring client is available ({tried}) but it holds no Termius localKey.\n\
         Tried service names: {} with account={ACCOUNT}.\n\
         \n\
         Most likely causes:\n\
         \x20 - Termius has never been launched on this machine (the key is created on first run)\n\
         \x20 - the keyring is locked; unlock it and retry\n\
         \x20 - Termius stores it under a service name not in the list above\n\
         \n\
         Check by hand:\n\
         \x20 secret-tool lookup service termius-app account localKey        # Linux\n\
         \x20 security find-generic-password -s Termius -a localKey -w       # macOS\n\
         \n\
         Then pass the value via --local-key-file.",
        CANDIDATE_SERVICES.join(", ")
    )
}

/// The "a key was found but it does not decrypt" message. Distinct from the two "no key"
/// messages, and it needs to be: the fix is to pick a *different* entry.
#[must_use]
pub fn wrong_key_message(key_source: &str) -> String {
    format!(
        "A localKey was found ({key_source}) but it does not decrypt this data.\n\
         \n\
         The MAC check failed, so the key is wrong rather than the data being corrupt. No\n\
         output from this run should be trusted.\n\
         \n\
         Most likely causes:\n\
         \x20 - the keyring holds more than one Termius entry and the first match was not the\n\
         \x20   live one. Switching between the App Store and DMG builds leaves the old entry\n\
         \x20   behind, and the two hold different keys (tried, in order: {})\n\
         \x20 - --data-dir points at a profile belonging to a different install than the key\n\
         \n\
         List every Termius entry you have:\n\
         \x20 secret-tool search --all service termius-app       # Linux\n\
         \x20 security dump-keychain | grep -i termius           # macOS\n\
         \x20 cmdkey /list | Select-String termius               # Windows (PowerShell)\n\
         \n\
         Then read the right one out and pass it in via --local-key-file.",
        CANDIDATE_SERVICES.join(", ")
    )
}

/// Every candidate was readable and none of them decrypted the data.
#[must_use]
pub fn no_working_key_message(tried: &[String]) -> String {
    let listed = tried
        .iter()
        .map(|t| format!("  - {t}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "Found a Termius localKey, but none of them decrypt this data.\n\
         \n\
         Tried, in order:\n\
         {listed}\n\
         \n\
         Each was rejected by Poly1305, so these are real keys for some other profile rather\n\
         than corrupt entries. The usual cause is a --data-dir belonging to an install whose\n\
         key is not in this keyring at all.\n\
         \n\
         If you know which entry is right, read it out and pass it in via --local-key-file."
    )
}

/// "No OS keyring client found" - a missing tool, not a missing key.
#[must_use]
pub fn no_backend_message() -> String {
    "No OS keyring client found, so the key could not be read automatically.\n\
     \n\
     This is a missing tool, not a missing key. Either install a client:\n\
     \x20 Fedora/RHEL     sudo dnf install libsecret\n\
     \x20 Debian/Ubuntu   sudo apt install libsecret-tools\n\
     \x20 Arch            sudo pacman -S libsecret\n\
     \x20 nix             nix shell nixpkgs#libsecret\n\
     \n\
     ...or read the key some other way and pass it in:\n\
     \x20 --local-key-file <file containing the base64 localKey>\n\
     \n\
     The key lives under service=termius-app (snap) or service=Termius (macOS),\n\
     \x20 account=localKey. Any keyring browser (Seahorse, KWalletManager) can show it."
        .to_string()
}

/// Return `(key_base64, source_description)`; `LocalKeyNotFound` if unavailable.
///
/// `validate` decides *which* candidate wins: without it the first entry that exists is used,
/// which is a guess about how the machine is laid out. With it, the first entry that actually
/// decrypts wins - Poly1305 answers the question outright, so it is asked rather than guessed.
pub fn find_local_key(
    validate: &dyn Fn(&str) -> bool,
) -> Result<(String, String), LocalKeyNotFound> {
    let backends = available_backends();
    if backends.is_empty() {
        return Err(LocalKeyNotFound(no_backend_message()));
    }
    let names: Vec<&str> = backends.iter().map(|b| b.name).collect();
    select(&backends, &CANDIDATE_SERVICES, &names, validate)
}

fn select(
    backends: &[Backend],
    services: &[&str],
    backend_names: &[&str],
    validate: &dyn Fn(&str) -> bool,
) -> Result<(String, String), LocalKeyNotFound> {
    let mut rejected: Vec<String> = Vec::new();
    for service in services {
        for backend in backends {
            let Some((value, encoding)) = backend.fetch(service) else {
                continue;
            };
            let mut detail = format!("{} (service={service}, account={ACCOUNT}", backend.name);
            if let Some(enc) = encoding {
                detail += &format!(", blob encoding={enc}");
            }
            detail += ")";

            if !validate(&value) {
                // A real key, just not this profile's. Keep looking; on macOS each further
                // candidate costs another keychain authorization prompt, which is why the loop
                // stops at the first that works rather than collecting them all.
                rejected.push(detail);
                continue;
            }
            return Ok((value, detail));
        }
    }
    if !rejected.is_empty() {
        return Err(LocalKeyNotFound(no_working_key_message(&rejected)));
    }
    Err(LocalKeyNotFound(not_found_message(backend_names)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn test_backend(entries: &[(&str, &str, Option<&str>)]) -> Backend {
        let mut map = HashMap::new();
        for (service, value, enc) in entries {
            map.insert(
                service.to_string(),
                (value.to_string(), enc.map(str::to_string)),
            );
        }
        Backend {
            name: "Test backend",
            kind: Kind::Test(map),
        }
    }

    #[test]
    fn local_key_shape_is_thirty_two_bytes_of_strict_base64() {
        assert!(looks_like_local_key(&b64(&[7u8; 32])));
        assert!(!looks_like_local_key(&b64(&[7u8; 31])), "31 bytes is not a key");
        assert!(!looks_like_local_key(&b64(&[7u8; 33])), "33 bytes is not a key");
        assert!(!looks_like_local_key("not base64!!"));
        assert!(!looks_like_local_key(""), "empty is not a key");
        assert!(
            !looks_like_local_key(&format!(" {}", b64(&[7u8; 32]))),
            "strict mode does not forgive stray characters"
        );
    }

    #[test]
    fn credential_blob_encoding_is_chosen_by_the_known_key_shape() {
        let key = b64(&[9u8; 32]);
        let (value, label) = decode_credential_blob(key.as_bytes());
        assert_eq!(value, key);
        assert_eq!(label, "utf-8");

        let utf16: Vec<u8> = key.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let (value, label) = decode_credential_blob(&utf16);
        assert_eq!(value, key);
        assert_eq!(label, "utf-16-le");

        // A blob that is not a key at all is reported as the unvalidated utf-8 read.
        let (value, label) = decode_credential_blob(b"just some text");
        assert_eq!(value, "just some text");
        assert_eq!(label, "utf-8 (unvalidated)");

        // Surrounding whitespace is stripped before the shape test, as python's .strip() does.
        let padded = format!("  {key}\r\n");
        let (value, label) = decode_credential_blob(padded.as_bytes());
        assert_eq!(value, key);
        assert_eq!(label, "utf-8");
    }

    #[test]
    fn select_returns_the_first_candidate_that_validates() {
        let good = b64(&[1u8; 32]);
        let bad = b64(&[2u8; 32]);
        let backends = vec![test_backend(&[
            ("termius-app", &bad, Some("utf-8")),
            ("Termius", &good, Some("utf-16-le")),
        ])];
        let (value, detail) =
            select(&backends, &CANDIDATE_SERVICES, &["Test backend"], &|k| k == good).unwrap();
        assert_eq!(value, good);
        assert_eq!(
            detail,
            "Test backend (service=Termius, account=localKey, blob encoding=utf-16-le)"
        );
    }

    #[test]
    fn select_reports_readable_but_non_decrypting_candidates() {
        let backends = vec![test_backend(&[
            ("termius-app", "AAA", None),
            ("Termius", "BBB", Some("utf-8")),
        ])];
        let err = select(&backends, &CANDIDATE_SERVICES, &["Test backend"], &|_| false).unwrap_err();
        assert!(
            err.0.starts_with("Found a Termius localKey, but none of them decrypt this data.")
        );
        assert!(err.0.contains("  - Test backend (service=termius-app, account=localKey)"));
        assert!(
            err.0
                .contains("  - Test backend (service=Termius, account=localKey, blob encoding=utf-8)")
        );
    }

    #[test]
    fn select_reports_an_empty_keyring_as_not_found() {
        let backends = vec![test_backend(&[])];
        let err = select(&backends, &CANDIDATE_SERVICES, &["Test backend"], &|_| true).unwrap_err();
        assert!(err.0.contains("but it holds no Termius localKey."));
        assert!(err.0.contains("Tried target names: termius-app/localKey, Termius/localKey"));
    }

    #[test]
    fn an_unvalidated_backend_still_wins_when_validation_is_a_rubber_stamp() {
        let backends = vec![test_backend(&[("termius-app", "whatever", None)])];
        let (value, detail) =
            select(&backends, &CANDIDATE_SERVICES, &["Test backend"], &|_| true).unwrap();
        assert_eq!(value, "whatever");
        assert_eq!(detail, "Test backend (service=termius-app, account=localKey)");
    }

    #[test]
    fn the_three_failure_messages_stay_distinct() {
        assert!(no_backend_message().starts_with("No OS keyring client found"));
        assert!(no_working_key_message(&["x".into()]).starts_with("Found a Termius localKey"));
        assert!(wrong_key_message("src").starts_with("A localKey was found (src)"));
        assert!(not_found_message(&["Test backend"]).contains("(Test backend)"));
    }
}
