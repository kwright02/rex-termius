//! Map decrypted Termius tables onto the vault model (port of normalize.py).
//!
//! Termius relations are not inlined objects but `{"id": ..., "local_id": ...}` references,
//! and either key may be the one that resolves - so indexes are built on both.
//!
//! Reaching a host's key takes three hops::
//!
//!     host --ssh_config--> ssh_configs --identity--> ssh_identities --ssh_key--> keys
//!
//! Miss any hop and the username and key both come out empty.
//!
//! Only the fields the CLI prints are carried into [`VaultModel`]; the python model's
//! forwards/proxy/known_hosts objects exist here only as the counts their consumers read.
//! The second (ASCII alias) allocation pass is deliberately absent: it runs after every
//! primary alias has been taken, so skipping it cannot change a printed alias.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use super::crypto::Decryptor;
use super::idb::{Tables, coerce_id};
use super::model::{Host, KeyEntry, VaultModel};

type Index<'a> = HashMap<String, &'a Value>;

/// Python's `{}` stand-in: falsy, and every lookup in it yields nothing.
const EMPTY_ROW: &Value = &Value::Null;

/// Build the decrypted, normalized model from raw tables + decryptor.
///
/// Infallible, mirroring python: a field that fails to decrypt is left as its ciphertext and
/// the reason is recorded on the decryptor for [`super::load`] to surface.
pub fn build_model(tables: &Tables, dec: &Decryptor) -> VaultModel {
    // Walking every row of every table is what drives the decrypt stats counters, exactly as
    // in python; the same walk feeds every lookup below.
    let mut decrypted: HashMap<&str, Vec<Value>> = HashMap::new();
    for (name, rows) in &tables.tables {
        decrypted.insert(
            name.as_str(),
            rows.iter()
                .map(|r| {
                    let row: Map<String, Value> = r.clone().into_iter().collect();
                    dec.walk(&Value::Object(row))
                })
                .collect(),
        );
    }
    let table = |name: &str| -> &[Value] {
        decrypted.get(name).map_or(&[], |rows| rows.as_slice())
    };

    let key_rows = table("keys");
    let key_index = index_rows(key_rows);
    let identities = index_rows(table("ssh_identities"));
    let ssh_configs = index_rows(table("ssh_configs"));
    let proxies = index_rows(table("proxies"));
    let groups = index_rows(table("groups"));

    // Tags live in a join table: tags(label) <- tag_hosts(tag, host) -> hosts
    let tag_rows = table("tags");
    let tag_labels: HashMap<String, String> = tag_rows
        .iter()
        .map(|t| (entity_key(Some(t)), text(get(t, "label"))))
        .collect();
    let tag_index = index_rows(tag_rows);
    let host_tag_index = index_rows(table("hosts"));
    let mut tags_by_host: HashMap<String, Vec<String>> = HashMap::new();
    for link in table("tag_hosts") {
        let tag_row = deref(get(link, "tag"), &tag_index);
        let host_row = deref(get(link, "host"), &host_tag_index);
        let label = tag_labels
            .get(&entity_key(tag_row))
            .cloned()
            .unwrap_or_default();
        if label.is_empty() || host_row.is_none() {
            continue;
        }
        tags_by_host
            .entry(entity_key(host_row))
            .or_default()
            .push(label);
    }

    let mut keys_by_entity: HashMap<String, usize> = HashMap::new();
    let mut model_keys: Vec<KeyEntry> = Vec::new();
    for row in key_rows {
        let private = text(get(row, "private_key"));
        if private.is_empty() {
            continue;
        }
        let passphrase = text(get(row, "passphrase"));
        let entity = entity_key(Some(row));
        keys_by_entity.insert(entity.clone(), model_keys.len());
        model_keys.push(KeyEntry {
            id: entity,
            label: text(get(row, "label")),
            private_key: Some(if private.ends_with('\n') {
                private
            } else {
                format!("{private}\n")
            }),
            has_passphrase: !passphrase.is_empty(),
            passphrase: Some(passphrase),
            linked: false,
        });
    }

    // Newer Termius links a config to its identity through a join table instead of
    // ssh_configs.identity. Both routes are consulted, in python's order.
    let mut identity_by_cfg: HashMap<String, &Value> = HashMap::new();
    for link in table("ssh_config_identities") {
        let linked_cfg = deref(get(link, "ssh_config"), &ssh_configs);
        if truthy(linked_cfg) && truthy(get(link, "identity")) {
            if let Some(identity) = get(link, "identity") {
                identity_by_cfg.insert(entity_key(linked_cfg), identity);
            }
        }
    }

    let mut aliases = AliasAllocator::default();
    // The frozen model carries no alias field, so the alias python sorts by is kept alongside.
    let mut hosts: Vec<(String, Host)> = Vec::new();
    let mut hosts_with_proxy = 0usize;

    for row in table("hosts") {
        let cfg = deref(get(row, "ssh_config"), &ssh_configs).unwrap_or(EMPTY_ROW);
        let chain = group_chain(row, &groups);
        let mut cfgs: Vec<&Value> = vec![cfg];
        for g in &chain {
            cfgs.push(deref(get(*g, "ssh_config"), &ssh_configs).unwrap_or(EMPTY_ROW));
        }

        // The host's own config first, then each group's, nearest parent first: Termius shows
        // an empty host field as inheriting the group's value.
        let mut idents: Vec<&Value> = Vec::new();
        let own = if truthy(Some(cfg)) {
            cfg_identity(cfg, &identities, &identity_by_cfg)
        } else {
            None
        }
        .or_else(|| deref(get(row, "identity"), &identities));
        idents.extend(own);
        for c in &cfgs[1..] {
            if truthy(Some(*c)) {
                idents.extend(cfg_identity(*c, &identities, &identity_by_cfg));
            }
        }

        let key_row = idents.iter().find_map(|i| {
            deref(get(*i, "ssh_key"), &key_index).filter(|r| truthy(Some(*r)))
        });
        let mut key: Option<KeyEntry> = None;
        if let Some(kr) = key_row {
            if let Some(&at) = keys_by_entity.get(&entity_key(Some(kr))) {
                model_keys[at].linked = true;
                key = Some(model_keys[at].clone());
            }
        }

        let label = text(get(row, "label"));
        // Some hosts store the address as a packed 32-bit integer; expand it before it reaches
        // the alias or any writer.
        let address = expand_packed_ipv4(&text(get(row, "address")));
        let alias = aliases.take(if label.is_empty() { &address } else { &label });

        // Only the first proxy-bearing config counts, and only if it is complete. The frozen
        // model has no proxy field, so this feeds hosts_with_proxy alone.
        let has_proxy = cfgs
            .iter()
            .find_map(|c| deref(get(*c, "proxycommand"), &proxies).filter(|r| truthy(Some(*r))))
            .is_some_and(|r| truthy(get(r, "hostname")) && truthy(get(r, "port")));

        let port = port_of(&cfgs);

        hosts.push((alias, Host {
            id: entity_key(Some(row)),
            label: label.clone(),
            address,
            port,
            username: first_text(&idents, "username"),
            group: chain
                .iter()
                .rev()
                .map(|g| text(get(*g, "label")))
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("/"),
            tags: tags_by_host
                .get(&entity_key(Some(row)))
                .map(|tags| {
                    let mut tags = tags.clone();
                    tags.sort();
                    tags.dedup();
                    tags
                })
                .unwrap_or_default(),
            key,
            password: Some(first_text(&idents, "password")),
        }));
        hosts_with_proxy += usize::from(has_proxy);
    }

    // Stable, so hosts with the same alias keep the order they were read in - python's
    // list.sort is stable too.
    hosts.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
    let hosts: Vec<Host> = hosts.into_iter().map(|(_, host)| host).collect();

    let hosts_with_password = hosts
        .iter()
        .filter(|h| h.password.as_deref().is_some_and(|p| !p.is_empty()))
        .count();
    let hosts_without_label = hosts.iter().filter(|h| h.label.is_empty()).count();
    let hosts_with_key = hosts.iter().filter(|h| h.key.is_some()).count();
    let hosts_with_tags = hosts.iter().filter(|h| !h.tags.is_empty()).count();

    let mut stats = Map::new();
    // Key order reproduces Model.stats() exactly.
    for (k, v) in [
        ("hosts", hosts.len()),
        ("keys", model_keys.len()),
        ("keys_linked", model_keys.iter().filter(|k| k.linked).count()),
        ("keys_orphaned", model_keys.iter().filter(|k| !k.linked).count()),
        ("hosts_with_key", hosts_with_key),
        ("hosts_with_password", hosts_with_password),
        ("hosts_with_proxy", hosts_with_proxy),
        ("hosts_without_label", hosts_without_label),
        ("forwards", table("pf_rules").len()),
        ("hosts_with_tags", hosts_with_tags),
        (
            "known_hosts",
            table("known_hosts")
                .iter()
                .filter(|r| !text(get(r, "hostnames")).is_empty() && !text(get(r, "key")).is_empty())
                .count(),
        ),
    ] {
        stats.insert(k.to_string(), Value::from(v as u64));
    }

    VaultModel {
        hosts,
        keys: model_keys,
        source: String::new(),
        stats,
    }
}

// --------------------------------------------------------------------------- rows

fn get<'a>(row: &'a Value, key: &str) -> Option<&'a Value> {
    row.as_object()?.get(key)
}

/// Python truthiness: None/False/0/""/[]/{} are falsy.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) => true,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

/// Port of `_coerce_id` + `f"id:{...}"`: the index key for an id, rendered the way python's
/// f-string renders it, so the int `5` and the string `"5"` name the *same* entry as they do
/// there (`_index` builds the key by interpolation, not by type).
fn id_key(prefix: &str, value: Option<&Value>) -> Option<String> {
    let coerced = coerce_id(value?)?;
    Some(match coerced {
        Value::String(s) => format!("{prefix}{s}"),
        other => format!("{prefix}{other}"),
    })
}

/// Port of `_index`: a row is findable by either of its two ids, last writer wins.
fn index_rows<'a>(rows: &'a [Value]) -> Index<'a> {
    let mut idx: Index<'a> = HashMap::new();
    for r in rows {
        if let Some(k) = id_key("id:", get(r, "id")) {
            idx.insert(k, r);
        }
        if let Some(k) = id_key("lid:", get(r, "local_id")) {
            idx.insert(k, r);
        }
    }
    idx
}

/// Port of `_deref`: resolve a reference - a bare id or an `{"id", "local_id"}` pair - to a row.
fn deref<'a>(reference: Option<&'a Value>, idx: &Index<'a>) -> Option<&'a Value> {
    let reference = reference?;
    if !truthy(Some(reference)) {
        return None;
    }
    if reference.is_object() {
        if let Some(row) = id_key("id:", get(reference, "id")).and_then(|k| idx.get(&k).copied()) {
            return Some(row);
        }
        return id_key("lid:", get(reference, "local_id")).and_then(|k| idx.get(&k).copied());
    }
    let rendered = coerce_id(reference).map(|c| match c {
        Value::String(s) => s,
        other => other.to_string(),
    })?;
    // Python's `idx.get(f"id:{cid}") or idx.get(f"lid:{cid}")`: a falsy row falls through.
    if let Some(row) = idx
        .get(&format!("id:{rendered}"))
        .copied()
        .filter(|r| truthy(Some(*r)))
    {
        return Some(row);
    }
    idx.get(&format!("lid:{rendered}")).copied()
}

/// Port of `_entity_key`: `f"{id}/{local_id}"` with each half blank when absent, and `""` for
/// a falsy row. Note `"5/"` and `"/145"` are real keys, not degenerate ones.
fn entity_key(row: Option<&Value>) -> String {
    if !truthy(row) {
        return String::new();
    }
    let row = row.unwrap();
    let part = |key: &str| -> String {
        match get(row, key).and_then(|v| coerce_id(v)) {
            Some(Value::String(s)) => s,
            Some(other) => other.to_string(),
            None => String::new(),
        }
    };
    format!("{}/{}", part("id"), part("local_id"))
}

/// Port of `_text`.
fn text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.trim().to_string(),
        None | Some(Value::Null) | Some(Value::Bool(_)) => String::new(),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(i) => i.to_string(),
            None => match n.as_f64() {
                Some(f) if f.is_finite() && f.fract() == 0.0 => (f as i64).to_string(),
                Some(f) if f.is_finite() => format!("{f}"),
                _ => String::new(),
            },
        },
        Some(_) => String::new(),
    }
}

/// `next((_text(i.get(field)) for i in idents if _text(i.get(field))), "")`
fn first_text(idents: &[&Value], field: &str) -> String {
    idents
        .iter()
        .map(|i| text(get(*i, field)))
        .find(|t| !t.is_empty())
        .unwrap_or_default()
}

/// Python's `int(x)` for the values a port column holds; None stands in for the
/// TypeError/ValueError python raises and the caller turns into 22.
fn py_int(value: &Value) -> Option<i64> {
    match value {
        Value::Bool(b) => Some(i64::from(*b)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        Value::Number(n) => n.as_i64().or_else(|| {
            n.as_f64()
                .filter(|f| f.is_finite())
                .map(|f| f.trunc() as i64)
        }),
        _ => None,
    }
}

/// `int(next((c.get("port") for c in cfgs if c.get("port")), 22))`, then `port if port > 0
/// else 22`. The frozen model stores a u16, so an absurd port saturates rather than wrapping;
/// no real Termius port comes close.
fn port_of(cfgs: &[&Value]) -> u16 {
    let raw = cfgs
        .iter()
        .filter_map(|c| get(*c, "port"))
        .find(|v| truthy(Some(*v)));
    let port = match raw.map(py_int) {
        None => 22,
        Some(None) => 22,
        Some(Some(p)) => p,
    };
    let port = if port > 0 { port } else { 22 };
    port.clamp(0, u16::MAX as i64) as u16
}

fn cfg_identity<'a>(
    cfg: &'a Value,
    identities: &Index<'a>,
    identity_by_cfg: &HashMap<String, &'a Value>,
) -> Option<&'a Value> {
    deref(get(cfg, "identity"), identities)
        .or_else(|| deref(identity_by_cfg.get(&entity_key(Some(cfg))).copied(), identities))
}

/// The host's group, then each parent up to the root, nearest first.
fn group_chain<'a>(row: &'a Value, groups: &Index<'a>) -> Vec<&'a Value> {
    let mut chain: Vec<&'a Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut current = deref(get(row, "group"), groups);
    while let Some(group) = current {
        if !seen.insert(entity_key(Some(group))) {
            break;
        }
        chain.push(group);
        current = deref(get(group, "parent_group"), groups);
    }
    chain
}

/// `hosts_with_proxy` is counted in the host loop, where the config chain is already resolved.

// --------------------------------------------------------------------------- text

/// Port of `model.expand_packed_ipv4`.
fn expand_packed_ipv4(value: &str) -> String {
    if value.is_empty() || !value.is_ascii() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return value.to_string();
    }
    // An over-long digit string cannot be a packed address; python reaches the same answer
    // with arbitrary-precision ints.
    let Ok(packed) = value.parse::<u64>() else {
        return value.to_string();
    };
    if packed > 0xFFFF_FFFF {
        return value.to_string();
    }
    format!(
        "{}.{}.{}.{}",
        (packed >> 24) & 0xFF,
        (packed >> 16) & 0xFF,
        (packed >> 8) & 0xFF,
        packed & 0xFF
    )
}

/// Port of `model.slug`: `_SLUG_STRIP = re.compile(r"[^\w.-]+")` collapses each run of
/// non-word characters to one `_`, then the edges are trimmed and the result capped at 64.
fn slug(value: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut run = false;
    for c in value.trim().chars() {
        if c.is_alphanumeric() || c == '_' || c == '.' || c == '-' {
            if run {
                out.push('_');
                run = false;
            }
            out.push(c);
        } else {
            run = true;
        }
    }
    if run {
        out.push('_');
    }
    let stripped = out.trim_matches('_');
    let chosen = if stripped.is_empty() { fallback } else { stripped };
    chosen.chars().take(64).collect()
}

/// Port of `AliasAllocator`. Both alias passes share one allocator in python; only the
/// primary pass is reproduced here because the ASCII pass is never printed.
#[derive(Default)]
struct AliasAllocator {
    used: HashSet<String>,
}

impl AliasAllocator {
    fn allocate(&mut self, root: &str) -> String {
        let mut candidate = root.to_string();
        let mut n = 2;
        while self.used.contains(&candidate) {
            candidate = format!("{root}-{n}");
            n += 1;
        }
        self.used.insert(candidate.clone());
        candidate
    }

    fn take(&mut self, base: &str) -> String {
        let root = slug(base, "host");
        self.allocate(&root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(pairs: &[(&str, Value)]) -> HashMap<String, Value> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
    }

    fn tables(entries: &[(&str, Vec<HashMap<String, Value>>)]) -> Tables {
        Tables {
            tables: entries
                .iter()
                .map(|(name, rows)| (name.to_string(), rows.clone()))
                .collect(),
            ..Default::default()
        }
    }

    fn dec() -> Decryptor {
        use base64::Engine as _;
        Decryptor::from_base64(
            &base64::engine::general_purpose::STANDARD.encode([3u8; 32]),
        )
        .expect("key")
    }

    #[test]
    fn packed_integers_become_dotted_quads() {
        assert_eq!(expand_packed_ipv4("3221226008"), "192.0.2.24");
        assert_eq!(expand_packed_ipv4("0"), "0.0.0.0");
        assert_eq!(expand_packed_ipv4("4294967295"), "255.255.255.255");
        assert_eq!(expand_packed_ipv4("4294967296"), "4294967296", "out of range");
        assert_eq!(expand_packed_ipv4("10.10.50.111"), "10.10.50.111");
        assert_eq!(expand_packed_ipv4(""), "");
        assert_eq!(expand_packed_ipv4("host-1"), "host-1");
        assert_eq!(expand_packed_ipv4("１２３"), "１２３", "unicode digits are not ascii");
        let far_big = "9".repeat(30);
        assert_eq!(expand_packed_ipv4(&far_big), far_big, "far beyond u32 is left alone");
    }

    #[test]
    fn text_matches_the_python_rules() {
        assert_eq!(text(Some(&json!("  pad  "))), "pad");
        assert_eq!(text(Some(&json!(true))), "");
        assert_eq!(text(Some(&json!(false))), "");
        assert_eq!(text(Some(&Value::Null)), "");
        assert_eq!(text(None), "");
        assert_eq!(text(Some(&json!(42))), "42");
        assert_eq!(text(Some(&json!(42.0))), "42", "integral floats print as ints");
        assert_eq!(text(Some(&json!(42.5))), "42.5");
        assert_eq!(text(Some(&json!([1]))), "", "V8 oddballs print as empty");
        assert_eq!(text(Some(&json!({"a": 1}))), "");
    }

    #[test]
    fn slug_and_allocator_reproduce_python() {
        assert_eq!(slug("web server", "host"), "web_server");
        // \w is Unicode, so CJK survives; only the punctuation runs collapse.
        assert_eq!(slug("cce-<中文>-192.0.2.1", "host"), "cce-_中文_-192.0.2.1");
        assert_eq!(slug("  __x__  ", "host"), "x");
        assert_eq!(slug("", "host"), "host");
        assert_eq!(slug("...", "host"), "...", "dots survive, they are word-ish");
        assert_eq!(slug(&"a".repeat(80), "host").chars().count(), 64);

        let mut alloc = AliasAllocator::default();
        assert_eq!(alloc.take("web"), "web");
        assert_eq!(alloc.take("web"), "web-2");
        assert_eq!(alloc.take("web"), "web-3");
        assert_eq!(alloc.take(""), "host", "an empty name falls back");
        assert_eq!(alloc.take(""), "host-2");
        // A derived name can never steal a name another host wanted for itself.
        assert_eq!(alloc.take("host-2"), "host-2-2");
    }

    #[test]
    fn entity_keys_and_ids_follow_python() {
        assert_eq!(entity_key(None), "");
        assert_eq!(entity_key(Some(&json!({}))), "");
        assert_eq!(entity_key(Some(&json!({"id": 5, "local_id": "a"}))), "5/a");
        assert_eq!(entity_key(Some(&json!({"id": "5"}))), "5/");
        assert_eq!(entity_key(Some(&json!({"local_id": 145.0}))), "/145");
        assert_eq!(entity_key(Some(&json!({"id": true}))), "/");
        // `_index` interpolates, so int 5 and string "5" are the same index key there...
        let rows = vec![json!({"id": 5, "v": "first"}), json!({"id": "5", "v": "second"})];
        let idx = index_rows(&rows);
        assert_eq!(idx.len(), 1);
        assert_eq!(idx["id:5"]["v"], json!("second"), "later row wins");
    }

    #[test]
    fn deref_resolves_bare_ids_and_reference_dicts() {
        let rows = vec![json!({"id": 7, "local_id": "L", "v": 1})];
        let idx = index_rows(&rows);
        assert_eq!(deref(Some(&json!(7)), &idx).unwrap()["v"], json!(1));
        assert_eq!(deref(Some(&json!("L")), &idx).unwrap()["v"], json!(1));
        assert_eq!(deref(Some(&json!({"id": 7})), &idx).unwrap()["v"], json!(1));
        assert_eq!(deref(Some(&json!({"local_id": "L"})), &idx).unwrap()["v"], json!(1));
        assert!(deref(Some(&json!({"id": 8})), &idx).is_none());
        assert!(deref(Some(&json!("")), &idx).is_none(), "falsy refs resolve to nothing");
        assert!(deref(Some(&json!({})), &idx).is_none());
        assert!(deref(None, &idx).is_none());
    }

    #[test]
    fn ports_follow_python_semantics() {
        let zero = json!({"port": 0});
        let text_port = json!({"port": "2222"});
        let cfgs: Vec<&Value> = vec![&zero, &text_port];
        assert_eq!(port_of(&cfgs), 2222, "falsy ports are skipped, strings parse");

        let nonsense = json!({"port": "nonsense"});
        let cfgs: Vec<&Value> = vec![&nonsense];
        assert_eq!(port_of(&cfgs), 22, "ValueError falls back to 22");

        let truncated = json!({"port": 22.9});
        let cfgs: Vec<&Value> = vec![&truncated];
        assert_eq!(port_of(&cfgs), 22, "int() truncates");

        let negative = json!({"port": -1});
        let cfgs: Vec<&Value> = vec![&negative];
        assert_eq!(port_of(&cfgs), 22, "non-positive falls back");

        let absent = json!({});
        let cfgs: Vec<&Value> = vec![&absent];
        assert_eq!(port_of(&cfgs), 22);

        let too_big = json!({"port": 70000});
        let cfgs: Vec<&Value> = vec![&too_big];
        assert_eq!(port_of(&cfgs), u16::MAX, "saturates instead of wrapping");
    }

    #[test]
    fn build_model_resolves_the_documented_three_hops() {
        let t = tables(&[
            (
                "hosts",
                vec![
                    row(&[
                        ("id", json!("1")),
                        ("local_id", json!("h1")),
                        ("label", json!("Web Server")),
                        ("address", json!("3221226008")),
                        ("ssh_config", json!({"id": 10})),
                        ("group", json!({"local_id": "g1"})),
                    ]),
                    // Same label as the first: the allocator must suffix it.
                    row(&[
                        ("id", json!("2")),
                        ("local_id", json!("h2")),
                        ("label", json!("Web Server")),
                        ("address", json!("10.0.0.5")),
                    ]),
                    // No label, no config, no identity: inherits username from the group, and
                    // is labelled by its address.
                    row(&[
                        ("id", json!("3")),
                        ("local_id", json!("h3")),
                        ("address", json!("grp.example")),
                        ("group", json!({"local_id": "g1"})),
                    ]),
                ],
            ),
            (
                "ssh_configs",
                vec![
                    row(&[("id", json!(10)), ("identity", json!({"id": 100}))]),
                    row(&[("id", json!(12)), ("identity", json!({"local_id": "i3"}))]),
                ],
            ),
            (
                "ssh_identities",
                vec![
                    row(&[
                        ("id", json!(100)),
                        ("username", json!("root")),
                        ("password", json!("  ")),
                        ("ssh_key", json!({"id": 200})),
                    ]),
                    row(&[("local_id", json!("i3")), ("username", json!("groupuser"))]),
                ],
            ),
            (
                "keys",
                vec![
                    row(&[
                        ("id", json!(200)),
                        ("local_id", json!("k1")),
                        ("label", json!("id_ed25519")),
                        ("private_key", json!("PEM")),
                        ("passphrase", json!("pw")),
                    ]),
                    row(&[
                        ("id", json!(201)),
                        ("local_id", json!("k2")),
                        ("label", json!("orphan")),
                        ("private_key", json!("PEM2")),
                    ]),
                    // No private material at all: not a key anyone can export.
                    row(&[("id", json!(202)), ("label", json!("public only"))]),
                ],
            ),
            (
                "groups",
                vec![
                    row(&[
                        ("id", json!(5)),
                        ("local_id", json!("g1")),
                        ("label", json!("Servers")),
                        ("ssh_config", json!({"id": 12})),
                        ("parent_group", json!({"id": 6})),
                    ]),
                    row(&[("id", json!(6)), ("local_id", json!("g2")), ("label", json!("Clients"))]),
                ],
            ),
            (
                "tags",
                vec![
                    row(&[("id", json!(7)), ("local_id", json!("t1")), ("label", json!("web"))]),
                    row(&[("id", json!(8)), ("local_id", json!("t2")), ("label", json!("prod"))]),
                ],
            ),
            (
                "tag_hosts",
                vec![
                    row(&[("tag", json!({"id": 7})), ("host", json!({"id": "1"}))]),
                    row(&[("tag", json!({"id": 8})), ("host", json!({"id": "1"}))]),
                    row(&[("tag", json!({"id": 7})), ("host", json!({"id": "1"}))]),
                    row(&[("tag", json!({"id": 9})), ("host", json!({"id": "2"}))]),
                ],
            ),
            ("known_hosts", vec![
                row(&[("hostnames", json!("a,b")), ("key", json!("ssh-ed25519 AAAA"))]),
                row(&[("hostnames", json!("c")), ("key", json!(""))]),
            ]),
            ("pf_rules", vec![row(&[("label", json!("f"))])]),
        ]);

        let model = build_model(&t, &dec());

        // Alias order: "grp.example" < "Web_Server" < "Web_Server-2" (compared lowercased).
        let labels: Vec<&str> = model.hosts.iter().map(|h| h.label.as_str()).collect();
        assert_eq!(labels, ["", "Web Server", "Web Server"]);
        assert_eq!(model.hosts[0].address, "grp.example");
        assert_eq!(model.hosts[1].address, "192.0.2.24", "packed address expanded");
        assert_eq!(model.hosts[2].address, "10.0.0.5");

        let first = model.hosts.iter().find(|h| h.id == "1/h1").unwrap();
        assert_eq!(first.username, "root", "host --config--> identity");
        assert_eq!(first.group, "Clients/Servers", "chain is root-first, joined");
        assert_eq!(first.tags, ["prod", "web"], "deduped and sorted");
        assert_eq!(first.port, 22, "no config sets a port");
        assert_eq!(first.key.as_ref().unwrap().label, "id_ed25519");
        assert_eq!(first.password.as_deref(), Some(""), "blank password is not a password");

        let inherited = model.hosts.iter().find(|h| h.id == "3/h3").unwrap();
        assert_eq!(inherited.username, "groupuser", "falls through to the group config");
        assert!(inherited.key.is_none());

        assert_eq!(model.keys.len(), 2, "a key with no private material is not a key");
        assert_eq!(model.keys[0].id, "200/k1");
        assert_eq!(model.keys[0].private_key.as_deref(), Some("PEM\n"), "newline added");
        assert!(model.keys[0].has_passphrase);
        assert!(model.keys[0].linked, "used by host 1");
        assert!(!model.keys[1].linked);
        assert!(!model.keys[1].has_passphrase);

        let stats: Vec<(String, Value)> = model.stats.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let names: Vec<&str> = stats.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "hosts",
                "keys",
                "keys_linked",
                "keys_orphaned",
                "hosts_with_key",
                "hosts_with_password",
                "hosts_with_proxy",
                "hosts_without_label",
                "forwards",
                "hosts_with_tags",
                "known_hosts"
            ]
        );
        let at = |k: &str| model.stats[k].as_u64().unwrap();
        assert_eq!(at("hosts"), 3);
        assert_eq!(at("keys"), 2);
        assert_eq!(at("keys_linked"), 1);
        assert_eq!(at("keys_orphaned"), 1);
        assert_eq!(at("hosts_with_key"), 1);
        assert_eq!(at("hosts_with_password"), 0);
        assert_eq!(at("hosts_with_proxy"), 0);
        assert_eq!(at("hosts_without_label"), 1);
        assert_eq!(at("forwards"), 1);
        assert_eq!(at("hosts_with_tags"), 1);
        assert_eq!(at("known_hosts"), 1);
    }

    #[test]
    fn join_table_identities_fill_in_when_configs_have_none() {
        let t = tables(&[
            ("hosts", vec![row(&[
                ("id", json!("h")),
                ("label", json!("j")),
                ("ssh_config", json!({"local_id": "c1"})),
            ])]),
            ("ssh_configs", vec![row(&[("local_id", json!("c1"))])]),
            ("ssh_identities", vec![row(&[("local_id", json!("i9")), ("username", json!("linkeduser"))])]),
            ("ssh_config_identities", vec![row(&[
                ("ssh_config", json!({"local_id": "c1"})),
                ("identity", json!({"local_id": "i9"})),
            ])]),
        ]);
        let model = build_model(&t, &dec());
        assert_eq!(model.hosts[0].username, "linkeduser");
    }
}
