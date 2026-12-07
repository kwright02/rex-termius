//! Built-in demo data (Python's `demo_mode` masks the real vault; the Rust
//! binary must not touch the vault in demo mode, so it ships fixed fixtures).

use crate::vault::{Host, KeyEntry};

#[allow(clippy::too_many_arguments)]
fn host(
    id: &str,
    label: &str,
    address: &str,
    port: u16,
    username: &str,
    group: &str,
    tags: &[&str],
    key: Option<(&str, &str)>,
    password: Option<&str>,
) -> Host {
    Host {
        id: id.to_string(),
        label: label.to_string(),
        address: address.to_string(),
        port,
        username: username.to_string(),
        group: group.to_string(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
        key: key.map(|(kid, klabel)| KeyEntry {
            id: kid.to_string(),
            label: klabel.to_string(),
            private_key: None,
            passphrase: None,
            has_passphrase: true,
            linked: true,
        }),
        password: password.map(|p| p.to_string()),
    }
}

/// A deliberately mixed set: name lengths from 4 to 41 characters so the
/// card-alignment invariants get exercised, nested groups, tags, keys,
/// passwords, and a couple of port-less (port 0 → 22) hosts.
pub fn demo_hosts() -> Vec<Host> {
    let mut hosts = vec![
        host("demo-1", "build", "build01.internal", 22, "builder", "work/linux",
            &["ci", "rust"], Some(("k1", "id_ed25519")), None),
        host("demo-2", "db-primary", "10.4.1.21", 5432, "postgres", "work/db",
            &["db", "prod"], Some(("k2", "infra-deploy")), Some("s3cret-pass")),
        host("demo-3", "db-replica-eu-west-1-postgres-cluster-0001", "10.4.1.22", 0,
            "postgres", "work/db", &["db", "staging"], None, Some("hunter2")),
        host("demo-4", "edge", "edge.edge-lab.dev", 22, "admin", "lab",
            &["net"], None, None),
        host("demo-5", "grafana-box", "grafana.lab", 22, "grafana", "lab/monitoring",
            &["metrics", "net"], Some(("k3", "grafana-key")), None),
        host("demo-6", "jumphost", "bastion.internal", 2222, "jump", "work/linux",
            &["prod", "ssh"], Some(("k4", "bastion")), None),
        host("demo-7", "k8s", "k8s.example.com", 22, "root", "work/k8s",
            &["prod", "k8s"], None, Some("t0ken")),
        host("demo-8", "localhost", "127.0.0.1", 22, "", "lab", &[], None, None),
        host("demo-9", "nanopi-neo-lan-01", "192.168.4.19", 22, "pi", "lab",
            &["arm", "net"], Some(("k5", "pi")), None),
        host("demo-10", "workstation", "192.168.1.50", 22, "Tim", "work/linux",
            &["dev"], None, None),
        host("demo-11", "x", "10.0.0.9", 22, "root", "", &["misc"], None, None),
        host("demo-12", "zip-code-relay-for-long-distance-builds", "zip.internal", 22,
            "ci", "work/linux", &["ci"], Some(("k6", "ci-deploy")), None),
    ];
    hosts.sort_by(|a, b| {
        let ka = label_of(a).to_lowercase();
        let kb = label_of(b).to_lowercase();
        ka.cmp(&kb)
    });
    hosts
}

/// Python `h["label"] or h["address"] or ""`.
pub fn label_of(h: &Host) -> String {
    if !h.label.is_empty() {
        h.label.clone()
    } else {
        h.address.clone()
    }
}
