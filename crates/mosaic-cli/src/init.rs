//! `mosaic init <역할>`: 키(0600)와 주석이 달린 설정 파일을 만들고, 다음에 실행할 명령을 알려 준다.

use std::path::{Path, PathBuf};

use mosaic_core::crypto as C;
use mosaic_net::directory_net::{write_private, NodeKeys};
use mosaic_net::endpoint::EndpointKeys;
use mosaic_net::service::ServiceKeys;
use mosaic_net::NetError;

pub struct InitArgs {
    pub kind: String,
    pub dir: PathBuf,
    pub role: Option<String>,
    pub public_host: Option<String>,
    pub listen: Option<String>,
    pub authority: Vec<String>,
    pub threshold: Option<usize>,
    /// `--authority`가 없을 때 설정 파일이 붙을 망: "testnet" | "none"
    pub network: String,
    pub target: Option<String>,
    pub domain: Option<String>,
    pub backend: Vec<String>,
    pub force: bool,
}

fn q(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into()) // TOML 기본 문자열과 JSON 문자열의 이스케이프가 호환된다
}

fn arr(v: &[String]) -> String {
    format!("[{}]", v.iter().map(|s| q(s)).collect::<Vec<_>>().join(", "))
}

fn authorities_block(a: &[String], threshold: Option<usize>, network: &str) -> String {
    if a.is_empty() && network == "testnet" {
        let n = &crate::network::TESTNET;
        let mut s = format!(
            "# Network: the public MOSAIC testnet, whose authorities are built into this binary ({}).\n\
             # To join another network instead, set network = \"none\" and list its authorities:\n\
             # authority = [\"dir1.example.org:7000:<pubkey-hex>\", \"dir2.example.org:7000:<pubkey-hex>\"]\n",
            crate::network::TESTNET_NOTICE
        );
        for spec in n.authorities {
            s += &format!("#   built in: {spec}\n");
        }
        s += "network = \"testnet\"\n";
        return s;
    }
    let mut s = String::from(
        "# Directory authorities (host:port:pubkey), as announced by your network. Use 3+ independent operators.\n",
    );
    if a.is_empty() {
        s += "# authority = [\"dir1.example.org:7000:<pubkey-hex>\", \"dir2.example.org:7000:<pubkey-hex>\"]\n";
    } else {
        s += &format!("authority = {}\n", arr(a));
    }
    let t = threshold.unwrap_or(a.len().max(1) / 2 + 1); // 과반수
    s += &format!("# How many authorities must agree on a node before it is used\nthreshold = {t}\n");
    if a.is_empty() {
        s += "network = \"none\"\n";
    }
    s
}

fn write_new(path: &Path, text: &str, force: bool) -> Result<(), NetError> {
    if path.exists() && !force {
        return Err(NetError::Other(format!("{} already exists (use --force to overwrite)", path.display())));
    }
    write_private(path, text.as_bytes())
}

pub fn run(a: InitArgs) -> Result<(), NetError> {
    std::fs::create_dir_all(&a.dir)?;
    let dir = a.dir.canonicalize().unwrap_or(a.dir.clone());
    let key = dir.join(format!("{}.key", a.kind));
    let cfg = dir.join(format!("{}.toml", a.kind));
    if key.exists() && !a.force {
        return Err(NetError::Other(format!("{} already exists (use --force to overwrite)", key.display())));
    }
    let keyq = q(&key.to_string_lossy());
    let mut next = vec![];
    let body = match a.kind.as_str() {
        "authority" => {
            let (sk, pk) = C::ed_keygen();
            write_private(&key, hex::encode(*sk).as_bytes())?;
            let listen = a.listen.unwrap_or_else(|| "0.0.0.0:7000".into());
            let port = listen.rsplit_once(':').map_or("7000", |x| x.1);
            let host = a.public_host.clone().unwrap_or_else(|| "<public-host>".into());
            next.push(format!("Give clients and nodes this authority spec:  {host}:{port}:{}", hex::encode(pk)));
            format!("# MOSAIC directory authority\nkey = {keyq}\nlisten = {}\n{}# Max nodes per public /24 (IPv6 /48) network; 0 = unlimited\nmax-per-subnet = 2\n# Optional allowlist: one node identity public key (hex) per line; other nodes are refused\n# allowlist = \"/etc/mosaic/allowlist.txt\"\n# Nodes must be reachable from here: before admitting one, the authority connects to its address.\n# Sybil resistance: new identities per hour, probes (seconds; uptime and liveness), node history file\n# max-new-per-hour = 30\n# probe-interval = 600\n# state = \"/var/lib/mosaic/authority.state.json\"\n# IP-to-ASN table (iptoasn.com ip2asn-combined.tsv): one network operator = one independence group\n# asn-db = \"/var/lib/mosaic/ip2asn-combined.tsv\"\n# max-per-asn = 0\n# Accept nodes on private/loopback addresses (test networks only)\n# allow-private-hosts = true\n# Prometheus metrics (bind to loopback or an internal network only)\n# metrics = \"127.0.0.1:9100\"\n",
                    q(&listen), a.public_host.as_deref().map(|h| format!("public-host = {}\n", q(h))).unwrap_or_default())
        }
        "node" => {
            let role = a.role.clone().unwrap_or_else(|| "mix".into());
            if !["gateway", "mix", "exit"].contains(&role.as_str()) {
                return Err(NetError::Other("--role must be gateway, mix or exit".into()));
            }
            let k = NodeKeys::load_or_create(&key)?;
            next.push(format!("node id: {}", hex::encode(k.node_id())));
            format!("# MOSAIC {role} node\nrole = {}\nkey = {keyq}\nlisten = {}\n# Public IP address other nodes and clients connect to (a DNS name is resolved once at start;\n# descriptors carry the IP address)\n{}\n{}# Use the same family for all nodes you operate, so no path runs through only your nodes\n# family = \"my-org\"\n# Prometheus metrics (bind to loopback or an internal network only)\nmetrics = \"127.0.0.1:9101\"\n{}",
                    q(&role), q(a.listen.as_deref().unwrap_or("0.0.0.0:7100")),
                    a.public_host.as_deref().map(|h| format!("public-host = {}", q(h))).unwrap_or_else(|| "# public-host = \"node1.example.org\"".into()),
                    authorities_block(&a.authority, a.threshold, &a.network),
                    if role == "exit" { "# Exit only: send outbound connections through an HTTP CONNECT proxy\n# upstream-proxy = \"127.0.0.1:3128\"\n" } else { "" })
        }
        "client" => {
            std::fs::remove_file(&key).ok();
            format!("# MOSAIC client (browser + SOCKS5)\n{}# interactive (web, default) | balanced | paranoid (messaging, strongest adversary)\nprofile = \"interactive\"\nsocks = 9050\nbrowser-port = 8118\nlang = \"en\"\n# Open the MOSAIC browser in your default browser on start\nopen = true\n",
                    authorities_block(&a.authority, a.threshold, &a.network))
        }
        "serve" => {
            let k = ServiceKeys::load_or_create(&key)?;
            next.push(format!(
                "Your .mosaic address: http://{}/  (keep {} safe: it IS the address)",
                k.address(),
                key.display()
            ));
            format!("# .mosaic native service. Bind the backend to loopback only (Hosting Standard MHS-1 §4.1)\nkey = {keyq}\ntarget = {}\n{}profile = \"interactive\"\n",
                    q(a.target.as_deref().unwrap_or("127.0.0.1:8080")), authorities_block(&a.authority, a.threshold, &a.network))
        }
        "endpoint" => {
            let _ = EndpointKeys::load_or_create(&key)?;
            let domain =
                a.domain.clone().ok_or_else(|| NetError::Other("--domain is required for an endpoint".into()))?;
            let backends =
                if a.backend.is_empty() { vec!["443=127.0.0.1:8443".to_string()] } else { a.backend.clone() };
            next.push(format!(
                "Then publish {}/well-known.json at https://{domain}/.well-known/mosaic.json",
                dir.display()
            ));
            format!("# Multi-entry endpoint (your public server receives fragments from several exits and reassembles them)\nkey = {keyq}\ndomain = {}\nlisten = \"0.0.0.0\"\npublic-host = {}\n# Entry ports; 3 or more recommended (MHS-1 §3.4)\nports = \"7001,7002,7003\"\n# virtual-port=backend\nbackend = {}\nwell-known-out = {}\n",
                    q(&domain), q(a.public_host.as_deref().unwrap_or(&domain)), arr(&backends),
                    q(&dir.join("well-known.json").to_string_lossy()))
        }
        other => {
            return Err(NetError::Other(format!("unknown kind '{other}' (authority, node, client, serve, endpoint)")))
        }
    };
    write_new(&cfg, &body, a.force)?;
    println!("Created {}", cfg.display());
    if key.exists() {
        println!("Created {} (mode 0600)", key.display());
    }
    for n in next {
        println!("{n}");
    }
    println!("\nRun it with:\n    mosaic {} --config {}", a.kind, cfg.display());
    if a.authority.is_empty() && !["authority", "endpoint"].contains(&a.kind.as_str()) {
        if a.network == "testnet" && crate::network::TESTNET.published() {
            println!("(It joins the public testnet: {}.)", crate::network::TESTNET_NOTICE);
        } else if a.network == "testnet" {
            println!(
                "(This build has no public testnet authorities yet: add your network's authorities to {}.)",
                cfg.display()
            );
        } else {
            println!("(First add your network's authorities to {}.)", cfg.display());
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn args(kind: &str, dir: &Path) -> InitArgs {
        InitArgs {
            kind: kind.into(),
            dir: dir.into(),
            role: Some("mix".into()),
            public_host: Some("m1.example.org".into()),
            listen: None,
            authority: vec!["a:7000:aa".into(), "b:7000:bb".into(), "c:7000:cc".into()],
            threshold: None,
            network: "testnet".into(),
            target: None,
            domain: Some("shop.example".into()),
            backend: vec![],
            force: false,
        }
    }

    /// 만든 설정 파일이 실제로 해당 명령의 인자로 풀린다
    #[test]
    fn generated_configs_parse() {
        let d = std::env::temp_dir().join(format!("mosaic-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for kind in ["authority", "node", "client", "serve", "endpoint"] {
            run(args(kind, &d)).unwrap();
            let text = std::fs::read_to_string(d.join(format!("{kind}.toml"))).unwrap();
            let flags = crate::config::to_args(&text, kind).unwrap();
            assert!(!flags.is_empty(), "{kind}");
            if kind != "client" {
                assert!(flags.contains(&"--key".to_string()), "{kind}: {flags:?}");
            }
        }
        let node = crate::config::to_args(&std::fs::read_to_string(d.join("node.toml")).unwrap(), "node").unwrap();
        assert_eq!(node.iter().filter(|f| *f == "--authority").count(), 3);
        assert!(node.windows(2).any(|w| w == ["--threshold", "2"]));
        assert!(run(args("node", &d)).is_err(), "must not overwrite keys without --force");
    }

    /// --authority 없이 만든 설정: testnet이면 network = "testnet"만, none이면 예전처럼 빈 목록과 network = "none"
    #[test]
    fn configs_without_authorities_name_their_network() {
        let d = std::env::temp_dir().join(format!("mosaic-init-net-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut a = args("client", &d);
        a.authority.clear();
        run(a).unwrap();
        let flags = crate::config::to_args(&std::fs::read_to_string(d.join("client.toml")).unwrap(), "client").unwrap();
        assert!(flags.windows(2).any(|w| w == ["--network", "testnet"]), "{flags:?}");
        assert!(!flags.contains(&"--authority".to_string()) && !flags.contains(&"--threshold".to_string()));
        let mut a = args("client", &d);
        a.authority.clear();
        a.network = "none".into();
        a.force = true;
        run(a).unwrap();
        let flags = crate::config::to_args(&std::fs::read_to_string(d.join("client.toml")).unwrap(), "client").unwrap();
        assert!(flags.windows(2).any(|w| w == ["--network", "none"]), "{flags:?}");
    }
}
