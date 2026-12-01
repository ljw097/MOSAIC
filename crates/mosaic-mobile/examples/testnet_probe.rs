//! Checks the built-in public testnet from this machine: for each authority, whether its port answers, whether it
//! returns a valid signed node list, and how many nodes of each kind it lists. Then whether a client could build a
//! path (gateway, 3 mix layers, exit).
//!
//!     cargo run --release -p mosaic-mobile --example testnet_probe
//!
//! Exit code 0 = a client can connect, 1 = not yet (see the output for why).

use std::time::{Duration, Instant};

use mosaic_core::directory::{Consensus, NUM_LAYERS};
use mosaic_net::directory_net::{fetch_consensus, AuthoritySpec};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[path = "../../mosaic-cli/src/network.rs"]
#[allow(dead_code)]
mod network;

fn census(c: &Consensus) -> String {
    let layers: Vec<String> = (0..NUM_LAYERS).map(|i| c.layer(i).len().to_string()).collect();
    format!(
        "{} nodes: gateways {}, mixes per layer {}, exits {}, .mosaic services {}",
        c.nodes.len(),
        c.by_role("gateway").len(),
        layers.join("/"),
        c.by_role("exit").len(),
        c.services.len()
    )
}

#[tokio::main]
async fn main() {
    let n = &network::TESTNET;
    println!("MOSAIC {} probe ({} authorities, threshold {})", n.name, n.authorities.len(), n.threshold);
    if n.expired() {
        println!("! the built-in authority list has expired; this build is out of date");
    }
    let mut specs = vec![];
    for s in n.authorities {
        match AuthoritySpec::parse(s) {
            Ok(a) => specs.push(a),
            Err(e) => println!("! bad built-in entry {s}: {e}"),
        }
    }
    let mut answered = 0;
    for a in &specs {
        println!("\n[{}:{}]", a.host, a.port);
        let t = Instant::now();
        match timeout(Duration::from_secs(10), TcpStream::connect((a.host.as_str(), a.port))).await {
            Ok(Ok(_)) => println!("  TCP       OK ({} ms)", t.elapsed().as_millis()),
            Ok(Err(e)) => {
                println!("  TCP       FAIL: {e}  (server down, or a firewall blocks port {})", a.port);
                continue;
            }
            Err(_) => {
                println!("  TCP       FAIL: no answer in 10 s  (a firewall probably drops port {})", a.port);
                continue;
            }
        }
        match timeout(Duration::from_secs(45), fetch_consensus(std::slice::from_ref(a), 1)).await {
            Ok(Ok(c)) => {
                answered += 1;
                println!("  node list OK, signature valid");
                println!("  {}", census(&c));
            }
            Ok(Err(e)) => println!("  node list FAIL: {e}"),
            Err(_) => println!("  node list FAIL: connected, but no answer in 45 s (the authority accepts the connection and never replies)"),
        }
    }
    println!();
    if answered == 0 {
        println!("RESULT: no authority answered from this network. Clients here cannot join.");
        std::process::exit(1);
    }
    match timeout(Duration::from_secs(30), fetch_consensus(&specs, n.threshold)).await {
        Ok(Ok(c)) if c.usable() => {
            println!("RESULT: OK. A client can build paths ({}).", census(&c));
        }
        Ok(Ok(c)) => {
            println!("RESULT: authorities answer, but there are not enough nodes for a path yet.");
            println!(
                "        need >= 1 gateway, >= 1 mix in each of {NUM_LAYERS} layers, >= 1 exit; have {}",
                census(&c)
            );
            std::process::exit(1);
        }
        Ok(Err(e)) => {
            println!("RESULT: FAIL building the consensus: {e}");
            std::process::exit(1);
        }
        Err(_) => {
            println!("RESULT: FAIL: timed out building the consensus");
            std::process::exit(1);
        }
    }
}
