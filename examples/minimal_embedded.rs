//! Embed a crash-consistent O-RAN O1 / NETCONF server in ~15 lines of Rust.
//!
//! Run with:
//!   `cargo run --example minimal_embedded`

use o1_netconfd_rs::sdk::O1ServerBuilder;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join("o1-netconfd-example");
    let server = O1ServerBuilder::new(dir.join("state.json"))
        .strict_persist_owner(true)
        .with_ssh_user("smo", "smopass")
        .with_ssh_user("rapp-energy", "rapppass")
        .ssh_listen("127.0.0.1:18830")
        .build()?;

    println!("Embedded O1 NETCONF server listening on ssh://127.0.0.1:18830 (subsystem: netconf)");
    server.serve().await
}
