//! Spin up an 8-node multi-cell O1 testbed (`O-DU` + `O-CU`) in a single async Rust process
//! and inspect NMDA `<operational>` telemetry with causal write provenance.
//!
//! Run with:
//!   `cargo run --example fleet_o1_multi_cell`

use o1_netconfd_rs::rpc::{handle_rpc, NETCONF_BASE_NS};
use o1_netconfd_rs::sdk::spawn_o1_fleet;
use std::collections::HashMap;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join(format!("o1-fleet-demo-{}", std::process::id()));
    let mut users = HashMap::new();
    users.insert("smo".to_string(), "smopass".to_string());

    let mut fleet = spawn_o1_fleet(&dir, "127.0.0.1", 0, 8, users).await?;
    println!("Spawned {} independent O1 NETCONF nodes in one process:", fleet.nodes.len());
    for node in &fleet.nodes {
        println!(
            "  - {:<14} [{:?}] -> ssh://{}",
            node.node_id, node.archetype, node.ssh_addr
        );
    }

    let nmda_query = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"1\">\
           <get-data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-nmda\">\
             <datastore>ds:operational</datastore>\
             <with-provenance/>\
           </get-data>\
         </rpc>"
    );
    let ocu_reply = handle_rpc(&nmda_query, &fleet.engines()[1], "smo", 1, None).await;
    println!(
        "\nSample O-CU <operational> includes NRCellCU + provenance: {}",
        ocu_reply.reply_xml.contains("NRCellCU") && ocu_reply.reply_xml.contains("o1p:owner")
    );

    fleet.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
