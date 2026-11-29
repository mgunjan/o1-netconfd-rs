//! Spin up a 9-node heterogeneous 6G testbed (GPU AI-RAN + Regenerative LEO NTN + 6G ISAC Sensing)
//! in a single lightweight Rust process and inspect NMDA `<operational>` telemetry.
//!
//! Run with:
//!   `cargo run --example fleet_6g_ntn_isac`

use o1_netconfd_rs::rpc::{handle_rpc, NETCONF_BASE_NS};
use o1_netconfd_rs::sdk::spawn_6g_fleet;
use std::collections::HashMap;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join(format!("o1-fleet-demo-{}", std::process::id()));
    let mut users = HashMap::new();
    users.insert("smo".to_string(), "smopass".to_string());

    let mut fleet = spawn_6g_fleet(&dir, "127.0.0.1", 0, 9, users).await?;
    println!("Spawned {} independent 6G O1 NETCONF nodes in one process:", fleet.nodes.len());
    for node in &fleet.nodes {
        println!(
            "  - {:<16} [{:?}] -> ssh://{}",
            node.node_id, node.archetype, node.ssh_addr
        );
    }

    // Query NMDA <operational> on a LEO NTN node (index 1) and a 6G ISAC node (index 2)
    let nmda_query = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"1\">\
           <get-data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-nmda\">\
             <datastore>ds:operational</datastore>\
             <with-provenance/>\
           </get-data>\
         </rpc>"
    );
    let ntn_reply = handle_rpc(&nmda_query, &fleet.engines()[1], "smo", 1, None).await;
    let isac_reply = handle_rpc(&nmda_query, &fleet.engines()[2], "smo", 1, None).await;

    println!("\nSample LEO NTN <operational> includes AOS link telemetry: {}", ntn_reply.reply_xml.contains("AOS_CONNECTED"));
    println!("Sample 6G ISAC <operational> includes radar target telemetry: {}", isac_reply.reply_xml.contains("activeTargets"));

    fleet.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
