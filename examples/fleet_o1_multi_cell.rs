//! Spin up an 8-node heterogeneous O1 & 6G testbed (`O-DU`, `O-CU`, `6G LEO NTN`, `6G ISAC`)
//! in a single async Rust process, step the Keplerian LEO pass into Earth-umbra eclipse,
//! and inspect NMDA `<operational>` telemetry + RFC 7952 causal write provenance.
//!
//! Run with:
//!   `cargo run --example fleet_o1_multi_cell`

use o1_netconfd_rs::rpc::{handle_rpc, NETCONF_BASE_NS};
use o1_netconfd_rs::sdk::spawn_o1_fleet;
use o1_netconfd_rs::advance_leo_orbital_step;
use std::collections::HashMap;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join(format!("o1-fleet-demo-{}", std::process::id()));
    let mut users = HashMap::new();
    users.insert("smo".to_string(), "smopass".to_string());

    let mut fleet = spawn_o1_fleet(&dir, "127.0.0.1", 0, 8, users).await?;
    println!(
        "Spawned {} independent O1 + 6G NETCONF nodes in one process:",
        fleet.nodes.len()
    );
    for node in &fleet.nodes {
        println!(
            "  - {:<14} [{:?}] -> ssh://{}",
            node.node_id, node.archetype, node.ssh_addr
        );
    }

    // Advance node 2 (`ntn-leo-002`, `ntn-leo-3`) into Earth-umbra eclipse (`SoC=28%`)
    let pass = advance_leo_orbital_step(
        &fleet.engines()[2],
        &fleet.radios()[2],
        "ntn-leo-3",
        "LEO",
        550,
        10,
        22.0,
        true,
        28,
        "demo-step-1",
    )
    .await?;
    println!(
        "\nLEO pass step -> el={:.1} deg, slant={} km, RTT={} ms, Doppler={:+} Hz, AOS={}",
        pass.elevation_deg,
        pass.slant_range_km,
        pass.rtt_ms,
        pass.doppler_shift_hz,
        pass.feeder_link_aos
    );

    let nmda_query = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"1\">\
           <get-data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-nmda\">\
             <datastore>ds:operational</datastore>\
             <with-provenance/>\
           </get-data>\
         </rpc>"
    );
    let ntn_reply = handle_rpc(&nmda_query, &fleet.engines()[2], "smo", 1, None).await;
    let isac_reply = handle_rpc(&nmda_query, &fleet.engines()[3], "smo", 1, None).await;
    println!(
        "NTN <operational> records sat-obc eclipse autonomy: {}",
        ntn_reply.reply_xml.contains("o1p:owner=\"sat-obc\"")
            && ntn_reply.reply_xml.contains("<feederLinkState>LOS_BLACKOUT</feederLinkState>")
    );
    println!(
        "ISAC <operational> computes OFDM rangeResolutionCm: {}",
        isac_reply.reply_xml.contains("<rangeResolutionCm>150</rangeResolutionCm>")
    );

    fleet.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
