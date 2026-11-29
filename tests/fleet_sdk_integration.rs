//! End-to-end integration tests for `O1ServerBuilder`, custom YANG 1.1 modules,
//! executable 6G NTN/ISAC physics (`src/physics_6g.rs`), `spawn_o1_fleet`, and the
//! loopback SSH2 wire harness in `dashboard.rs`.

use o1_netconfd_rs::datastore::{ISAC_6G_NS, NTN_6G_NS};
use o1_netconfd_rs::rpc::{
    build_server_hello, handle_rpc, CAP_TXID, CAP_WITH_PROVENANCE, NETCONF_BASE_NS,
};
use o1_netconfd_rs::{
    advance_leo_orbital_step, spawn_o1_fleet, FleetNodeArchetype, O1ServerBuilder,
    Physics6gSubscriber,
};
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::tempdir;

#[tokio::test]
async fn custom_yang_module_and_author_namespaces_carry_clean_provenance() {
    let hello = build_server_hello(1);
    // Verify zero unregistered IETF, 3GPP, or O-RAN capability URNs
    assert!(hello.contains(CAP_WITH_PROVENANCE));
    assert!(hello.contains(CAP_TXID));
    assert!(hello.contains("urn:mgunjan:o1-netconfd-rs:6g-ntn?module=mgunjan-6g-ntn"));
    assert!(hello.contains("urn:mgunjan:o1-netconfd-rs:6g-isac?module=mgunjan-6g-isac"));
    assert!(!hello.contains("urn:3gpp:"));
    assert!(!hello.contains("urn:o-ran:"));
    assert!(!hello.contains("urn:ietf:params:netconf:capability:with-provenance"));
    assert!(!hello.contains("urn:ietf:params:netconf:capability:txid"));

    let dir = tempdir().unwrap();
    let srv = O1ServerBuilder::new(dir.path().join("state.json"))
        .strict_persist_owner(true)
        .with_yang_module(
            r#"
            module mgunjan-ru-pa {
              yang-version 1.1;
              namespace "urn:mgunjan:o1-netconfd-rs:ru-pa:1.0";
              prefix mgpa;
              revision 2026-11-28 { description "Example vendor RU PA module."; }
              container ru-pa-config {
                leaf pa-bias-mv { type uint32; }
                leaf dpd-mode {
                  type enumeration {
                    enum ENABLED;
                    enum BYPASS;
                  }
                }
              }
            }
            "#,
        )
        .build()
        .unwrap();
    let engine = srv.engine();
    let sid_smo = engine.allocate_session_id().await.unwrap();

    let custom_yang_edit = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"1\" tx-id=\"tx-pa-1\">\
           <edit-config><target><running/></target><config>\
             <ru-pa-config xmlns=\"urn:mgunjan:o1-netconfd-rs:ru-pa:1.0\"><pa-bias-mv>4800</pa-bias-mv><dpd-mode>ENABLED</dpd-mode></ru-pa-config>\
           </config></edit-config>\
         </rpc>"
    );
    assert!(handle_rpc(&custom_yang_edit, engine, "smo", sid_smo, None)
        .await
        .reply_xml
        .contains("<ok/>"));

    let get_op = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"2\">\
           <get-data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-nmda\">\
             <datastore>ds:operational</datastore>\
             <with-provenance/>\
           </get-data>\
         </rpc>"
    );
    let op_xml = handle_rpc(&get_op, engine, "smo", sid_smo, None).await.reply_xml;
    assert!(op_xml.contains("<ru-pa-config"));
    assert!(op_xml.contains("xmlns:o1p=\"urn:mgunjan:o1-netconfd-rs:provenance:1.0\""));
    assert!(op_xml.contains("o1p:tx-id=\"tx-pa-1\""));
    assert!(op_xml.contains("<pa-bias-mv>4800</pa-bias-mv>"));
}

#[tokio::test]
async fn physics_6g_enforces_prb_sla_admission_and_computes_ntn_isac_operational_telemetry() {
    let dir = tempdir().unwrap();
    let sub = Arc::new(Physics6gSubscriber::new());
    let srv = O1ServerBuilder::new(dir.path().join("state.json"))
        .strict_persist_owner(true)
        .with_subscriber(sub.clone())
        .build()
        .unwrap();
    srv.init_runtime_hooks().await.unwrap();
    let engine = srv.engine();
    let sid = engine.allocate_session_id().await.unwrap();

    // 1. Configure 6G ISAC at 20% PRB budget -> succeeds and computes 187 cm range resolution
    let isac_ok = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"10\" tx-id=\"tx-isac-20\" writer-origin=\"isac-scheduler\">\
           <edit-config><target><running/></target><config>\
             <ManagedElement xmlns=\"{ISAC_6G_NS}\">\
               <ISACFunction>\
                 <id>isac-1</id>\
                 <attributes>\
                   <administrativeState>UNLOCKED</administrativeState>\
                   <sensingMode>MONOSTATIC</sensingMode>\
                   <bandwidthMhz>400</bandwidthMhz>\
                   <carrierFreqGhz>28</carrierFreqGhz>\
                   <sensingPrbBudgetPct>20</sensingPrbBudgetPct>\
                 </attributes>\
               </ISACFunction>\
             </ManagedElement>\
           </config></edit-config>\
         </rpc>"
    );
    assert!(handle_rpc(&isac_ok, engine, "smo", sid, None)
        .await
        .reply_xml
        .contains("<ok/>"));

    // 2. Partial update doubling sensingPrbBudgetPct from 20% -> 40% halves rangeResolutionCm (187 -> 94 cm)
    let isac_40 = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"11\" tx-id=\"tx-isac-40\" writer-origin=\"isac-scheduler\">\
           <edit-config><target><running/></target><config>\
             <ManagedElement xmlns=\"{ISAC_6G_NS}\">\
               <ISACFunction>\
                 <id>isac-1</id>\
                 <attributes><sensingPrbBudgetPct>40</sensingPrbBudgetPct></attributes>\
               </ISACFunction>\
             </ManagedElement>\
           </config></edit-config>\
         </rpc>"
    );
    assert!(handle_rpc(&isac_40, engine, "smo", sid, None)
        .await
        .reply_xml
        .contains("<ok/>"));

    // 3. Attempting 75% sensing PRBs violates the 50% comm-SLA budget -> rejected in Phase-1 validate() BEFORE redb commit!
    let isac_over_sla = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"12\" tx-id=\"tx-isac-75\">\
           <edit-config><target><running/></target><config>\
             <ManagedElement xmlns=\"{ISAC_6G_NS}\">\
               <ISACFunction>\
                 <id>isac-1</id>\
                 <attributes><sensingPrbBudgetPct>75</sensingPrbBudgetPct></attributes>\
               </ISACFunction>\
             </ManagedElement>\
           </config></edit-config>\
         </rpc>"
    );
    let reject_reply = handle_rpc(&isac_over_sla, engine, "smo", sid, None).await.reply_xml;
    assert!(reject_reply.contains("<rpc-error>"));
    assert!(reject_reply.contains("sensingPrbBudgetPct=75% exceeds max 50%"));
    assert_eq!(sub.aborted_transactions().len(), 1);

    // Running datastore remained cleanly at 40% and passes YANG 1.1 validation
    let cfg_xml = engine.get_config_xml("running").await.unwrap();
    assert!(cfg_xml.contains("<sensingPrbBudgetPct>40</sensingPrbBudgetPct>"));
    assert!(engine.validate_datastore("running").await.is_ok());

    // 4. Configure 6G LEO NTN satellite at 550 km and advance into Earth-umbra eclipse (SoC=25%)
    let ntn_cfg = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"13\" tx-id=\"tx-ntn-1\">\
           <edit-config><target><running/></target><config>\
             <ManagedElement xmlns=\"{NTN_6G_NS}\">\
               <NTNFunction>\
                 <id>ntn-1</id>\
                 <attributes>\
                   <administrativeState>UNLOCKED</administrativeState>\
                   <orbitType>LEO</orbitType>\
                   <altitudeKm>550</altitudeKm>\
                   <minElevationDeg>10</minElevationDeg>\
                   <beamFootprintMode>EARTH_FIXED</beamFootprintMode>\
                 </attributes>\
               </NTNFunction>\
             </ManagedElement>\
           </config></edit-config>\
         </rpc>"
    );
    assert!(handle_rpc(&ntn_cfg, engine, "smo", sid, None)
        .await
        .reply_xml
        .contains("<ok/>"));

    let pass = advance_leo_orbital_step(
        engine, &sub, "ntn-1", "LEO", 550, 10, 22.0, true, 25, "eclipse-1",
    )
    .await
    .unwrap();
    assert!(!pass.feeder_link_aos);

    // Verify NMDA <operational> exposes both OFDM radar resolution (94 cm) and sat-obc eclipse provenance
    let get_op = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"14\">\
           <get-data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-nmda\">\
             <datastore>ds:operational</datastore>\
             <with-provenance/>\
           </get-data>\
         </rpc>"
    );
    let op_xml = handle_rpc(&get_op, engine, "smo", sid, None).await.reply_xml;
    assert!(op_xml.contains("<rangeResolutionCm>94</rangeResolutionCm>"));
    assert!(op_xml.contains("<commDlThpMbps>2028.0</commDlThpMbps>"));
    assert!(op_xml.contains("<feederLinkState>LOS_BLACKOUT</feederLinkState>"));
    assert!(op_xml.contains("o1p:owner=\"sat-obc\""));
    assert!(op_xml.contains("o1p:writer-origin=\"sat-obc\""));
    assert!(engine.validate_datastore("running").await.is_ok());
}

#[tokio::test]
async fn fleet_dashboard_executes_real_ssh_wire_sessions_and_computes_evidence_verdicts() {
    let dir = tempdir().unwrap();
    let mut users = HashMap::new();
    users.insert("smo".to_string(), "smopass".to_string());
    users.insert("ops2".to_string(), "ops2pass".to_string());

    let mut fleet = spawn_o1_fleet(dir.path(), "127.0.0.1", 0, 4, users.clone())
        .await
        .unwrap();
    assert_eq!(fleet.nodes.len(), 4);
    assert_eq!(fleet.nodes[0].archetype, FleetNodeArchetype::RanOdu);
    assert_eq!(fleet.nodes[1].archetype, FleetNodeArchetype::RanOcu);
    assert_eq!(fleet.nodes[2].archetype, FleetNodeArchetype::Ntn6gLeo);
    assert_eq!(fleet.nodes[3].archetype, FleetNodeArchetype::Isac6gSector);

    for eng in fleet.engines() {
        assert!(eng.validate_datastore("running").await.is_ok());
        assert!(eng.verify_audit_chain().await.valid);
    }

    let dash_state = o1_netconfd_rs::dashboard::DashboardState::new(
        fleet.nodes.clone(),
        fleet.engines().to_vec(),
        fleet.radios().to_vec(),
        &users,
    );
    let (dash_addr, dash_task) =
        o1_netconfd_rs::dashboard::spawn_fleet_dashboard("127.0.0.1:0", dash_state)
            .await
            .unwrap();

    let http_req = |method: &'static str, path: &'static str| async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(dash_addr).await.unwrap();
        let raw = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        s.write_all(raw.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8(out).unwrap()
    };

    // Initial snapshot before any scenario has 0 total_verdicts (not hardcoded 100%)
    let initial = http_req("GET", "/api/fleet").await;
    assert!(initial.contains("\"total_verdicts\":0"));
    assert!(initial.contains("\"provenance_exact\":0"));
    assert!(initial.contains("6G LEO NTN"));
    assert!(initial.contains("6G ISAC"));

    // Paired H1/H2 runs real SSH2 sessions across all 4 nodes (2 H1 + 2 H2)
    let h1h2 = http_req("POST", "/api/inject/paired-h1-h2").await;
    assert!(h1h2.contains("\"total_verdicts\":4"));
    assert!(h1h2.contains("\"readback_wrong_credit\":2"));
    assert!(h1h2.contains("\"provenance_exact\":4"));

    // Confirm real SSH handshakes allocated monotonic session IDs (> 1) on node 0
    let next_sid = fleet.engines()[0].allocate_session_id().await.unwrap();
    assert!(
        next_sid >= 4,
        "expected real SSH2 sessions to advance session_id, got {next_sid}"
    );

    // T4 southbound radio fault exercises Physics6gSubscriber fail_apply + wire <get-data>
    let t4 = http_req("POST", "/api/inject/t4-radio-fault").await;
    assert!(t4.contains("\"readback_silent_t4_miss\":4"));
    assert!(t4.contains("\"provenance_exact\":8"));

    // Confirmed-commit session drop exercises wire <commit><confirmed/> + close-session rollback
    let rb = http_req("POST", "/api/inject/crash-rollback").await;
    assert!(rb.contains("\"ROLLED_BACK\""));
    assert!(rb.contains("\"provenance_exact\":12"));

    // 6G LEO eclipse pass exercises Keplerian LOS blackout + sat-obc autonomy vs wire SMO session
    let ntn = http_req("POST", "/api/inject/ntn-eclipse-pass").await;
    assert!(ntn.contains("\"readback_wrong_credit\":3"));
    assert!(ntn.contains("\"provenance_exact\":13"));

    dash_task.abort();
    fleet.shutdown();
}
