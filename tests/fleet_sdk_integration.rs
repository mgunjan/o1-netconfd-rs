//! End-to-end integration tests for `O1ServerBuilder`, custom YANG 1.1 modules,
//! `spawn_o1_fleet`, and the genuine loopback SSH2 wire harness in `dashboard.rs`.

use o1_netconfd_rs::rpc::{build_server_hello, handle_rpc, CAP_TXID, CAP_WITH_PROVENANCE, NETCONF_BASE_NS};
use o1_netconfd_rs::{spawn_o1_fleet, FleetNodeArchetype, O1ServerBuilder};
use std::collections::HashMap;
use tempfile::tempdir;

#[tokio::test]
async fn custom_yang_module_and_author_namespaces_carry_clean_provenance() {
    let hello = build_server_hello(1);
    // Verify zero unregistered IETF, 3GPP, or O-RAN capability URNs
    assert!(hello.contains(CAP_WITH_PROVENANCE));
    assert!(hello.contains(CAP_TXID));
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

    // Paired H1/H2 runs real SSH2 sessions across all 4 nodes (2 H1 + 2 H2)
    let h1h2 = http_req("POST", "/api/inject/paired-h1-h2").await;
    assert!(h1h2.contains("\"total_verdicts\":4"));
    assert!(h1h2.contains("\"readback_wrong_credit\":2"));
    assert!(h1h2.contains("\"provenance_exact\":4"));

    // Confirm real SSH handshakes allocated monotonic session IDs (> 1) on node 0
    let next_sid = fleet.engines()[0].allocate_session_id().await.unwrap();
    assert!(next_sid >= 4, "expected real SSH2 sessions to advance session_id, got {next_sid}");

    // T4 southbound radio fault exercises LocalRadioSimulator fail_apply + wire <get-data>
    let t4 = http_req("POST", "/api/inject/t4-radio-fault").await;
    assert!(t4.contains("\"readback_silent_t4_miss\":4"));
    assert!(t4.contains("\"provenance_exact\":8"));

    // Confirmed-commit session drop exercises wire <commit><confirmed/> + close-session rollback
    let rb = http_req("POST", "/api/inject/crash-rollback").await;
    assert!(rb.contains("\"ROLLED_BACK\""));
    assert!(rb.contains("\"provenance_exact\":12"));

    dash_task.abort();
    fleet.shutdown();
}
