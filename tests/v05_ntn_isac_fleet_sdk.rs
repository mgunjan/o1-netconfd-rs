//! End-to-end integration tests for `v0.5`:
//! - 6G Regenerative LEO NTN (`_3gpp-nr-nrm-ntn`, `sat-obc` vs `feeder-handover` vs `o1-client`)
//! - 6G Integrated Sensing and Communications (`_3gpp-6g-nrm-isac`, `isac-sensing` PRB/radar provenance & `<operational>` targets)
//! - Generic user-supplied custom YANG 1.1 module persistence + `o1p:*` provenance (`O1ServerBuilder`)
//! - Multi-node 6G Fleet Simulator (`spawn_6g_fleet` across AI-RAN + NTN + ISAC)

use o1_netconfd_rs::rpc::{handle_rpc, NETCONF_BASE_NS};
use o1_netconfd_rs::{spawn_6g_fleet, FleetNodeArchetype, O1ServerBuilder};
use std::collections::HashMap;
use tempfile::tempdir;

#[tokio::test]
async fn v05_ntn_and_isac_multi_writer_provenance_and_nmda_operational_telemetry() {
    let dir = tempdir().unwrap();
    let srv = O1ServerBuilder::new(dir.path().join("state.json"))
        .strict_persist_owner(true)
        .with_yang_module(
            r#"
            module acme-ru-pa {
              yang-version 1.1;
              namespace "urn:acme:oran:ru-pa:1.0";
              prefix acmepa;
              revision 2026-11-28 { description "Custom vendor RU PA module."; }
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
    let sid_obc = engine.allocate_session_id().await.unwrap();
    let sid_isac = engine.allocate_session_id().await.unwrap();

    // 1. Ground SMO configures Regenerative LEO NTN payload + 6G ISAC monostatic UAV sensing
    let smo_6g_cfg = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"1\" tx-id=\"tx-smo-6g\">\
           <edit-config><target><running/></target><config>\
             <ManagedElement xmlns=\"urn:3gpp:sa5:_3gpp-nr-nrm-ntn\">\
               <NTNFunction>\
                 <id>leo-sat-42</id>\
                 <attributes>\
                   <administrativeState>UNLOCKED</administrativeState>\
                   <orbitType>LEO</orbitType>\
                   <payloadMode>REGENERATIVE_DU</payloadMode>\
                   <beamFootprintMode>EARTH_FIXED</beamFootprintMode>\
                   <ephemerisEpoch>2026-12-02T17:00:00Z</ephemerisEpoch>\
                   <kOffsetMs>38</kOffsetMs>\
                 </attributes>\
               </NTNFunction>\
             </ManagedElement>\
             <ManagedElement xmlns=\"urn:3gpp:sa5:_3gpp-6g-nrm-isac\">\
               <ISACFunction>\
                 <id>isac-sector-1</id>\
                 <attributes>\
                   <administrativeState>UNLOCKED</administrativeState>\
                   <sensingMode>MONOSTATIC</sensingMode>\
                   <sensingWaveform>OFDM_JOINT</sensingWaveform>\
                   <sensingPrbBudgetPct>25</sensingPrbBudgetPct>\
                   <privacyMaskId>corridor-alpha</privacyMaskId>\
                 </attributes>\
               </ISACFunction>\
             </ManagedElement>\
           </config></edit-config>\
         </rpc>"
    );
    assert!(handle_rpc(&smo_6g_cfg, engine, "smo", sid_smo, None).await.reply_xml.contains("<ok/>"));

    // 2. During orbital eclipse, spaceborne OBC (`sat-obc`) locks NTN beam while ISAC loop (`isac-sensing`) switches to BISTATIC
    let obc_eclipse = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"2\" tx-id=\"tx-obc-eclipse\" writer-origin=\"sat-obc\">\
           <edit-config><target><running/></target><config>\
             <ManagedElement xmlns=\"urn:3gpp:sa5:_3gpp-nr-nrm-ntn\">\
               <NTNFunction><id>leo-sat-42</id><attributes><administrativeState>LOCKED</administrativeState></attributes></NTNFunction>\
             </ManagedElement>\
           </config></edit-config>\
         </rpc>"
    );
    assert!(handle_rpc(&obc_eclipse, engine, "sat-obc-daemon", sid_obc, None).await.reply_xml.contains("<ok/>"));

    let isac_track = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"3\" tx-id=\"tx-isac-uav\" writer-origin=\"isac-sensing\">\
           <edit-config><target><running/></target><config>\
             <ManagedElement xmlns=\"urn:3gpp:sa5:_3gpp-6g-nrm-isac\">\
               <ISACFunction><id>isac-sector-1</id><attributes><sensingMode>BISTATIC</sensingMode><sensingPrbBudgetPct>35</sensingPrbBudgetPct></attributes></ISACFunction>\
             </ManagedElement>\
           </config></edit-config>\
         </rpc>"
    );
    assert!(handle_rpc(&isac_track, engine, "isac-tracker", sid_isac, None).await.reply_xml.contains("<ok/>"));

    // 3. Custom vendor YANG 1.1 module (`acme-ru-pa`) is validated, persisted, and stamped with causal provenance!
    let custom_yang_edit = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"4\" tx-id=\"tx-acme-pa\">\
           <edit-config><target><running/></target><config>\
             <ru-pa-config xmlns=\"urn:acme:oran:ru-pa:1.0\"><pa-bias-mv>4800</pa-bias-mv><dpd-mode>ENABLED</dpd-mode></ru-pa-config>\
           </config></edit-config>\
         </rpc>"
    );
    assert!(handle_rpc(&custom_yang_edit, engine, "smo", sid_smo, None).await.reply_xml.contains("<ok/>"));

    // 4. Single NMDA <get-data> on ds:operational returns Q1 + Q2 per-leaf causal provenance + Q3 NTN & ISAC telemetry!
    let get_op = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"5\">\
           <get-data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-nmda\">\
             <datastore>ds:operational</datastore>\
             <with-provenance/>\
           </get-data>\
         </rpc>"
    );
    let op_xml = handle_rpc(&get_op, engine, "smo", sid_smo, None).await.reply_xml;
    // NTN: administrativeState owned by sat-obc (LOS_BLACKOUT because LOCKED), while orbitType still owned by smo!
    assert!(op_xml.contains("o1p:owner=\"sat-obc-daemon\""));
    assert!(op_xml.contains("o1p:writer-origin=\"sat-obc\""));
    assert!(op_xml.contains("<feederLinkState>LOS_BLACKOUT</feederLinkState>"));
    // ISAC: sensingMode owned by isac-tracker (`isac-sensing`) + active radar targets in <operational>!
    assert!(op_xml.contains("o1p:owner=\"isac-tracker\""));
    assert!(op_xml.contains("o1p:writer-origin=\"isac-sensing\""));
    assert!(op_xml.contains("<activeTargets>4</activeTargets>"));
    assert!(op_xml.contains("<rangeResolutionCm>35</rangeResolutionCm>"));
    // Custom vendor YANG module persisted with o1p:tx-id="tx-acme-pa"
    assert!(op_xml.contains("<ru-pa-config"));
    assert!(op_xml.contains("o1p:tx-id=\"tx-acme-pa\""));
    assert!(op_xml.contains("<pa-bias-mv>4800</pa-bias-mv>"));
}

#[tokio::test]
async fn v05_fleet_simulator_spawns_heterogeneous_airan_ntn_isac_constellation() {
    let dir = tempdir().unwrap();
    let mut users = HashMap::new();
    users.insert("smo".to_string(), "smopass".to_string());

    let mut fleet = spawn_6g_fleet(dir.path(), "127.0.0.1", 0, 6, users)
        .await
        .unwrap();
    assert_eq!(fleet.nodes.len(), 6);
    assert_eq!(fleet.nodes[0].archetype, FleetNodeArchetype::AiRanCuDu);
    assert_eq!(fleet.nodes[1].archetype, FleetNodeArchetype::LeoNtnRegenerative);
    assert_eq!(fleet.nodes[2].archetype, FleetNodeArchetype::Isac6gSensing);

    // Verify all 6 independent nodes serve valid YANG 1.1 configurations and pass audit-chain checks
    for eng in fleet.engines() {
        assert!(eng.validate_datastore("running").await.is_ok());
        assert!(eng.verify_audit_chain().await.valid);
    }
    fleet.shutdown();
}
