//! End-to-end integration tests for `v0.3` (`#4` YANG 1.1 / YANG Library / `<get-schema>`,
//! `#5` RFC 8639 / RFC 8641 YANG-Push) and `v0.4` (`#6` mTLS 1.3 / Call Home / SPIFFE NACM,
//! `#7` Two-Phase Southbound Unix-Socket Radio Bus + NMDA `<operational>`).

use o1_netconfd_rs::datastore::DatastoreEngine;
use o1_netconfd_rs::framing::{encode_frame, try_decode_frame, FramingMode};
use o1_netconfd_rs::nacm::{AccessOp, NacmConfig, NacmGroup, NacmRule, NacmRuleList, RuleAction};
use o1_netconfd_rs::rpc::{handle_rpc, NETCONF_BASE_NS};
use o1_netconfd_rs::southbound::{
    OperationalStateEntry, SlicePmMetrics, UnixSocketSouthboundBus, WireSouthboundMsg,
    WireSouthboundReply,
};
use o1_netconfd_rs::tls::{
    build_mtls_acceptor_from_pem, run_call_home_once, run_tls_server_on_listener,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::RootCertStore;
use std::io::BufReader;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

fn build_spiffe_pki() -> (
    Vec<u8>, // ca_pem
    Vec<u8>, // server_cert_pem
    Vec<u8>, // server_key_pem
    (Vec<u8>, Vec<u8>), // smo client (cert_pem, key_pem)
    (Vec<u8>, Vec<u8>), // ric readonly client (cert_pem, key_pem)
) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "O-RAN-WG11-Test-Root-CA");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    // Server cert for localhost
    let srv_key = KeyPair::generate().unwrap();
    let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let mut srv_dn = DistinguishedName::new();
    srv_dn.push(DnType::CommonName, "o1-netconfd-rs.ran.local");
    srv_params.distinguished_name = srv_dn;
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    // SMO rApp client cert with ETSI GR ZSM 020 SPIFFE SVID URI SAN
    let smo_key = KeyPair::generate().unwrap();
    let mut smo_params = CertificateParams::default();
    let mut smo_dn = DistinguishedName::new();
    smo_dn.push(DnType::CommonName, "rapp-energy");
    smo_params.distinguished_name = smo_dn;
    smo_params.subject_alt_names = vec![SanType::URI(
        "spiffe://ran.o1/ns/smo/sa/rapp-energy".try_into().unwrap(),
    )];
    smo_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let smo_cert = smo_params.signed_by(&smo_key, &ca_cert, &ca_key).unwrap();

    // RIC xApp monitor client cert with restricted SPIFFE SVID URI SAN
    let ric_key = KeyPair::generate().unwrap();
    let mut ric_params = CertificateParams::default();
    let mut ric_dn = DistinguishedName::new();
    ric_dn.push(DnType::CommonName, "xapp-mon");
    ric_params.distinguished_name = ric_dn;
    ric_params.subject_alt_names = vec![SanType::URI(
        "spiffe://ran.o1/ns/ric/sa/xapp-mon".try_into().unwrap(),
    )];
    ric_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let ric_cert = ric_params.signed_by(&ric_key, &ca_cert, &ca_key).unwrap();

    (
        ca_cert.pem().into_bytes(),
        srv_cert.pem().into_bytes(),
        srv_key.serialize_pem().into_bytes(),
        (
            smo_cert.pem().into_bytes(),
            smo_key.serialize_pem().into_bytes(),
        ),
        (
            ric_cert.pem().into_bytes(),
            ric_key.serialize_pem().into_bytes(),
        ),
    )
}

fn build_tls_client_connector(
    ca_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
) -> TlsConnector {
    let mut ca_rd = BufReader::new(ca_pem);
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_rd)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut roots = RootCertStore::empty();
    for c in ca_certs {
        roots.add(c).unwrap();
    }

    let mut cert_rd = BufReader::new(client_cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_rd)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut key_rd = BufReader::new(client_key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_rd).unwrap().unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"netconf".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

async fn read_tls_frame<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    rx_buf: &mut Vec<u8>,
    mode: FramingMode,
) -> String {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(frame) = try_decode_frame(rx_buf, mode).unwrap() {
            return frame;
        }
        let n = timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .expect("timed out waiting for TLS NETCONF frame")
            .expect("TLS stream read error");
        assert!(n > 0, "TLS stream EOF before complete NETCONF frame");
        rx_buf.extend_from_slice(&tmp[..n]);
    }
}

async fn send_tls_rpc<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    rx_buf: &mut Vec<u8>,
    rpc_xml: &str,
) -> String {
    let bytes = encode_frame(rpc_xml, FramingMode::Base11);
    stream.write_all(&bytes).await.unwrap();
    stream.flush().await.unwrap();
    read_tls_frame(stream, rx_buf, FramingMode::Base11).await
}

/// Issue #4: Verify YANG 1.1 `<validate>`, XPath 1.0 filtering, RFC 8525 `<yang-library>`, and RFC 6022 `<get-schema>`.
#[tokio::test]
async fn issue4_yang11_validate_xpath_yang_library_and_get_schema() {
    let dir = tempdir().unwrap();
    let engine = DatastoreEngine::open(dir.path().join("state.json"), false).unwrap();
    let sid = engine.allocate_session_id().await.unwrap();

    // 1. Setup cell-1 (UNLOCKED) and cell-2 (LOCKED)
    let setup = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"1\">\
           <edit-config><target><running/></target><config>\
             <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
               <NRCellDU><id>cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
               <NRCellDU><id>cell-2</id><attributes><administrativeState>LOCKED</administrativeState></attributes></NRCellDU>\
             </managed-element>\
           </config></edit-config>\
         </rpc>"
    );
    assert!(handle_rpc(&setup, &engine, "smo", sid, None).await.reply_xml.contains("<ok/>"));

    // 2. <validate> on running & inline O-RAN WG4 M-Plane o-ran-sync config succeeds; invalid enum fails
    let val_running = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"2\"><validate><source><running/></source></validate></rpc>"
    );
    assert!(handle_rpc(&val_running, &engine, "smo", sid, None).await.reply_xml.contains("<ok/>"));

    let val_oran_sync = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"3\">\
           <validate><source><config>\
             <sync xmlns=\"urn:o-ran:sync:1.0\"><ptp-config><domain-number>24</domain-number><ptp-profile>G_8275_1</ptp-profile></ptp-config></sync>\
           </config></source></validate>\
         </rpc>"
    );
    assert!(handle_rpc(&val_oran_sync, &engine, "smo", sid, None).await.reply_xml.contains("<ok/>"));

    let val_bad_sync = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"4\">\
           <validate><source><config>\
             <sync xmlns=\"urn:o-ran:sync:1.0\"><ptp-config><ptp-profile>INVALID_PROFILE</ptp-profile></ptp-config></sync>\
           </config></source></validate>\
         </rpc>"
    );
    let bad_res = handle_rpc(&val_bad_sync, &engine, "smo", sid, None).await;
    assert!(bad_res.reply_xml.contains("<error-tag>invalid-value</error-tag>"));

    // 3. XPath 1.0 filter on <get-config> selects ONLY cell-2, and <get> XPath selects RFC 8525 <yang-library>
    let xp_cell2 = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"5\">\
           <get-config><source><running/></source><filter type=\"xpath\" select=\"//NRCellDU[id='cell-2']\"/></get-config>\
         </rpc>"
    );
    let cell2_res = handle_rpc(&xp_cell2, &engine, "smo", sid, None).await;
    assert!(cell2_res.reply_xml.contains("<id>cell-2</id>"));
    assert!(!cell2_res.reply_xml.contains("<id>cell-1</id>"));

    let xp_ylib = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"6\">\
           <get><filter type=\"xpath\" select=\"/yang-library\"/></get>\
         </rpc>"
    );
    let ylib_res = handle_rpc(&xp_ylib, &engine, "smo", sid, None).await;
    assert!(ylib_res.reply_xml.contains("urn:ietf:params:xml:ns:yang:ietf-yang-library"));
    assert!(ylib_res.reply_xml.contains("<name>_3gpp-nr-nrm-nrcellcu</name>"));
    assert!(ylib_res.reply_xml.contains("<name>o-ran-sync</name>"));

    // 4. RFC 6022 <get-schema> retrieves the YANG 1.1 source for o-ran-sync
    let get_schema = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"7\">\
           <get-schema xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">\
             <identifier>o-ran-sync</identifier>\
             <version>2024-07-15</version>\
             <format>yang</format>\
           </get-schema>\
         </rpc>"
    );
    let schema_res = handle_rpc(&get_schema, &engine, "smo", sid, None).await;
    assert!(schema_res.reply_xml.contains("module o-ran-sync"));
    assert!(schema_res.reply_xml.contains("yang-version 1.1;"));
}

/// Issue #5 + Issue #6: Verify RFC 7589 Mutual TLS 1.3, RFC 8071 Outbound Call Home,
/// ETSI GR ZSM 020 SPIFFE SVID -> RFC 8341 NACM path-level rules, and RFC 8639/8641 YANG-Push over wire!
#[tokio::test]
async fn issue5_and_6_mtls13_call_home_spiffe_nacm_and_yang_push_lifecycle() {
    let dir = tempdir().unwrap();
    let engine = DatastoreEngine::open(dir.path().join("state.json"), false).unwrap();

    // Configure strict RFC 8341 NACM mapping SPIFFE workload SVIDs to path-level rules
    engine.set_nacm_config(NacmConfig {
        enable_nacm: true,
        read_default: RuleAction::Permit,
        write_default: RuleAction::Deny,
        exec_default: RuleAction::Permit,
        groups: vec![
            NacmGroup {
                name: "smo-rapps".to_string(),
                members: vec!["spiffe://ran.o1/ns/smo/sa/*".to_string()],
            },
            NacmGroup {
                name: "ric-readonly".to_string(),
                members: vec!["spiffe://ran.o1/ns/ric/sa/xapp-mon".to_string()],
            },
        ],
        rule_lists: vec![NacmRuleList {
            name: "smo-cell1-write".to_string(),
            groups: vec!["smo-rapps".to_string()],
            rules: vec![NacmRule {
                name: "permit-cell1".to_string(),
                module_name: "demo-nrcelldu".to_string(),
                rpc_name: None,
                path: Some("/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']".to_string()),
                access_operations: vec![AccessOp::Create, AccessOp::Update],
                action: RuleAction::Permit,
            }],
        }],
    });

    let (ca_pem, srv_cert_pem, srv_key_pem, (smo_cert, smo_key), (ric_cert, ric_key)) =
        build_spiffe_pki();
    let acceptor = build_mtls_acceptor_from_pem(&srv_cert_pem, &srv_key_pem, &ca_pem).unwrap();

    // Start RFC 7589 mTLS 1.3 server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = listener.local_addr().unwrap();
    let srv_eng = engine.clone();
    let srv_acc = acceptor.clone();
    let srv_task = tokio::spawn(async move {
        let _ = run_tls_server_on_listener(listener, srv_acc, srv_eng).await;
    });

    let client_hello = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <hello xmlns=\"{NETCONF_BASE_NS}\">\
           <capabilities>\
             <capability>urn:ietf:params:netconf:base:1.0</capability>\
             <capability>urn:ietf:params:netconf:base:1.1</capability>\
           </capabilities>\
         </hello>"
    );

    // 1. Connect RIC xApp subscriber over mTLS 1.3 and establish on-change YANG-Push subscription (sync-on-start=true)
    let ric_conn = build_tls_client_connector(&ca_pem, &ric_cert, &ric_key);
    let mut ric_tls = ric_conn
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(tls_addr).await.unwrap(),
        )
        .await
        .unwrap();
    let mut ric_rx = Vec::new();
    let hello = read_tls_frame(&mut ric_tls, &mut ric_rx, FramingMode::Base10).await;
    assert!(hello.contains("ietf-yang-push"));
    ric_tls
        .write_all(&encode_frame(&client_hello, FramingMode::Base10))
        .await
        .unwrap();

    // RIC xApp tries to edit cell-1 -> NACM write_default=Deny blocks it!
    let ric_write = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"1\">\
           <edit-config><target><running/></target><config>\
             <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
               <NRCellDU><id>cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
             </managed-element>\
           </config></edit-config>\
         </rpc>"
    );
    let ric_deny = send_tls_rpc(&mut ric_tls, &mut ric_rx, &ric_write).await;
    assert!(ric_deny.contains("<error-tag>access-denied</error-tag>"));

    // RIC xApp establishes on-change YANG-Push subscription on ds:running with sync-on-start
    let est_yp = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"2\">\
           <establish-subscription xmlns=\"urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications\"\
                                   xmlns:yp=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">\
             <yp:datastore>ds:running</yp:datastore>\
             <yp:datastore-xpath-filter>//NRCellDU[id='cell-1']</yp:datastore-xpath-filter>\
             <yp:on-change><yp:sync-on-start>true</yp:sync-on-start></yp:on-change>\
           </establish-subscription>\
         </rpc>"
    );
    let est_reply = send_tls_rpc(&mut ric_tls, &mut ric_rx, &est_yp).await;
    assert!(est_reply.contains("<id xmlns=\"urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications\">"));
    let sub_id: u64 = est_reply
        .split("<id xmlns=\"urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications\">")
        .nth(1)
        .unwrap()
        .split("</id>")
        .next()
        .unwrap()
        .parse()
        .unwrap();

    // Immediate sync-on-start <push-update> arrives
    let sync_notif = read_tls_frame(&mut ric_tls, &mut ric_rx, FramingMode::Base11).await;
    assert!(sync_notif.contains("<push-update xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">"));
    assert!(sync_notif.contains("<administrativeState>LOCKED</administrativeState>"));

    // 2. Test RFC 8071 Outbound Call Home: SMO listens on a TCP port; O-DU dials out & performs mTLS server handshake!
    let smo_ch_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smo_ch_addr = smo_ch_listener.local_addr().unwrap();
    let ch_eng = engine.clone();
    let ch_acc = acceptor.clone();
    let ch_task = tokio::spawn(async move {
        run_call_home_once(&smo_ch_addr.to_string(), ch_acc, ch_eng)
            .await
            .unwrap();
    });

    let (inbound_tcp, _) = smo_ch_listener.accept().await.unwrap();
    let smo_conn = build_tls_client_connector(&ca_pem, &smo_cert, &smo_key);
    let mut smo_tls = smo_conn
        .connect(ServerName::try_from("localhost").unwrap(), inbound_tcp)
        .await
        .unwrap();
    let mut smo_rx = Vec::new();
    let _ch_hello = read_tls_frame(&mut smo_tls, &mut smo_rx, FramingMode::Base10).await;
    smo_tls
        .write_all(&encode_frame(&client_hello, FramingMode::Base10))
        .await
        .unwrap();

    // SMO rApp unlocks cell-1 over the Call Home mTLS session (permitted by SPIFFE NACM rule!)
    let smo_unlock = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"10\" tx-id=\"tx-callhome-1\" traceparent=\"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\">\
           <edit-config><target><running/></target><config>\
             <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
               <NRCellDU><id>cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
             </managed-element>\
           </config></edit-config>\
         </rpc>"
    );
    let smo_ok = send_tls_rpc(&mut smo_tls, &mut smo_rx, &smo_unlock).await;
    assert!(smo_ok.contains("<ok/>"));

    // SMO rApp tries to unlock cell-2 -> denied by path-level NACM!
    let smo_cell2 = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"11\">\
           <edit-config><target><running/></target><config>\
             <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
               <NRCellDU><id>cell-2</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
             </managed-element>\
           </config></edit-config>\
         </rpc>"
    );
    let smo_deny = send_tls_rpc(&mut smo_tls, &mut smo_rx, &smo_cell2).await;
    assert!(smo_deny.contains("<error-tag>access-denied</error-tag>"));

    // 3. RIC xApp immediately receives RFC 8641 <push-change-update> tagged with SMO rApp's SPIFFE/CN provenance!
    let push_chg = read_tls_frame(&mut ric_tls, &mut ric_rx, FramingMode::Base11).await;
    assert!(push_chg.contains("<push-change-update xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">"));
    assert!(push_chg.contains("<yang-patch xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-patch\">"));
    assert!(push_chg.contains("<writer-principal>rapp-energy</writer-principal>"));
    assert!(push_chg.contains("<tx-id>tx-callhome-1</tx-id>"));
    assert!(push_chg.contains("o1p:owner=\"rapp-energy\""));

    // 4. <modify-subscription> + <delete-subscription> lifecycle
    let mod_rpc = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"3\">\
           <modify-subscription xmlns=\"urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications\"\
                                xmlns:yp=\"urn:ietf:params:xml:ns:yang:ietf-yang-push\">\
             <id>{sub_id}</id>\
             <yp:dampening-period>5</yp:dampening-period>\
           </modify-subscription>\
         </rpc>"
    );
    assert!(send_tls_rpc(&mut ric_tls, &mut ric_rx, &mod_rpc).await.contains("<ok/>"));
    let mod_notif = read_tls_frame(&mut ric_tls, &mut ric_rx, FramingMode::Base11).await;
    assert!(mod_notif.contains("<subscription-modified"));

    let del_rpc = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"4\">\
           <delete-subscription xmlns=\"urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications\">\
             <id>{sub_id}</id>\
           </delete-subscription>\
         </rpc>"
    );
    assert!(send_tls_rpc(&mut ric_tls, &mut ric_rx, &del_rpc).await.contains("<ok/>"));
    let term_notif = read_tls_frame(&mut ric_tls, &mut ric_rx, FramingMode::Base11).await;
    assert!(term_notif.contains("<subscription-terminated"));

    // Close Call Home session cleanly
    let close_rpc = format!("<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"12\"><close-session/></rpc>");
    assert!(send_tls_rpc(&mut smo_tls, &mut smo_rx, &close_rpc).await.contains("<ok/>"));
    ch_task.await.unwrap();
    srv_task.abort();
}

/// Issue #7: Verify memory-safe Unix-socket two-phase (`validate -> apply -> abort`) radio/simulator bus
/// (`OCUDU` / `nextgsim`) + RFC 8342 NMDA `<get-data>` on `ds:operational` (closing `T4` / `Q3` end-to-end!).
#[tokio::test]
async fn issue7_unix_socket_two_phase_southbound_bus_and_nmda_operational_t4() {
    let dir = tempdir().unwrap();
    let sock_path = dir.path().join("ocudu_radio.sock");
    let state_path = dir.path().join("state.json");

    let reject_validate = Arc::new(AtomicBool::new(false));
    let fail_apply_t4 = Arc::new(AtomicBool::new(false));
    let saw_abort = Arc::new(AtomicBool::new(false));

    let listener = UnixListener::bind(&sock_path).unwrap();
    let rv_flag = reject_validate.clone();
    let fa_flag = fail_apply_t4.clone();
    let ab_flag = saw_abort.clone();

    // Spawn mock OCUDU / nextgsim radio subscriber over Unix-domain socket (zero /dev/shm!)
    let radio_daemon = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let rv = rv_flag.clone();
            let fa = fa_flag.clone();
            let ab = ab_flag.clone();
            tokio::spawn(async move {
                let (rd, mut wr) = tokio::io::split(stream);
                let mut reader = TokioBufReader::new(rd);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let msg: WireSouthboundMsg = serde_json::from_str(line.trim()).unwrap();
                let reply = match msg {
                    WireSouthboundMsg::Validate { .. } => {
                        if rv.load(Ordering::SeqCst) {
                            WireSouthboundReply {
                                ok: false,
                                error: Some("RF PRB budget exceeded on OCUDU".to_string()),
                                operational: Vec::new(),
                            }
                        } else {
                            WireSouthboundReply {
                                ok: true,
                                error: None,
                                operational: Vec::new(),
                            }
                        }
                    }
                    WireSouthboundMsg::Apply { request } => {
                        if fa.load(Ordering::SeqCst) {
                            WireSouthboundReply {
                                ok: false,
                                error: Some("RU optical fronthaul LOS fault (T4)".to_string()),
                                operational: Vec::new(),
                            }
                        } else {
                            let ops = request
                                .changes
                                .iter()
                                .map(|ch| OperationalStateEntry {
                                    kind: ch.kind,
                                    id: ch.id.clone(),
                                    operational_state: "ENABLED".to_string(),
                                    availability_status: "IN_SERVICE".to_string(),
                                    cell_state: "ACTIVE".to_string(),
                                    origin: "or:dynamic".to_string(),
                                    slices: vec![SlicePmMetrics {
                                        snssai: "1-010203".to_string(),
                                        dl_thp_mbps: "912.4".to_string(),
                                        ul_thp_mbps: "188.0".to_string(),
                                        ran_latency_ms: "2.4".to_string(),
                                        prb_used_pct: 71,
                                        active_ues: 64,
                                    }],
                                    feeder_link_state: None,
                                    rtt_ms: None,
                                    doppler_shift_hz: None,
                                    battery_soc_pct: None,
                                    active_targets: None,
                                    range_resolution_cm: None,
                                    velocity_resolution_cms: None,
                                    sensing_confidence_pct: None,
                                    last_error: None,
                                })
                                .collect();
                            WireSouthboundReply {
                                ok: true,
                                error: None,
                                operational: ops,
                            }
                        }
                    }
                    WireSouthboundMsg::Abort { .. } => {
                        ab.store(true, Ordering::SeqCst);
                        WireSouthboundReply {
                            ok: true,
                            error: None,
                            operational: Vec::new(),
                        }
                    }
                };
                let mut out = serde_json::to_string(&reply).unwrap();
                out.push('\n');
                let _ = wr.write_all(out.as_bytes()).await;
                let _ = wr.flush().await;
            });
        }
    });

    let engine = DatastoreEngine::open(&state_path, false).unwrap();
    engine
        .set_southbound(Arc::new(UnixSocketSouthboundBus::new(&sock_path)))
        .await;
    let sid = engine.allocate_session_id().await.unwrap();

    // Case A: Phase-1 `validate` rejection aborts BEFORE redb commit -> running stays LOCKED, abort recorded!
    reject_validate.store(true, Ordering::SeqCst);
    let unlock_rpc = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"1\" tx-id=\"tx-sb-1\">\
           <edit-config><target><running/></target><config>\
             <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
               <NRCellDU><id>cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
             </managed-element>\
           </config></edit-config>\
         </rpc>"
    );
    let r_reject = handle_rpc(&unlock_rpc, &engine, "smo", sid, None).await;
    assert!(r_reject.reply_xml.contains("<error-tag>operation-failed</error-tag>"));
    assert!(saw_abort.load(Ordering::SeqCst));
    assert!(engine
        .get_config_xml("running")
        .await
        .unwrap()
        .contains("<administrativeState>LOCKED</administrativeState>"));
    assert_eq!(engine.latest_notification_seq().await, 0);

    // Case B: Happy-path two-phase commit -> NMDA `<get-data>` on `ds:operational` returns Q1 + Q2 + Q3 slice PM!
    reject_validate.store(false, Ordering::SeqCst);
    let r_ok = handle_rpc(&unlock_rpc, &engine, "smo", sid, None).await;
    assert!(r_ok.reply_xml.contains("<ok/>"));

    let nmda_get = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"2\">\
           <get-data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-nmda\"\
                     xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">\
             <datastore>ds:operational</datastore>\
             <with-origin/>\
             <with-provenance/>\
           </get-data>\
         </rpc>"
    );
    let op_res = handle_rpc(&nmda_get, &engine, "smo", sid, None).await;
    assert!(op_res.reply_xml.contains("or:origin=\"or:intended\""));
    assert!(op_res.reply_xml.contains("o1p:owner=\"smo\""));
    assert!(op_res.reply_xml.contains("o1p:tx-id=\"tx-sb-1\""));
    assert!(op_res.reply_xml.contains("<operationalState or:origin=\"or:dynamic\">ENABLED</operationalState>"));
    assert!(op_res.reply_xml.contains("<dlThpMbps>912.4</dlThpMbps>"));
    assert!(op_res.reply_xml.contains("<ranLatencyMs>2.4</ranLatencyMs>"));

    // Case C: T4 Scenario (`apply` fails on cell-2 -> config is UNLOCKED in running, DISABLED/FAILED in operational!)
    fail_apply_t4.store(true, Ordering::SeqCst);
    let t4_rpc = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"3\" tx-id=\"tx-sb-t4\">\
           <edit-config><target><running/></target><config>\
             <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
               <NRCellDU><id>cell-2</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
             </managed-element>\
           </config></edit-config>\
         </rpc>"
    );
    assert!(handle_rpc(&t4_rpc, &engine, "smo", sid, None).await.reply_xml.contains("<ok/>"));

    let nmda_state_only = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"4\">\
           <get-data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-nmda\"\
                     xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">\
             <datastore>ds:operational</datastore>\
             <config-filter>false</config-filter>\
             <xpath-filter>//NRCellDU[id='cell-2']</xpath-filter>\
           </get-data>\
         </rpc>"
    );
    let t4_op = handle_rpc(&nmda_state_only, &engine, "smo", sid, None).await;
    assert!(!t4_op.reply_xml.contains("administrativeState"));
    assert!(t4_op.reply_xml.contains("<operationalState>DISABLED</operationalState>"));
    assert!(t4_op.reply_xml.contains("<availabilityStatus>FAILED</availabilityStatus>"));

    radio_daemon.abort();
}
