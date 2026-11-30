//! RFC 6241 + RFC 5277 + RFC 6022 + RFC 8525 + RFC 8526 (NMDA) + RFC 8639/8641 (YANG-Push)
//! XML RPC parser and dispatcher using `quick-xml`.

use crate::datastore::{
    xml_escape, DatastoreEngine, ManagedFunctionKind, NetconfError, NotificationRecord, ObjectEdit,
    WriteMeta, WriterOrigin, NOTIF_WRAP_NS, PROVENANCE_NS, REPLAY_MOD_NS,
};
use crate::nacm::ClientIdentity;
use crate::yang::{apply_subtree_filter, apply_xpath_filter};
use crate::yang_push::{FrameSender, SessionYangPushRegistry, YangPushCommand, YangPushParams};
use chrono::{DateTime, SecondsFormat, Utc};
use quick_xml::events::Event;
use quick_xml::Reader;
use std::sync::Arc;
use tokio::sync::broadcast;

pub const NETCONF_BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

pub struct SubscriptionInit {
    pub replayed: Vec<NotificationRecord>,
    pub watermark_seq: u64,
    pub replay_requested: bool,
    pub live_rx: broadcast::Receiver<NotificationRecord>,
}

pub struct RpcOutcome {
    pub reply_xml: String,
    pub close_after: bool,
    pub subscription: Option<SubscriptionInit>,
    pub immediate_notifications: Vec<String>,
}

pub const CAP_WITH_PROVENANCE: &str = "urn:mgunjan:o1-netconfd-rs:capability:with-provenance:1.0";
pub const CAP_TXID: &str = "urn:mgunjan:o1-netconfd-rs:capability:txid:1.0";

pub fn build_server_hello(session_id: u64) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <hello xmlns=\"{NETCONF_BASE_NS}\">\
           <capabilities>\
             <capability>urn:ietf:params:netconf:base:1.0</capability>\
             <capability>urn:ietf:params:netconf:base:1.1</capability>\
             <capability>urn:ietf:params:netconf:capability:writable-running:1.0</capability>\
             <capability>urn:ietf:params:netconf:capability:candidate:1.0</capability>\
             <capability>urn:ietf:params:netconf:capability:confirmed-commit:1.1</capability>\
             <capability>urn:ietf:params:netconf:capability:validate:1.1</capability>\
             <capability>urn:ietf:params:netconf:capability:xpath:1.0</capability>\
             <capability>urn:ietf:params:netconf:capability:notification:1.0</capability>\
             <capability>urn:ietf:params:netconf:capability:interleave:1.0</capability>\
             <capability>urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&amp;content-id=o1-ylib-v05</capability>\
             <capability>urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring?module=ietf-netconf-monitoring&amp;revision=2010-10-04</capability>\
             <capability>urn:ietf:params:xml:ns:yang:ietf-netconf-notifications?module=ietf-netconf-notifications&amp;revision=2012-02-06</capability>\
             <capability>urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications?module=ietf-subscribed-notifications&amp;revision=2019-09-09</capability>\
             <capability>urn:ietf:params:xml:ns:yang:ietf-yang-push?module=ietf-yang-push&amp;revision=2019-09-09</capability>\
             <capability>urn:ietf:params:xml:ns:yang:ietf-netconf-acm?module=ietf-netconf-acm&amp;revision=2018-02-14</capability>\
             <capability>urn:ietf:params:xml:ns:yang:ietf-netconf-nmda?module=ietf-netconf-nmda&amp;revision=2019-01-07</capability>\
             <capability>{CAP_WITH_PROVENANCE}</capability>\
             <capability>{CAP_TXID}</capability>\
             <capability>urn:demo:o1:nrcelldu?module=demo-nrcelldu&amp;revision=2026-11-25</capability>\
             <capability>urn:mgunjan:o1-netconfd-rs:nrcelldu?module=mgunjan-nrcelldu&amp;revision=2026-11-28</capability>\
             <capability>urn:mgunjan:o1-netconfd-rs:nrcellcu?module=mgunjan-nrcellcu&amp;revision=2026-11-27</capability>\
             <capability>urn:mgunjan:o1-netconfd-rs:6g-ntn?module=mgunjan-6g-ntn&amp;revision=2026-11-29</capability>\
             <capability>urn:mgunjan:o1-netconfd-rs:6g-isac?module=mgunjan-6g-isac&amp;revision=2026-11-29</capability>\
             <capability>urn:mgunjan:o1-netconfd-rs:sync-example:1.0?module=mgunjan-sync-example&amp;revision=2026-11-27</capability>\
             <capability>urn:mgunjan:o1-netconfd-rs:provenance:1.0?module=mgunjan-provenance&amp;revision=2026-11-27</capability>\
           </capabilities>\
           <session-id>{session_id}</session-id>\
         </hello>"
    )
}

pub fn client_hello_supports_base11(hello_xml: &str) -> bool {
    hello_xml.contains("urn:ietf:params:netconf:base:1.1")
}

pub fn build_replay_complete_xml() -> String {
    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    format!(
        "<notification xmlns=\"{NOTIF_WRAP_NS}\"><eventTime>{ts}</eventTime><replayComplete xmlns=\"{REPLAY_MOD_NS}\"/></notification>"
    )
}

pub async fn handle_rpc(
    xml: &str,
    engine: &DatastoreEngine,
    username: &str,
    session_id: u64,
    source_host: Option<String>,
) -> RpcOutcome {
    handle_rpc_with_subscription_state(xml, engine, username, session_id, source_host, false).await
}

pub async fn handle_rpc_with_subscription_state(
    xml: &str,
    engine: &DatastoreEngine,
    username: &str,
    session_id: u64,
    source_host: Option<String>,
    subscription_active: bool,
) -> RpcOutcome {
    let ident = ClientIdentity::ssh(username, source_host);
    handle_rpc_full(xml, engine, &ident, session_id, subscription_active, None).await
}

pub async fn handle_rpc_full(
    xml: &str,
    engine: &DatastoreEngine,
    identity: &ClientIdentity,
    session_id: u64,
    subscription_active: bool,
    yang_push_ctx: Option<(&mut SessionYangPushRegistry, FrameSender)>,
) -> RpcOutcome {
    let parsed = parse_rpc(xml);
    let msg_id = parsed.message_id.as_deref().unwrap_or("1");
    let tx_attr = parsed
        .tx_id
        .as_deref()
        .map(|t| format!(" tx-id=\"{}\"", xml_escape(t)))
        .unwrap_or_default();

    let wrap_ok = || {
        format!(
            "<rpc-reply xmlns=\"{NETCONF_BASE_NS}\" message-id=\"{msg_id}\"{tx_attr}><ok/></rpc-reply>"
        )
    };
    let wrap_err = |err: NetconfError| {
        format!(
            "<rpc-reply xmlns=\"{NETCONF_BASE_NS}\" message-id=\"{msg_id}\"{tx_attr}>{}</rpc-reply>",
            err.to_rpc_error_xml()
        )
    };
    let ok_outcome = |reply_xml: String| RpcOutcome {
        reply_xml,
        close_after: false,
        subscription: None,
        immediate_notifications: Vec::new(),
    };

    if let Some(ref op_name) = parsed.op {
        if let Err(nacm_err) = engine.nacm().check_rpc(identity, op_name) {
            return ok_outcome(wrap_err(nacm_err));
        }
    }

    let username = identity.username.as_str();
    let source_host = identity.source_host.clone();

    match parsed.op.as_deref() {
        Some("close-session") => RpcOutcome {
            reply_xml: wrap_ok(),
            close_after: true,
            subscription: None,
            immediate_notifications: Vec::new(),
        },
        Some("get-config") => {
            if !engine.nacm().check_read_path(identity, "/") {
                return ok_outcome(wrap_err(NetconfError::access_denied(
                    "NACM denied read access",
                )));
            }
            let src = parsed.source.as_deref().unwrap_or("running");
            match engine
                .get_config_xml_with_provenance(src, parsed.with_provenance)
                .await
            {
                Ok(raw_xml) => match apply_optional_filter(&raw_xml, &parsed) {
                    Ok(filtered) => ok_outcome(format!(
                        "<rpc-reply xmlns=\"{NETCONF_BASE_NS}\" message-id=\"{msg_id}\"{tx_attr}><data>{filtered}</data></rpc-reply>"
                    )),
                    Err(e) => ok_outcome(wrap_err(e)),
                },
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("get") => {
            if !engine.nacm().check_read_path(identity, "/") {
                return ok_outcome(wrap_err(NetconfError::access_denied(
                    "NACM denied read access",
                )));
            }
            // If <source> was explicitly specified inside <get>, keep backward-compatible config read;
            // otherwise serve full RFC 6241 <get> (running + operational + RFC 8525 yang-library + RFC 6022 schemas + NACM).
            let raw_res = if let Some(ref src) = parsed.source {
                engine
                    .get_config_xml_with_provenance(src, parsed.with_provenance)
                    .await
            } else {
                engine
                    .get_nmda_data_xml("operational", None, parsed.with_origin, parsed.with_provenance)
                    .await
            };
            match raw_res {
                Ok(raw_xml) => match apply_optional_filter(&raw_xml, &parsed) {
                    Ok(filtered) => ok_outcome(format!(
                        "<rpc-reply xmlns=\"{NETCONF_BASE_NS}\" message-id=\"{msg_id}\"{tx_attr}><data>{filtered}</data></rpc-reply>"
                    )),
                    Err(e) => ok_outcome(wrap_err(e)),
                },
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("get-data") => {
            if !engine.nacm().check_read_path(identity, "/") {
                return ok_outcome(wrap_err(NetconfError::access_denied(
                    "NACM denied NMDA get-data read access",
                )));
            }
            let ds = parsed.datastore.as_deref().unwrap_or("ds:operational");
            match engine
                .get_nmda_data_xml(
                    ds,
                    parsed.config_filter,
                    parsed.with_origin,
                    parsed.with_provenance,
                )
                .await
            {
                Ok(raw_xml) => match apply_optional_filter(&raw_xml, &parsed) {
                    Ok(filtered) => ok_outcome(format!(
                        "<rpc-reply xmlns=\"{NETCONF_BASE_NS}\" message-id=\"{msg_id}\"{tx_attr}><data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-nmda\">{filtered}</data></rpc-reply>"
                    )),
                    Err(e) => ok_outcome(wrap_err(e)),
                },
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("validate") => {
            let res = if let Some(ref inline_xml) = parsed.inline_config_xml {
                engine.validate_xml_payload(inline_xml, false)
            } else {
                let src = parsed.source.as_deref().unwrap_or("candidate");
                engine.validate_datastore(src).await
            };
            match res {
                Ok(()) => ok_outcome(wrap_ok()),
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("get-schema") => {
            let Some(ref ident) = parsed.schema_identifier else {
                return ok_outcome(wrap_err(NetconfError::invalid_value(
                    "Missing <identifier> in <get-schema>",
                )));
            };
            match engine.get_schema(
                ident,
                parsed.schema_version.as_deref(),
                parsed.schema_format.as_deref(),
            ) {
                Ok(data_xml) => ok_outcome(format!(
                    "<rpc-reply xmlns=\"{NETCONF_BASE_NS}\" message-id=\"{msg_id}\"{tx_attr}>{data_xml}</rpc-reply>"
                )),
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("lock") => {
            let target = parsed.target.as_deref().unwrap_or("candidate");
            match engine.lock(target, session_id).await {
                Ok(()) => ok_outcome(wrap_ok()),
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("unlock") => {
            let target = parsed.target.as_deref().unwrap_or("candidate");
            match engine.unlock(target, session_id).await {
                Ok(()) => ok_outcome(wrap_ok()),
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("discard-changes") => match engine.discard_changes(session_id).await {
            Ok(()) => ok_outcome(wrap_ok()),
            Err(e) => ok_outcome(wrap_err(e)),
        },
        Some("edit-config") => {
            let target = parsed.target.as_deref().unwrap_or("candidate");
            if let Some(ref bad_origin) = parsed.invalid_writer_origin {
                return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                    "Unsupported writer-origin: {bad_origin}"
                ))));
            }
            if let Some(ref bad_prio) = parsed.invalid_priority {
                return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                    "Invalid priority (expected u8 0..=255): {bad_prio}"
                ))));
            }
            if let Some(ref bad_ttl) = parsed.invalid_ttl_secs {
                return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                    "Invalid ttl-secs (expected u64): {bad_ttl}"
                ))));
            }
            if let Some(ref cfg_xml) = parsed.inline_config_xml {
                if !cfg_xml.trim().is_empty() {
                    if let Err(schema_err) = engine.validate_xml_payload(cfg_xml, false) {
                        return ok_outcome(wrap_err(schema_err));
                    }
                }
            }
            if parsed.edits.is_empty() {
                if !parsed.lease_requests.is_empty() {
                    if let Err(e) = engine.nacm().check_write_path(
                        identity,
                        "mgunjan-provenance",
                        "/mgunjan-provenance:leases",
                        crate::nacm::AccessOp::Update,
                    ) {
                        return ok_outcome(wrap_err(e));
                    }
                    for req in &parsed.lease_requests {
                        if let Some(ref bad_origin) = req.invalid_owner_origin {
                            return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                                "Unsupported owner-origin: {bad_origin}"
                            ))));
                        }
                        if let Some(ref bad_prio) = req.invalid_priority {
                            return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                                "Invalid lease priority (expected u8 0..=255): {bad_prio}"
                            ))));
                        }
                        if let Some(ref bad_ttl) = req.invalid_ttl_secs {
                            return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                                "Invalid lease ttl-secs (expected u64): {bad_ttl}"
                            ))));
                        }
                        let lease_target = req.target.as_deref().unwrap_or("").trim();
                        let owner_principal = req
                            .owner_principal
                            .as_deref()
                            .unwrap_or(username);
                        let owner_origin = req
                            .owner_origin
                            .or(parsed.writer_origin)
                            .unwrap_or(WriterOrigin::O1Client);
                        let priority = req.priority.or(parsed.priority).unwrap_or(0);
                        let ttl_secs = req.ttl_secs.or(parsed.ttl_secs).unwrap_or(60);
                        if let Err(e) = engine
                            .acquire_lease(
                                lease_target,
                                owner_principal,
                                owner_origin,
                                priority,
                                std::time::Duration::from_secs(ttl_secs),
                            )
                            .await
                        {
                            return ok_outcome(wrap_err(e));
                        }
                    }
                    return ok_outcome(wrap_ok());
                }
                if let Some(ref cfg_xml) = parsed.inline_config_xml {
                    if !cfg_xml.trim().is_empty() {
                        let meta = WriteMeta {
                            tx_id: parsed.tx_id.clone(),
                            traceparent: parsed.traceparent.clone(),
                            writer_origin: parsed.writer_origin.unwrap_or(WriterOrigin::O1Client),
                            if_match: parsed.if_match.clone(),
                            priority: parsed.priority,
                            lease_ttl_secs: parsed.ttl_secs,
                        };
                        return match engine
                            .edit_generic_xml_with_identity(
                                target,
                                cfg_xml,
                                identity,
                                session_id,
                                meta,
                            )
                            .await
                        {
                            Ok(()) => ok_outcome(wrap_ok()),
                            Err(e) => ok_outcome(wrap_err(e)),
                        };
                    }
                }
                return ok_outcome(wrap_err(NetconfError::invalid_value(
                    "Missing administrativeState or managed object in edit-config",
                )));
            }
            let meta = WriteMeta {
                tx_id: parsed.tx_id.clone(),
                traceparent: parsed.traceparent.clone(),
                writer_origin: parsed.writer_origin.unwrap_or(WriterOrigin::O1Client),
                if_match: parsed.if_match.clone(),
                priority: parsed.priority,
                lease_ttl_secs: parsed.ttl_secs,
            };
            match engine
                .edit_objects_with_identity(target, &parsed.edits, identity, session_id, meta)
                .await
            {
                Ok(()) => ok_outcome(wrap_ok()),
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("commit") => {
            if let Some(ref bad_origin) = parsed.invalid_writer_origin {
                return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                    "Unsupported writer-origin: {bad_origin}"
                ))));
            }
            if let Some(ref bad_prio) = parsed.invalid_priority {
                return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                    "Invalid priority (expected u8 0..=255): {bad_prio}"
                ))));
            }
            let timeout = parsed
                .confirm_timeout
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(600);
            let meta = WriteMeta {
                tx_id: parsed.tx_id.clone(),
                traceparent: parsed.traceparent.clone(),
                writer_origin: parsed.writer_origin.unwrap_or(WriterOrigin::O1Client),
                if_match: parsed.if_match.clone(),
                priority: parsed.priority,
                lease_ttl_secs: parsed.ttl_secs,
            };
            match engine
                .commit_with_meta(
                    parsed.confirmed,
                    timeout,
                    parsed.persist,
                    parsed.persist_id,
                    username,
                    session_id,
                    source_host,
                    meta,
                )
                .await
            {
                Ok(()) => ok_outcome(wrap_ok()),
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("acquire-lease") => {
            if let Some(ref bad_origin) = parsed
                .invalid_lease_owner_origin
                .as_ref()
                .or(parsed.invalid_writer_origin.as_ref())
            {
                return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                    "Unsupported owner-origin: {bad_origin}"
                ))));
            }
            if let Some(ref bad_prio) = parsed.invalid_priority {
                return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                    "Invalid priority (expected u8 0..=255): {bad_prio}"
                ))));
            }
            if let Some(ref bad_ttl) = parsed.invalid_ttl_secs {
                return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                    "Invalid ttl-secs (expected u64): {bad_ttl}"
                ))));
            }
            let target = parsed
                .lease_target
                .as_deref()
                .or(parsed.target.as_deref())
                .unwrap_or("")
                .trim();
            let owner_principal = parsed
                .lease_owner_principal
                .as_deref()
                .unwrap_or(username);
            let owner_origin = parsed
                .lease_owner_origin
                .or(parsed.writer_origin)
                .unwrap_or(WriterOrigin::O1Client);
            let priority = parsed.priority.unwrap_or(0);
            let ttl_secs = parsed.ttl_secs.unwrap_or(60);
            match engine
                .acquire_lease(
                    target,
                    owner_principal,
                    owner_origin,
                    priority,
                    std::time::Duration::from_secs(ttl_secs),
                )
                .await
            {
                Ok(_) => ok_outcome(wrap_ok()),
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("release-lease") => {
            if let Some(ref bad_origin) = parsed
                .invalid_lease_owner_origin
                .as_ref()
                .or(parsed.invalid_writer_origin.as_ref())
            {
                return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                    "Unsupported owner-origin: {bad_origin}"
                ))));
            }
            if let Some(ref bad_prio) = parsed.invalid_priority {
                return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                    "Invalid priority (expected u8 0..=255): {bad_prio}"
                ))));
            }
            let target = parsed
                .lease_target
                .as_deref()
                .or(parsed.target.as_deref())
                .unwrap_or("")
                .trim();
            if target.is_empty() {
                return ok_outcome(wrap_err(NetconfError::invalid_value(
                    "Missing <target> in <release-lease>",
                )));
            }
            let owner_principal = parsed
                .lease_owner_principal
                .as_deref()
                .unwrap_or(username);
            let owner_origin = parsed
                .lease_owner_origin
                .or(parsed.writer_origin)
                .unwrap_or(WriterOrigin::O1Client);
            let priority = parsed.priority.unwrap_or(0);
            match engine
                .release_lease(target, owner_principal, owner_origin, priority)
                .await
            {
                Ok(_) => ok_outcome(wrap_ok()),
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("cancel-commit") => {
            match engine
                .cancel_commit(parsed.persist_id, username, session_id)
                .await
            {
                Ok(()) => ok_outcome(wrap_ok()),
                Err(e) => ok_outcome(wrap_err(e)),
            }
        }
        Some("create-subscription") => {
            if subscription_active {
                return ok_outcome(wrap_err(NetconfError::operation_failed(
                    "A NETCONF event subscription is already active on this session",
                )));
            }
            let replay_requested = parsed.start_time.is_some();
            let start_dt = if let Some(ref raw_ts) = parsed.start_time {
                match DateTime::parse_from_rfc3339(raw_ts) {
                    Ok(dt) => Some(dt.with_timezone(&Utc)),
                    Err(_) => {
                        return ok_outcome(wrap_err(NetconfError::invalid_value(format!(
                            "Invalid RFC 3339 startTime in create-subscription: {raw_ts}"
                        ))));
                    }
                }
            } else {
                None
            };
            let (replayed, watermark_seq, live_rx) =
                engine.replay_and_subscribe_with_watermark(start_dt).await;
            let permitted_replayed = replayed
                .into_iter()
                .filter(|ev| engine.notification_permitted_for(identity, ev))
                .collect();
            RpcOutcome {
                reply_xml: wrap_ok(),
                close_after: false,
                subscription: Some(SubscriptionInit {
                    replayed: permitted_replayed,
                    watermark_seq,
                    replay_requested,
                    live_rx,
                }),
                immediate_notifications: Vec::new(),
            }
        }
        Some("establish-subscription") => {
            let cmd = YangPushCommand::Establish(YangPushParams {
                datastore: parsed
                    .datastore
                    .unwrap_or_else(|| "ds:running".to_string()),
                xpath_filter: parsed.xpath_filter,
                period_centisecs: parsed.period_centisecs,
                dampening_centisecs: parsed.dampening_centisecs.unwrap_or(0),
                sync_on_start: parsed.sync_on_start.unwrap_or(false),
            });
            dispatch_yang_push(cmd, engine, identity, session_id, msg_id, &tx_attr, yang_push_ctx).await
        }
        Some("modify-subscription") => {
            let Some(sub_id) = parsed.subscription_id else {
                return ok_outcome(wrap_err(NetconfError::invalid_value(
                    "Missing <id> in <modify-subscription>",
                )));
            };
            let cmd = YangPushCommand::Modify {
                sub_id,
                xpath_filter: parsed.xpath_filter,
                period_centisecs: parsed.period_centisecs,
                dampening_centisecs: parsed.dampening_centisecs,
            };
            dispatch_yang_push(cmd, engine, identity, session_id, msg_id, &tx_attr, yang_push_ctx).await
        }
        Some("delete-subscription") | Some("kill-subscription") => {
            let kill = parsed.op.as_deref() == Some("kill-subscription");
            let Some(sub_id) = parsed.subscription_id else {
                return ok_outcome(wrap_err(NetconfError::invalid_value(
                    "Missing <id> in subscription termination RPC",
                )));
            };
            let cmd = YangPushCommand::Delete { sub_id, kill };
            dispatch_yang_push(cmd, engine, identity, session_id, msg_id, &tx_attr, yang_push_ctx).await
        }
        Some("verify-provenance-chain") => {
            let report = engine.verify_audit_chain().await;
            let tampered = report
                .tampered_seq
                .map(|s| format!("<tampered-seq>{s}</tampered-seq>"))
                .unwrap_or_default();
            let reason = report
                .reason
                .as_deref()
                .map(|r| format!("<reason>{}</reason>", xml_escape(r)))
                .unwrap_or_default();
            ok_outcome(format!(
                "<rpc-reply xmlns=\"{NETCONF_BASE_NS}\" message-id=\"{msg_id}\"{tx_attr}>\
                   <provenance-chain-status xmlns=\"{PROVENANCE_NS}\">\
                     <chain-valid>{}</chain-valid>\
                     <entries>{}</entries>\
                     <head-hash>{}</head-hash>\
                     {tampered}{reason}\
                   </provenance-chain-status>\
                 </rpc-reply>",
                report.valid,
                report.entries,
                xml_escape(&report.head_hash),
            ))
        }
        other => ok_outcome(wrap_err(NetconfError::invalid_value(format!(
            "Unsupported RPC operation: {:?}",
            other
        )))),
    }
}

async fn dispatch_yang_push(
    cmd: YangPushCommand,
    engine: &DatastoreEngine,
    identity: &ClientIdentity,
    session_id: u64,
    msg_id: &str,
    tx_attr: &str,
    yang_push_ctx: Option<(&mut SessionYangPushRegistry, FrameSender)>,
) -> RpcOutcome {
    let mut temp_reg = SessionYangPushRegistry::new();
    let noop_sender: FrameSender = Arc::new(|_xml: String| Box::pin(async { Ok(()) }));
    let (reg, sender) = match yang_push_ctx {
        Some((r, s)) => (r, s),
        None => (&mut temp_reg, noop_sender),
    };
    match reg.execute(cmd, engine, identity, session_id, sender).await {
        Ok((inner, immediate)) => RpcOutcome {
            reply_xml: format!(
                "<rpc-reply xmlns=\"{NETCONF_BASE_NS}\" message-id=\"{msg_id}\"{tx_attr}>{inner}</rpc-reply>"
            ),
            close_after: false,
            subscription: None,
            immediate_notifications: immediate,
        },
        Err(e) => RpcOutcome {
            reply_xml: format!(
                "<rpc-reply xmlns=\"{NETCONF_BASE_NS}\" message-id=\"{msg_id}\"{tx_attr}>{}</rpc-reply>",
                e.to_rpc_error_xml()
            ),
            close_after: false,
            subscription: None,
            immediate_notifications: Vec::new(),
        },
    }
}

fn apply_optional_filter(raw_xml: &str, parsed: &ParsedRpc) -> Result<String, NetconfError> {
    if let Some(ref xp) = parsed.xpath_filter {
        apply_xpath_filter(raw_xml, xp)
    } else if let Some(ref sub) = parsed.subtree_filter_xml {
        apply_subtree_filter(raw_xml, sub)
    } else {
        Ok(raw_xml.to_string())
    }
}

#[derive(Default, Debug)]
struct LeaseEditRequest {
    target: Option<String>,
    owner_principal: Option<String>,
    owner_origin: Option<WriterOrigin>,
    invalid_owner_origin: Option<String>,
    priority: Option<u8>,
    invalid_priority: Option<String>,
    ttl_secs: Option<u64>,
    invalid_ttl_secs: Option<String>,
}

#[derive(Default, Debug)]
struct ParsedRpc {
    message_id: Option<String>,
    op: Option<String>,
    source: Option<String>,
    target: Option<String>,
    datastore: Option<String>,
    edits: Vec<ObjectEdit>,
    inline_config_xml: Option<String>,
    xpath_filter: Option<String>,
    subtree_filter_xml: Option<String>,
    config_filter: Option<bool>,
    with_origin: bool,
    schema_identifier: Option<String>,
    schema_version: Option<String>,
    schema_format: Option<String>,
    subscription_id: Option<u64>,
    period_centisecs: Option<u64>,
    dampening_centisecs: Option<u64>,
    sync_on_start: Option<bool>,
    confirmed: bool,
    confirm_timeout: Option<String>,
    persist: Option<String>,
    persist_id: Option<String>,
    start_time: Option<String>,
    tx_id: Option<String>,
    if_match: Option<String>,
    priority: Option<u8>,
    invalid_priority: Option<String>,
    ttl_secs: Option<u64>,
    invalid_ttl_secs: Option<String>,
    lease_target: Option<String>,
    lease_owner_origin: Option<WriterOrigin>,
    invalid_lease_owner_origin: Option<String>,
    lease_owner_principal: Option<String>,
    lease_requests: Vec<LeaseEditRequest>,
    traceparent: Option<String>,
    writer_origin: Option<WriterOrigin>,
    invalid_writer_origin: Option<String>,
    with_provenance: bool,
}

#[derive(Debug)]
struct PendingObjectEdit {
    edit: ObjectEdit,
    has_explicit_id: bool,
}

impl PendingObjectEdit {
    fn new(kind: ManagedFunctionKind) -> Self {
        let default_id = match kind {
            ManagedFunctionKind::NRCellDU => "cell-1".to_string(),
            _ => String::new(),
        };
        Self {
            edit: ObjectEdit::new(kind, default_id),
            has_explicit_id: false,
        }
    }

    fn into_object_edit(self) -> ObjectEdit {
        self.edit
    }
}

fn parse_managed_kind(name: &str) -> Option<ManagedFunctionKind> {
    match name {
        "NRCellDU" => Some(ManagedFunctionKind::NRCellDU),
        "NRCellCU" => Some(ManagedFunctionKind::NRCellCU),
        "GNBCUCPFunction" => Some(ManagedFunctionKind::GNBCUCPFunction),
        "GNBCUUPFunction" => Some(ManagedFunctionKind::GNBCUUPFunction),
        "NTNFunction" => Some(ManagedFunctionKind::NTNFunction),
        "ISACFunction" => Some(ManagedFunctionKind::ISACFunction),
        _ => None,
    }
}

fn local_name(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    s.rsplit(':').next().unwrap_or(&s).to_string()
}

fn extract_inner_element_slice(xml: &str, tag_local: &str) -> Option<String> {
    // Locate `<tag` or `<prefix:tag` and return its inner XML slice cleanly
    let open_pat1 = format!("<{tag_local}");
    let pos = xml.find(&open_pat1).or_else(|| {
        let colon_pat = format!(":{tag_local}");
        xml.find(&colon_pat).and_then(|p| xml[..p].rfind('<'))
    })?;
    let rest = &xml[pos..];
    let gt = rest.find('>')?;
    if rest[..gt].ends_with('/') {
        return Some(String::new());
    }
    let after_open = &rest[gt + 1..];
    let close_pat1 = format!("</{tag_local}>");
    if let Some(end_idx) = after_open.rfind(&close_pat1) {
        return Some(after_open[..end_idx].to_string());
    }
    let colon_close = format!(":{tag_local}>");
    if let Some(cpos) = after_open.rfind(&colon_close) {
        if let Some(lt) = after_open[..cpos].rfind("</") {
            return Some(after_open[..lt].to_string());
        }
    }
    None
}

fn canonical_leaf_name(tag: &str) -> Option<&'static str> {
    match tag {
        "administrativeState" => Some("administrativeState"),
        "rrmPolicyId" | "aiRrmPolicyId" => Some("rrmPolicyId"),
        "orbitType" => Some("orbitType"),
        "altitudeKm" => Some("altitudeKm"),
        "minElevationDeg" => Some("minElevationDeg"),
        "beamFootprintMode" => Some("beamFootprintMode"),
        "sensingMode" => Some("sensingMode"),
        "bandwidthMhz" => Some("bandwidthMhz"),
        "carrierFreqGhz" => Some("carrierFreqGhz"),
        "sensingPrbBudgetPct" => Some("sensingPrbBudgetPct"),
        _ => None,
    }
}

fn extract_meta_attrs(
    e: &quick_xml::events::BytesStart<'_>,
    out: &mut ParsedRpc,
    current_edit: &mut Option<PendingObjectEdit>,
    current_lease: &mut Option<LeaseEditRequest>,
) {
    let elem_local = local_name(e.name().as_ref());
    let mut filter_is_xpath = false;
    let mut select_val: Option<String> = None;

    for attr in e.attributes().flatten() {
        let key = local_name(attr.key.as_ref());
        let val = String::from_utf8_lossy(&attr.value).into_owned();
        match key.as_str() {
            "message-id" if elem_local == "rpc" => out.message_id = Some(val),
            "tx-id" | "txid" => out.tx_id = Some(val),
            "if-match" | "etag" => {
                if let Some(ref mut ed) = current_edit {
                    if let Some(leaf_name) = canonical_leaf_name(&elem_local) {
                        ed.edit.leaf_if_match.insert(leaf_name.to_string(), val);
                    } else {
                        ed.edit.if_match = Some(val);
                    }
                } else {
                    out.if_match = Some(val);
                }
            }
            "priority" => {
                if let Some(ref mut lease) = current_lease {
                    match val.trim().parse::<u8>() {
                        Ok(p) => lease.priority = Some(p),
                        Err(_) => lease.invalid_priority = Some(val),
                    }
                } else {
                    match val.trim().parse::<u8>() {
                        Ok(p) => out.priority = Some(p),
                        Err(_) => out.invalid_priority = Some(val),
                    }
                }
            }
            "ttl-secs" | "ttl_secs" | "lease-ttl-secs" => {
                if let Some(ref mut lease) = current_lease {
                    match val.trim().parse::<u64>() {
                        Ok(t) => lease.ttl_secs = Some(t),
                        Err(_) => lease.invalid_ttl_secs = Some(val),
                    }
                } else {
                    match val.trim().parse::<u64>() {
                        Ok(t) => out.ttl_secs = Some(t),
                        Err(_) => out.invalid_ttl_secs = Some(val),
                    }
                }
            }
            "owner-origin" | "owner_origin" => {
                if let Some(ref mut lease) = current_lease {
                    if let Some(wo) = WriterOrigin::parse_str(&val) {
                        lease.owner_origin = Some(wo);
                    } else {
                        lease.invalid_owner_origin = Some(val);
                    }
                } else if let Some(wo) = WriterOrigin::parse_str(&val) {
                    out.lease_owner_origin = Some(wo);
                } else {
                    out.invalid_lease_owner_origin = Some(val);
                }
            }
            "owner-principal" | "owner_principal" => {
                if let Some(ref mut lease) = current_lease {
                    lease.owner_principal = Some(val);
                } else {
                    out.lease_owner_principal = Some(val);
                }
            }
            "target" if elem_local == "acquire-lease" || elem_local == "release-lease" => {
                out.lease_target = Some(val);
            }
            "traceparent" => out.traceparent = Some(val),
            "writer-origin" => {
                if let Some(wo) = WriterOrigin::parse_str(&val) {
                    out.writer_origin = Some(wo);
                } else {
                    out.invalid_writer_origin = Some(val);
                }
            }
            "with-provenance" | "with-metadata" if val == "true" || val == "1" => {
                out.with_provenance = true;
            }
            "type" if elem_local == "filter" && val == "xpath" => {
                filter_is_xpath = true;
            }
            "select" if elem_local == "filter" || elem_local == "xpath-filter" || elem_local == "datastore-xpath-filter" => {
                select_val = Some(val);
            }
            _ => {}
        }
    }
    if filter_is_xpath || select_val.is_some() {
        if let Some(sel) = select_val {
            out.xpath_filter = Some(sel);
        }
    }
}

fn parse_rpc(xml: &str) -> ParsedRpc {
    let mut out = ParsedRpc::default();
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut stack: Vec<String> = Vec::new();
    let mut current_edit: Option<PendingObjectEdit> = None;
    let mut current_lease: Option<LeaseEditRequest> = None;
    let mut saw_subtree_filter_tag = false;
    let mut saw_config_tag = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = local_name(e.name().as_ref());
                if name == "with-provenance" || name == "with-metadata" {
                    out.with_provenance = true;
                } else if name == "with-origin" {
                    out.with_origin = true;
                } else if stack.len() == 1 && stack[0] == "rpc" && out.op.is_none() {
                    out.op = Some(name.clone());
                } else if stack.last().map(|s| s.as_str()) == Some("source") {
                    if name == "config" {
                        saw_config_tag = true;
                    } else {
                        out.source = Some(name.clone());
                    }
                } else if stack.last().map(|s| s.as_str()) == Some("target") {
                    out.target = Some(name.clone());
                } else if name == "config" {
                    saw_config_tag = true;
                } else if name == "filter" || name == "subtree-filter" || name == "datastore-subtree-filter" {
                    if out.xpath_filter.is_none() {
                        saw_subtree_filter_tag = true;
                    }
                } else if name == "confirmed" {
                    out.confirmed = true;
                } else if name == "on-change" && out.sync_on_start.is_none() {
                    out.sync_on_start = Some(false);
                } else if name == "lease" && !saw_subtree_filter_tag {
                    current_lease = Some(LeaseEditRequest::default());
                } else if let Some(kind) = parse_managed_kind(&name) {
                    if !saw_subtree_filter_tag {
                        current_edit = Some(PendingObjectEdit::new(kind));
                    }
                }
                extract_meta_attrs(&e, &mut out, &mut current_edit, &mut current_lease);
                stack.push(name);
            }
            Ok(Event::Empty(e)) => {
                let name = local_name(e.name().as_ref());
                if name == "with-provenance" || name == "with-metadata" {
                    out.with_provenance = true;
                } else if name == "with-origin" {
                    out.with_origin = true;
                } else if stack.len() == 1 && stack[0] == "rpc" && out.op.is_none() {
                    out.op = Some(name.clone());
                } else if stack.last().map(|s| s.as_str()) == Some("source") {
                    if name == "config" {
                        saw_config_tag = true;
                    } else {
                        out.source = Some(name.clone());
                    }
                } else if stack.last().map(|s| s.as_str()) == Some("target") {
                    out.target = Some(name.clone());
                } else if name == "config" {
                    saw_config_tag = true;
                } else if name == "confirmed" {
                    out.confirmed = true;
                }
                extract_meta_attrs(&e, &mut out, &mut current_edit, &mut current_lease);
            }
            Ok(Event::Text(t)) => {
                let val = t.unescape().map(|c| c.into_owned()).unwrap_or_default();
                if val.is_empty() {
                    continue;
                }
                match stack.last().map(|s| s.as_str()) {
                    Some("id") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.id = val;
                            ed.has_explicit_id = true;
                        } else if matches!(
                            out.op.as_deref(),
                            Some("modify-subscription")
                                | Some("delete-subscription")
                                | Some("kill-subscription")
                        ) {
                            out.subscription_id = val.parse::<u64>().ok();
                        }
                    }
                    Some("administrativeState") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.administrative_state = Some(val);
                        }
                    }
                    Some("rrmPolicyId") | Some("aiRrmPolicyId") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.rrm_policy_id = Some(val);
                        }
                    }
                    Some("orbitType") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.orbit_type = Some(val);
                        }
                    }
                    Some("altitudeKm") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.altitude_km = val.parse::<u32>().ok();
                        }
                    }
                    Some("minElevationDeg") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.min_elevation_deg = val.parse::<u32>().ok();
                        }
                    }
                    Some("beamFootprintMode") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.beam_footprint_mode = Some(val);
                        }
                    }
                    Some("sensingMode") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.sensing_mode = Some(val);
                        }
                    }
                    Some("bandwidthMhz") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.bandwidth_mhz = val.parse::<u32>().ok();
                        }
                    }
                    Some("carrierFreqGhz") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.carrier_freq_ghz = val.parse::<u32>().ok();
                        }
                    }
                    Some("sensingPrbBudgetPct") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.sensing_prb_budget_pct = val.parse::<u32>().ok();
                        }
                    }
                    Some("target") | Some("target-path") => {
                        if let Some(ref mut lease) = current_lease {
                            lease.target = Some(val);
                        } else if matches!(
                            out.op.as_deref(),
                            Some("acquire-lease") | Some("release-lease")
                        ) {
                            out.lease_target = Some(val);
                        }
                    }
                    Some("owner-origin") | Some("owner_origin") => {
                        if let Some(ref mut lease) = current_lease {
                            if let Some(wo) = WriterOrigin::parse_str(&val) {
                                lease.owner_origin = Some(wo);
                            } else {
                                lease.invalid_owner_origin = Some(val);
                            }
                        } else if let Some(wo) = WriterOrigin::parse_str(&val) {
                            out.lease_owner_origin = Some(wo);
                        } else {
                            out.invalid_lease_owner_origin = Some(val);
                        }
                    }
                    Some("owner-principal") | Some("owner_principal") | Some("owner") => {
                        if let Some(ref mut lease) = current_lease {
                            lease.owner_principal = Some(val);
                        } else {
                            out.lease_owner_principal = Some(val);
                        }
                    }
                    Some("priority") => {
                        if let Some(ref mut lease) = current_lease {
                            match val.trim().parse::<u8>() {
                                Ok(p) => lease.priority = Some(p),
                                Err(_) => lease.invalid_priority = Some(val),
                            }
                        } else {
                            match val.trim().parse::<u8>() {
                                Ok(p) => out.priority = Some(p),
                                Err(_) => out.invalid_priority = Some(val),
                            }
                        }
                    }
                    Some("ttl-secs") | Some("ttl_secs") | Some("ttl") | Some("lease-ttl-secs") => {
                        if let Some(ref mut lease) = current_lease {
                            match val.trim().parse::<u64>() {
                                Ok(t) => lease.ttl_secs = Some(t),
                                Err(_) => lease.invalid_ttl_secs = Some(val),
                            }
                        } else {
                            match val.trim().parse::<u64>() {
                                Ok(t) => out.ttl_secs = Some(t),
                                Err(_) => out.invalid_ttl_secs = Some(val),
                            }
                        }
                    }
                    Some("if-match") | Some("etag") => {
                        if let Some(ref mut ed) = current_edit {
                            ed.edit.if_match = Some(val);
                        } else {
                            out.if_match = Some(val);
                        }
                    }
                    Some("datastore") => out.datastore = Some(val),
                    Some("xpath-filter") | Some("datastore-xpath-filter") => {
                        out.xpath_filter = Some(val);
                    }
                    Some("config-filter") => {
                        out.config_filter = match val.as_str() {
                            "true" | "1" => Some(true),
                            "false" | "0" => Some(false),
                            _ => None,
                        };
                    }
                    Some("identifier") => out.schema_identifier = Some(val),
                    Some("version") => out.schema_version = Some(val),
                    Some("format") => out.schema_format = Some(val),
                    Some("period") => out.period_centisecs = val.parse::<u64>().ok(),
                    Some("dampening-period") => out.dampening_centisecs = val.parse::<u64>().ok(),
                    Some("sync-on-start") => {
                        out.sync_on_start = Some(val == "true" || val == "1");
                    }
                    Some("confirm-timeout") => out.confirm_timeout = Some(val),
                    Some("persist") => out.persist = Some(val),
                    Some("persist-id") => out.persist_id = Some(val),
                    Some("startTime") => out.start_time = Some(val),
                    Some("tx-id") | Some("txid") => out.tx_id = Some(val),
                    Some("traceparent") => out.traceparent = Some(val),
                    Some("writer-origin") => {
                        if let Some(wo) = WriterOrigin::parse_str(&val) {
                            out.writer_origin = Some(wo);
                        } else {
                            out.invalid_writer_origin = Some(val);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let name = local_name(e.name().as_ref());
                if name == "lease" {
                    if let Some(lease) = current_lease.take() {
                        out.lease_requests.push(lease);
                    }
                } else if parse_managed_kind(&name).is_some() {
                    if let Some(ed) = current_edit.take() {
                        out.edits.push(ed.into_object_edit());
                    }
                }
                stack.pop();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    if saw_config_tag {
        out.inline_config_xml = extract_inner_element_slice(xml, "config");
    }
    if saw_subtree_filter_tag && out.xpath_filter.is_none() {
        out.subtree_filter_xml = extract_inner_element_slice(xml, "filter")
            .or_else(|| extract_inner_element_slice(xml, "subtree-filter"))
            .or_else(|| extract_inner_element_slice(xml, "datastore-subtree-filter"));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn edit_cell_rpc(msg_id: &str, target: &str, state: &str) -> String {
        format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"{msg_id}\">\
               <edit-config>\
                 <target><{target}/></target>\
                 <config>\
                   <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                     <NRCellDU><id>cell-1</id><attributes><administrativeState>{state}</administrativeState></attributes></NRCellDU>\
                   </managed-element>\
                 </config>\
               </edit-config>\
             </rpc>"
        )
    }

    #[tokio::test]
    async fn rpc_lifecycle_get_edit_confirmed_commit_persist_and_subscription() {
        let dir = tempdir().unwrap();
        let engine = DatastoreEngine::open(dir.path().join("state.json"), false).unwrap();
        let sid = engine.allocate_session_id().await.unwrap();
        let host = Some("127.0.0.1".to_string());

        let get_running = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"101\"><get-config><source><running/></source></get-config></rpc>"
        );
        let res = handle_rpc(&get_running, &engine, "smo", sid, host.clone()).await;
        assert!(res.reply_xml.contains("message-id=\"101\""));
        assert!(res.reply_xml.contains("<data>"));
        assert!(res.reply_xml.contains("<administrativeState>LOCKED</administrativeState>"));

        let edit_cand = edit_cell_rpc("102", "candidate", "UNLOCKED");
        let res = handle_rpc(&edit_cand, &engine, "smo", sid, host.clone()).await;
        assert!(res.reply_xml.contains("message-id=\"102\""));
        assert!(res.reply_xml.contains("<ok/>"));

        let get_cand = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"103\"><get-config><source><candidate/></source></get-config></rpc>"
        );
        let res_cand = handle_rpc(&get_cand, &engine, "smo", sid, host.clone()).await;
        assert!(res_cand.reply_xml.contains("<administrativeState>UNLOCKED</administrativeState>"));
        let res_run = handle_rpc(&get_running, &engine, "smo", sid, host.clone()).await;
        assert!(res_run.reply_xml.contains("<administrativeState>LOCKED</administrativeState>"));

        let confirmed_commit = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"104\">\
               <commit><confirmed/><confirm-timeout>300</confirm-timeout><persist>tok-rpc-1</persist></commit>\
             </rpc>"
        );
        let res = handle_rpc(&confirmed_commit, &engine, "smo", sid, host.clone()).await;
        assert!(res.reply_xml.contains("message-id=\"104\""));
        assert!(res.reply_xml.contains("<ok/>"));

        let res_run2 = handle_rpc(&get_running, &engine, "smo", sid, host.clone()).await;
        assert!(res_run2.reply_xml.contains("<administrativeState>UNLOCKED</administrativeState>"));

        let bad_confirm = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"105\">\
               <commit><persist-id>wrong-tok</persist-id></commit>\
             </rpc>"
        );
        let res = handle_rpc(&bad_confirm, &engine, "smo", sid, host.clone()).await;
        assert!(res.reply_xml.contains("message-id=\"105\""));
        assert!(res.reply_xml.contains("<rpc-error>"));
        assert!(res.reply_xml.contains("<error-tag>invalid-value</error-tag>"));

        let ok_confirm = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"106\">\
               <commit><persist-id>tok-rpc-1</persist-id></commit>\
             </rpc>"
        );
        let res = handle_rpc(&ok_confirm, &engine, "smo", sid, host.clone()).await;
        assert!(res.reply_xml.contains("message-id=\"106\""));
        assert!(res.reply_xml.contains("<ok/>"));

        let replay_confirm = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"107\">\
               <commit><persist-id>tok-rpc-1</persist-id></commit>\
             </rpc>"
        );
        let res = handle_rpc(&replay_confirm, &engine, "smo", sid, host.clone()).await;
        assert!(res.reply_xml.contains("<error-tag>invalid-value</error-tag>"));

        let sub_rpc = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"108\">\
               <create-subscription xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\">\
                 <stream>NETCONF</stream>\
                 <startTime>1970-01-01T00:00:00Z</startTime>\
               </create-subscription>\
             </rpc>"
        );
        let res = handle_rpc(&sub_rpc, &engine, "smo", sid, host.clone()).await;
        assert!(res.reply_xml.contains("message-id=\"108\""));
        assert!(res.reply_xml.contains("<ok/>"));

        let sub = res.subscription.expect("subscription should be established");
        assert!(sub.replay_requested);
        let mut live_rx = sub.live_rx;
        let xmls: Vec<String> = sub.replayed.iter().map(|n| n.to_notification_xml()).collect();
        assert_eq!(xmls.len(), 3);
        assert!(xmls[0].contains("<netconf-config-change xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-notifications\">"));
        assert!(xmls[0].contains(&format!("<changed-by><username>smo</username><session-id>{sid}</session-id><source-host>127.0.0.1</source-host></changed-by>")));
        assert!(xmls[0].contains("<datastore>running</datastore>"));
        assert!(xmls[1].contains("<netconf-confirmed-commit xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-notifications\">"));
        assert!(xmls[1].contains("<confirm-event>start</confirm-event>"));
        assert!(xmls[2].contains("<confirm-event>complete</confirm-event>"));
        assert!(build_replay_complete_xml().contains("<replayComplete xmlns=\"urn:ietf:params:xml:ns:netmod:notification\"/>"));

        let edit_run = edit_cell_rpc("109", "running", "LOCKED");
        let res = handle_rpc(&edit_run, &engine, "ops2", sid + 1, host).await;
        assert!(res.reply_xml.contains("<ok/>"));
        let live_ev = live_rx.recv().await.unwrap().to_notification_xml();
        assert!(live_ev.contains("<username>ops2</username>"));
        assert!(live_ev.contains("<netconf-config-change"));
    }

    #[tokio::test]
    async fn rpc_rejects_unissued_persist_id_and_invalid_inputs() {
        let dir = tempdir().unwrap();
        let engine = DatastoreEngine::open(dir.path().join("state.json"), false).unwrap();
        let sid = engine.allocate_session_id().await.unwrap();

        let idle_confirm = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"201\">\
               <commit><persist-id>never-issued</persist-id></commit>\
             </rpc>"
        );
        let res = handle_rpc(&idle_confirm, &engine, "smo", sid, None).await;
        assert!(res.reply_xml.contains("<error-tag>invalid-value</error-tag>"));

        let missing_state = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"202\">\
               <edit-config><target><candidate/></target><config/></edit-config>\
             </rpc>"
        );
        let res = handle_rpc(&missing_state, &engine, "smo", sid, None).await;
        assert!(res.reply_xml.contains("<error-tag>invalid-value</error-tag>"));

        let unsupported = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"203\"><kill-session/></rpc>"
        );
        let res = handle_rpc(&unsupported, &engine, "smo", sid, None).await;
        assert!(res.reply_xml.contains("<error-tag>invalid-value</error-tag>"));
    }

    #[tokio::test]
    async fn rpc_strict_persist_owner_denies_cross_principal_t6() {
        let dir = tempdir().unwrap();
        let engine = DatastoreEngine::open(dir.path().join("state.json"), true).unwrap();
        let sid_smo = engine.allocate_session_id().await.unwrap();
        let sid_ops2 = engine.allocate_session_id().await.unwrap();

        let edit_cand = edit_cell_rpc("301", "candidate", "UNLOCKED");
        assert!(handle_rpc(&edit_cand, &engine, "smo", sid_smo, None)
            .await
            .reply_xml
            .contains("<ok/>"));

        let confirmed = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"302\">\
               <commit><confirmed/><confirm-timeout>300</confirm-timeout><persist>rpc-t6-tok</persist></commit>\
             </rpc>"
        );
        assert!(handle_rpc(&confirmed, &engine, "smo", sid_smo, None)
            .await
            .reply_xml
            .contains("<ok/>"));

        let hijack_cancel = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"303\">\
               <cancel-commit><persist-id>rpc-t6-tok</persist-id></cancel-commit>\
             </rpc>"
        );
        let res_cancel = handle_rpc(&hijack_cancel, &engine, "ops2", sid_ops2, None).await;
        assert!(res_cancel.reply_xml.contains("<error-tag>access-denied</error-tag>"));

        let hijack_confirm = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"304\">\
               <commit><persist-id>rpc-t6-tok</persist-id></commit>\
             </rpc>"
        );
        let res_confirm = handle_rpc(&hijack_confirm, &engine, "ops2", sid_ops2, None).await;
        assert!(res_confirm.reply_xml.contains("<error-tag>access-denied</error-tag>"));

        let owner_confirm = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"305\">\
               <commit><persist-id>rpc-t6-tok</persist-id></commit>\
             </rpc>"
        );
        let res_ok = handle_rpc(&owner_confirm, &engine, "smo", sid_smo, None).await;
        assert!(res_ok.reply_xml.contains("<ok/>"));
    }

    #[tokio::test]
    async fn rpc_txid_traceparent_and_with_provenance_distinguish_h1_vs_h2() {
        let dir = tempdir().unwrap();
        let engine = DatastoreEngine::open(dir.path().join("state.json"), false).unwrap();
        let sid_smo = engine.allocate_session_id().await.unwrap();
        let sid_ops2 = engine.allocate_session_id().await.unwrap();

        assert!(build_server_hello(sid_smo).contains(CAP_WITH_PROVENANCE));
        assert!(build_server_hello(sid_smo).contains(CAP_TXID));

        let edit_h1 = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"401\" tx-id=\"tx-h1-edit\" traceparent=\"00-11111111111111111111111111111111-2222222222222222-01\">\
               <edit-config><target><candidate/></target><config>\
                 <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                   <NRCellDU><id>cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
                 </managed-element>\
               </config></edit-config>\
             </rpc>"
        );
        let res_edit = handle_rpc(&edit_h1, &engine, "smo", sid_smo, None).await;
        assert!(res_edit.reply_xml.contains("tx-id=\"tx-h1-edit\""));
        assert!(res_edit.reply_xml.contains("<ok/>"));

        let commit_h1 = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"402\">\
               <commit><tx-id>tx-h1-commit</tx-id><confirmed/><persist>p-h1</persist></commit>\
             </rpc>"
        );
        let res_commit = handle_rpc(&commit_h1, &engine, "smo", sid_smo, None).await;
        assert!(res_commit.reply_xml.contains("tx-id=\"tx-h1-commit\""));
        assert!(res_commit.reply_xml.contains("<ok/>"));

        let default_get = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"403\"><get-config><source><running/></source></get-config></rpc>"
        );
        let res_default = handle_rpc(&default_get, &engine, "smo", sid_smo, None).await;
        assert!(res_default.reply_xml.contains("<administrativeState>UNLOCKED</administrativeState>"));
        assert!(!res_default.reply_xml.contains("o1p:"));

        let prov_get = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"404\">\
               <get-config><source><running/></source><with-provenance/></get-config>\
             </rpc>"
        );
        let res_h1 = handle_rpc(&prov_get, &engine, "smo", sid_smo, None).await;
        assert!(res_h1.reply_xml.contains(&format!("xmlns:o1p=\"{PROVENANCE_NS}\"")));
        assert!(res_h1.reply_xml.contains("o1p:owner=\"smo\""));
        assert!(res_h1.reply_xml.contains(&format!("o1p:session-id=\"{sid_smo}\"")));
        assert!(res_h1.reply_xml.contains("o1p:tx-id=\"tx-h1-commit\""));
        assert!(res_h1.reply_xml.contains("o1p:traceparent=\"00-11111111111111111111111111111111-2222222222222222-01\""));

        let edit_ops2 = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"405\">\
               <edit-config tx-id=\"tx-h2-ops2\"><target><running/></target><config>\
                 <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                   <NRCellDU><id>cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
                 </managed-element>\
               </config></edit-config>\
             </rpc>"
        );
        let res_ops2 = handle_rpc(&edit_ops2, &engine, "ops2", sid_ops2, None).await;
        assert!(res_ops2.reply_xml.contains("tx-id=\"tx-h2-ops2\""));

        let prov_get_nested = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"406\">\
               <get><source><running/><with-provenance/></source></get>\
             </rpc>"
        );
        let res_h2 = handle_rpc(&prov_get_nested, &engine, "smo", sid_smo, None).await;
        assert!(res_h2.reply_xml.contains("o1p:owner=\"ops2\""));
        assert!(res_h2.reply_xml.contains(&format!("o1p:session-id=\"{sid_ops2}\"")));
        assert!(res_h2.reply_xml.contains("o1p:tx-id=\"tx-h2-ops2\""));

        let verify_rpc = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"407\"><verify-provenance-chain/></rpc>"
        );
        let res_verify = handle_rpc(&verify_rpc, &engine, "smo", sid_smo, None).await;
        assert!(res_verify.reply_xml.contains("<chain-valid>true</chain-valid>"));
        assert!(res_verify.reply_xml.contains("<entries>2</entries>"));
    }

    #[tokio::test]
    async fn rpc_ocu_nrm_policy_and_writer_origin_roundtrip() {
        let dir = tempdir().unwrap();
        let engine = DatastoreEngine::open(dir.path().join("state.json"), false).unwrap();
        let sid_smo = engine.allocate_session_id().await.unwrap();

        assert!(build_server_hello(sid_smo).contains("urn:mgunjan:o1-netconfd-rs:nrcellcu"));

        let edit_cu = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"501\" tx-id=\"tx-cu-rrm\" writer-origin=\"e2-xapp\">\
               <edit-config><target><running/></target><config>\
                 <ManagedElement xmlns=\"urn:mgunjan:o1-netconfd-rs:nrcellcu\">\
                   <GNBCUCPFunction><id>cucp-1</id><attributes><administrativeState>UNLOCKED</administrativeState><rrmPolicyId>rrm-handover-v1</rrmPolicyId></attributes></GNBCUCPFunction>\
                   <GNBCUUPFunction><id>cuup-1</id><attributes><administrativeState>UNLOCKED</administrativeState><rrmPolicyId>rrm-up-v1</rrmPolicyId></attributes></GNBCUUPFunction>\
                   <NRCellCU><id>cu-cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState><rrmPolicyId>slice-qos-v1</rrmPolicyId></attributes></NRCellCU>\
                 </ManagedElement>\
               </config></edit-config>\
             </rpc>"
        );
        let res = handle_rpc(&edit_cu, &engine, "smo", sid_smo, None).await;
        assert!(res.reply_xml.contains("<ok/>"));

        let get_prov = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"502\">\
               <get-config><source><running/></source><with-provenance/></get-config>\
             </rpc>"
        );
        let read_res = handle_rpc(&get_prov, &engine, "smo", sid_smo, None).await;
        assert!(read_res.reply_xml.contains("<GNBCUCPFunction><id>cucp-1</id>"));
        assert!(read_res.reply_xml.contains("<GNBCUUPFunction><id>cuup-1</id>"));
        assert!(read_res.reply_xml.contains("<NRCellCU><id>cu-cell-1</id>"));
        assert!(read_res.reply_xml.contains("slice-qos-v1"));
        assert!(read_res.reply_xml.contains("o1p:writer-origin=\"e2-xapp\""));
        assert!(read_res.reply_xml.contains("o1p:tx-id=\"tx-cu-rrm\""));

        let bad_origin = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"503\" writer-origin=\"unknown-loop\">\
               <edit-config><target><running/></target><config>\
                 <ManagedElement xmlns=\"urn:mgunjan:o1-netconfd-rs:nrcellcu\">\
                   <NRCellCU><id>cu-cell-1</id><attributes><administrativeState>LOCKED</administrativeState></attributes></NRCellCU>\
                 </ManagedElement>\
               </config></edit-config>\
             </rpc>"
        );
        let err_res = handle_rpc(&bad_origin, &engine, "smo", sid_smo, None).await;
        assert!(err_res.reply_xml.contains("<error-tag>invalid-value</error-tag>"));
    }

    #[tokio::test]
    async fn rpc_if_match_preconditions_and_stale_race_txid_mismatch() {
        let dir = tempdir().unwrap();
        let engine = DatastoreEngine::open(dir.path().join("rpc_if_match.json"), false).unwrap();
        let sid_mro = engine.allocate_session_id().await.unwrap();
        let sid_energy = engine.allocate_session_id().await.unwrap();

        // 1. Seed cell-1 with tx-id="tx-1"
        let seed_rpc = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"601\" tx-id=\"tx-1\" writer-origin=\"smo-rapp\">\
               <edit-config><target><running/></target><config>\
                 <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                   <NRCellDU><id>cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
                 </managed-element>\
               </config></edit-config>\
             </rpc>"
        );
        assert!(handle_rpc(&seed_rpc, &engine, "rapp-mro", sid_mro, None)
            .await
            .reply_xml
            .contains("<ok/>"));

        // 2. Conditional edit using o1p:if-match="tx-1" on <NRCellDU> succeeds and advances tx-id to tx-2
        let cond_edit = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"602\" tx-id=\"tx-2\" writer-origin=\"smo-rapp\">\
               <edit-config><target><running/></target><config>\
                 <managed-element xmlns=\"urn:demo:o1:nrcelldu\" xmlns:o1p=\"{PROVENANCE_NS}\">\
                   <NRCellDU o1p:if-match=\"tx-1\"><id>cell-1</id><attributes><administrativeState>SHUTTINGDOWN</administrativeState></attributes></NRCellDU>\
                 </managed-element>\
               </config></edit-config>\
             </rpc>"
        );
        assert!(handle_rpc(&cond_edit, &engine, "rapp-mro", sid_mro, None)
            .await
            .reply_xml
            .contains("<ok/>"));

        // 3. Stale read-modify-write by rapp-energy using stale txid:etag="tx-1" rejects with txid-mismatch
        let stale_edit = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"603\" tx-id=\"tx-energy-stale\" writer-origin=\"smo-rapp\">\
               <edit-config><target><running/></target><config>\
                 <managed-element xmlns=\"urn:demo:o1:nrcelldu\" xmlns:txid=\"{PROVENANCE_NS}\">\
                   <NRCellDU><id>cell-1</id><attributes><administrativeState txid:etag=\"tx-1\">LOCKED</administrativeState></attributes></NRCellDU>\
                 </managed-element>\
               </config></edit-config>\
             </rpc>"
        );
        let stale_reply = handle_rpc(&stale_edit, &engine, "rapp-energy", sid_energy, None).await;
        assert!(stale_reply.reply_xml.contains("<error-type>application</error-type>"));
        assert!(stale_reply.reply_xml.contains("<error-tag>operation-failed</error-tag>"));
        assert!(stale_reply.reply_xml.contains("<error-app-tag>txid-mismatch</error-app-tag>"));
        assert!(stale_reply.reply_xml.contains("tx-1"));
        assert!(stale_reply.reply_xml.contains("tx-2"));

        // 4. <commit> with <if-match> element: stale rejected, matching succeeds and advances tx-id
        let cand_edit = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"604\" tx-id=\"tx-3\">\
               <edit-config><target><candidate/></target><config>\
                 <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                   <NRCellDU><id>cell-1</id><attributes><administrativeState>LOCKED</administrativeState></attributes></NRCellDU>\
                 </managed-element>\
               </config></edit-config>\
             </rpc>"
        );
        assert!(handle_rpc(&cand_edit, &engine, "rapp-energy", sid_energy, None)
            .await
            .reply_xml
            .contains("<ok/>"));

        let stale_commit = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"605\">\
               <commit><if-match>tx-1</if-match></commit>\
             </rpc>"
        );
        let stale_commit_reply = handle_rpc(&stale_commit, &engine, "rapp-energy", sid_energy, None).await;
        assert!(stale_commit_reply.reply_xml.contains("<error-app-tag>txid-mismatch</error-app-tag>"));

        let ok_commit = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"606\">\
               <commit><if-match>tx-2</if-match></commit>\
             </rpc>"
        );
        assert!(handle_rpc(&ok_commit, &engine, "rapp-energy", sid_energy, None)
            .await
            .reply_xml
            .contains("<ok/>"));

        let get_prov = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"607\">\
               <get-config><source><running/></source><with-provenance/></get-config>\
             </rpc>"
        );
        let read_res = handle_rpc(&get_prov, &engine, "rapp-energy", sid_energy, None).await;
        assert!(read_res.reply_xml.contains("<administrativeState"));
        assert!(read_res.reply_xml.contains("LOCKED"));
        assert!(read_res.reply_xml.contains("o1p:tx-id=\"tx-3\""));
    }

    #[tokio::test]
    async fn rpc_priority_lease_acquire_conflict_override_and_release() {
        let dir = tempdir().unwrap();
        let engine = DatastoreEngine::open(dir.path().join("rpc_lease.json"), false).unwrap();
        let sid_sat = engine.allocate_session_id().await.unwrap();
        let sid_rapp = engine.allocate_session_id().await.unwrap();
        let sid_e2 = engine.allocate_session_id().await.unwrap();

        // 1. Acquire priority 80 lease via custom <acquire-lease> RPC
        let acq_rpc = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"701\">\
               <acquire-lease xmlns=\"{PROVENANCE_NS}\">\
                 <target>/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']</target>\
                 <owner-origin>sat-obc</owner-origin>\
                 <priority>80</priority>\
                 <ttl-secs>120</ttl-secs>\
               </acquire-lease>\
             </rpc>"
        );
        assert!(handle_rpc(&acq_rpc, &engine, "sat-ctrl", sid_sat, None)
            .await
            .reply_xml
            .contains("<ok/>"));

        // 2. Lower-priority SMO rApp blocked with lease-priority-conflict
        let low_edit = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"702\" writer-origin=\"smo-rapp\" priority=\"20\">\
               <edit-config><target><running/></target><config>\
                 <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                   <NRCellDU><id>cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
                 </managed-element>\
               </config></edit-config>\
             </rpc>"
        );
        let low_res = handle_rpc(&low_edit, &engine, "rapp-energy", sid_rapp, None).await;
        assert!(low_res.reply_xml.contains("<error-type>application</error-type>"));
        assert!(low_res.reply_xml.contains("<error-tag>operation-failed</error-tag>"));
        assert!(low_res.reply_xml.contains("<error-app-tag>lease-priority-conflict</error-app-tag>"));

        // 3. Higher-priority e2-xapp override succeeds
        let high_edit = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"703\" writer-origin=\"e2-xapp\" priority=\"95\">\
               <edit-config><target><running/></target><config>\
                 <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                   <NRCellDU><id>cell-1</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NRCellDU>\
                 </managed-element>\
               </config></edit-config>\
             </rpc>"
        );
        assert!(handle_rpc(&high_edit, &engine, "ric-xapp", sid_e2, None)
            .await
            .reply_xml
            .contains("<ok/>"));

        // 4. Release lease via <release-lease> -> lower-priority SMO rApp now succeeds
        let rel_rpc = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"704\">\
               <release-lease xmlns=\"{PROVENANCE_NS}\">\
                 <target>/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']</target>\
                 <owner-origin>sat-obc</owner-origin>\
               </release-lease>\
             </rpc>"
        );
        assert!(handle_rpc(&rel_rpc, &engine, "sat-ctrl", sid_sat, None)
            .await
            .reply_xml
            .contains("<ok/>"));
        assert!(handle_rpc(&low_edit, &engine, "rapp-energy", sid_rapp, None)
            .await
            .reply_xml
            .contains("<ok/>"));

        // 5. Acquire lease via <edit-config> with <leases xmlns="urn:mgunjan:o1-netconfd-rs:provenance:1.0">
        let edit_lease_rpc = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"705\">\
               <edit-config><target><running/></target><config>\
                 <leases xmlns=\"{PROVENANCE_NS}\">\
                   <lease>\
                     <target>cell-1</target>\
                     <owner-origin>e2-xapp</owner-origin>\
                     <priority>60</priority>\
                     <ttl-secs>60</ttl-secs>\
                   </lease>\
                 </leases>\
               </config></edit-config>\
             </rpc>"
        );
        assert!(handle_rpc(&edit_lease_rpc, &engine, "ric-xapp", sid_e2, None)
            .await
            .reply_xml
            .contains("<ok/>"));
        let blocked_again = handle_rpc(&low_edit, &engine, "rapp-energy", sid_rapp, None).await;
        assert!(blocked_again.reply_xml.contains("<error-app-tag>lease-priority-conflict</error-app-tag>"));
    }
}
