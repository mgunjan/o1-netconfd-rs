//! RFC 8639 Subscribed Notifications & RFC 8641 YANG-Push (`on-change` and `periodic`)
//! tagged with causal writer provenance for AI-RAN rApp & 3GPP NWDAF consumption (`#5`).

use crate::datastore::{
    xml_escape, ChangedBy, DatastoreEngine, NetconfError, NotificationPayload, NotificationRecord,
    NOTIF_WRAP_NS, PROVENANCE_NS,
};
use crate::nacm::ClientIdentity;
use crate::yang::{apply_xpath_filter, target_path_matches_xpath};
use chrono::{SecondsFormat, Utc};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, watch};
use tokio::task::AbortHandle;

pub const SUB_NOTIF_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications";
pub const YANG_PUSH_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-push";
pub const YANG_PATCH_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-patch";

static NEXT_YANG_PUSH_ID: AtomicU64 = AtomicU64::new(1001);

pub type FrameSender =
    Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<(), ()>> + Send>> + Send + Sync>;

#[derive(Debug, Clone)]
pub struct YangPushParams {
    pub datastore: String,
    pub xpath_filter: Option<String>,
    pub period_centisecs: Option<u64>,
    pub dampening_centisecs: u64,
    pub sync_on_start: bool,
}

#[derive(Debug, Clone)]
pub enum YangPushCommand {
    Establish(YangPushParams),
    Modify {
        sub_id: u64,
        xpath_filter: Option<String>,
        period_centisecs: Option<u64>,
        dampening_centisecs: Option<u64>,
    },
    Delete {
        sub_id: u64,
        kill: bool,
    },
}

struct ActiveYangPushSub {
    owner_session_id: u64,
    params_tx: watch::Sender<YangPushParams>,
    abort: AbortHandle,
}

#[derive(Default)]
pub struct SessionYangPushRegistry {
    subs: HashMap<u64, ActiveYangPushSub>,
}

impl SessionYangPushRegistry {
    pub fn new() -> Self {
        Self {
            subs: HashMap::new(),
        }
    }

    pub fn abort_all(&mut self) {
        for (_, sub) in self.subs.drain() {
            sub.abort.abort();
        }
    }

    pub async fn execute(
        &mut self,
        cmd: YangPushCommand,
        engine: &DatastoreEngine,
        identity: &ClientIdentity,
        session_id: u64,
        send_frame: FrameSender,
    ) -> Result<(String, Vec<String>), NetconfError> {
        match cmd {
            YangPushCommand::Establish(params) => {
                if params.period_centisecs.is_none() && params.datastore == "Invalid" {
                    return Err(NetconfError::invalid_value("Invalid YANG-Push datastore"));
                }
                let ds_norm = normalize_ds_name(&params.datastore);
                if !matches!(ds_norm.as_str(), "running" | "operational" | "candidate") {
                    return Err(NetconfError::invalid_value(format!(
                        "Unsupported YANG-Push datastore: {}",
                        params.datastore
                    )));
                }
                if let Some(ref xp) = params.xpath_filter {
                    // Validate XPath syntax early
                    let _ = apply_xpath_filter("<probe/>", xp)?;
                }

                let sub_id = NEXT_YANG_PUSH_ID.fetch_add(1, Ordering::Relaxed);
                let mut immediate_notifs = Vec::new();
                if params.period_centisecs.is_none() && params.sync_on_start {
                    let contents = render_push_snapshot(engine, &ds_norm, params.xpath_filter.as_deref()).await?;
                    immediate_notifs.push(build_push_update_xml(sub_id, &contents));
                }

                let watermark = engine.latest_notification_seq().await;
                let live_rx = engine.subscribe_notifications();
                let (params_tx, params_rx) = watch::channel(params.clone());
                let eng = engine.clone();
                let ident = identity.clone();

                let jh = if params.period_centisecs.is_some() {
                    tokio::spawn(run_periodic_loop(sub_id, eng, ident, params_rx, send_frame))
                } else {
                    tokio::spawn(run_on_change_loop(
                        sub_id,
                        eng,
                        ident,
                        watermark,
                        live_rx,
                        params_rx,
                        send_frame,
                    ))
                };

                self.subs.insert(
                    sub_id,
                    ActiveYangPushSub {
                        owner_session_id: session_id,
                        params_tx,
                        abort: jh.abort_handle(),
                    },
                );

                let inner_reply = format!("<id xmlns=\"{SUB_NOTIF_NS}\">{sub_id}</id>");
                Ok((inner_reply, immediate_notifs))
            }
            YangPushCommand::Modify {
                sub_id,
                xpath_filter,
                period_centisecs,
                dampening_centisecs,
            } => {
                let Some(active) = self.subs.get_mut(&sub_id) else {
                    return Err(NetconfError::invalid_value(format!(
                        "No active YANG-Push subscription with id {sub_id}"
                    )));
                };
                if active.owner_session_id != session_id {
                    return Err(NetconfError::access_denied(format!(
                        "Subscription {sub_id} belongs to another session"
                    )));
                }
                if let Some(ref xp) = xpath_filter {
                    let _ = apply_xpath_filter("<probe/>", xp)?;
                }
                let mut updated = active.params_tx.borrow().clone();
                if xpath_filter.is_some() {
                    updated.xpath_filter = xpath_filter;
                }
                if let Some(p) = period_centisecs {
                    updated.period_centisecs = Some(p.max(1));
                }
                if let Some(d) = dampening_centisecs {
                    updated.dampening_centisecs = d;
                }
                let _ = active.params_tx.send(updated.clone());
                let mod_notif = build_subscription_modified_xml(sub_id, &updated);
                Ok(("<ok/>".to_string(), vec![mod_notif]))
            }
            YangPushCommand::Delete { sub_id, kill } => {
                let Some(active) = self.subs.remove(&sub_id) else {
                    return Err(NetconfError::invalid_value(format!(
                        "No active YANG-Push subscription with id {sub_id}"
                    )));
                };
                if !kill && active.owner_session_id != session_id {
                    self.subs.insert(sub_id, active);
                    return Err(NetconfError::access_denied(format!(
                        "Subscription {sub_id} belongs to another session (use kill-subscription with admin privileges)"
                    )));
                }
                active.abort.abort();
                let term_notif = build_subscription_terminated_xml(sub_id);
                Ok(("<ok/>".to_string(), vec![term_notif]))
            }
        }
    }
}

impl Drop for SessionYangPushRegistry {
    fn drop(&mut self) {
        self.abort_all();
    }
}

fn normalize_ds_name(raw: &str) -> String {
    raw.rsplit(':').next().unwrap_or(raw).trim().to_string()
}

async fn render_push_snapshot(
    engine: &DatastoreEngine,
    ds_norm: &str,
    xpath_filter: Option<&str>,
) -> Result<String, NetconfError> {
    let raw = if ds_norm == "operational" {
        engine
            .get_nmda_data_xml("operational", None, false, true)
            .await?
    } else {
        engine
            .get_config_xml_with_provenance(ds_norm, true)
            .await?
    };
    if let Some(xp) = xpath_filter {
        apply_xpath_filter(&raw, xp)
    } else {
        Ok(raw)
    }
}

async fn run_periodic_loop(
    sub_id: u64,
    engine: DatastoreEngine,
    identity: ClientIdentity,
    params_rx: watch::Receiver<YangPushParams>,
    send_frame: FrameSender,
) {
    loop {
        let params = params_rx.borrow().clone();
        let centis = params.period_centisecs.unwrap_or(100).max(1);
        tokio::time::sleep(Duration::from_millis(centis * 10)).await;

        let ds_norm = normalize_ds_name(&params.datastore);
        if !engine.nacm().check_read_path(&identity, "/") {
            engine.nacm().record_denied_notification();
            continue;
        }
        if let Ok(contents) = render_push_snapshot(&engine, &ds_norm, params.xpath_filter.as_deref()).await {
            let xml = build_push_update_xml(sub_id, &contents);
            if send_frame(xml).await.is_err() {
                break;
            }
        }
    }
}

async fn run_on_change_loop(
    sub_id: u64,
    engine: DatastoreEngine,
    identity: ClientIdentity,
    mut last_sent_seq: u64,
    mut live_rx: broadcast::Receiver<NotificationRecord>,
    params_rx: watch::Receiver<YangPushParams>,
    send_frame: FrameSender,
) {
    loop {
        match live_rx.recv().await {
            Ok(rec) => {
                if rec.seq <= last_sent_seq {
                    continue;
                }
                let params = params_rx.borrow().clone();
                if params.dampening_centisecs > 0 {
                    tokio::time::sleep(Duration::from_millis(params.dampening_centisecs * 10)).await;
                }
                if let Some(xml) =
                    format_record_as_push_change(sub_id, &rec, &engine, &identity, &params).await
                {
                    if send_frame(xml).await.is_err() {
                        break;
                    }
                }
                last_sent_seq = rec.seq;
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::warn!(
                    sub_id,
                    skipped,
                    last_sent_seq,
                    "YANG-Push on-change subscriber lagged; recovering from WAL"
                );
                let missed = engine.notifications_after_seq(last_sent_seq).await;
                let params = params_rx.borrow().clone();
                for rec in missed {
                    if rec.seq <= last_sent_seq {
                        continue;
                    }
                    if let Some(xml) =
                        format_record_as_push_change(sub_id, &rec, &engine, &identity, &params).await
                    {
                        if send_frame(xml).await.is_err() {
                            return;
                        }
                    }
                    last_sent_seq = rec.seq;
                }
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

async fn format_record_as_push_change(
    sub_id: u64,
    rec: &NotificationRecord,
    engine: &DatastoreEngine,
    identity: &ClientIdentity,
    params: &YangPushParams,
) -> Option<String> {
    let NotificationPayload::ConfigChange {
        ref changed_by,
        ref targets,
        writer_origin,
        ref tx_id,
        ref traceparent,
        ..
    } = rec.payload
    else {
        return None;
    };

    let matched_targets: Vec<&String> = targets
        .iter()
        .filter(|t| target_path_matches_xpath(t, params.xpath_filter.as_deref()))
        .collect();
    if matched_targets.is_empty() {
        return None;
    }

    let permitted_targets: Vec<&&String> = matched_targets
        .iter()
        .filter(|t| engine.nacm().check_read_path(identity, t))
        .collect();
    if permitted_targets.is_empty() {
        engine.nacm().record_denied_notification();
        return None;
    }

    let (principal, sid_num) = match changed_by {
        ChangedBy::Server => ("server".to_string(), 0u64),
        ChangedBy::Session {
            username,
            session_id,
            ..
        } => (username.clone(), *session_id),
    };

    let ds_norm = normalize_ds_name(&params.datastore);
    let snapshot_xml = render_push_snapshot(engine, &ds_norm, params.xpath_filter.as_deref())
        .await
        .unwrap_or_default();

    let mut edits_xml = String::new();
    for (idx, t) in permitted_targets.iter().enumerate() {
        edits_xml.push_str(&format!(
            "<edit>\
               <edit-id>chg-{}-{idx}</edit-id>\
               <operation>replace</operation>\
               <target>{}</target>\
               <value>{snapshot_xml}</value>\
             </edit>",
            rec.seq,
            xml_escape(t),
        ));
    }

    let tx_xml = tx_id
        .as_ref()
        .map(|t| format!("<tx-id>{}</tx-id>", xml_escape(t)))
        .unwrap_or_default();
    let tp_xml = traceparent
        .as_ref()
        .map(|t| format!("<traceparent>{}</traceparent>", xml_escape(t)))
        .unwrap_or_default();
    let ts = rec.event_time.to_rfc3339_opts(SecondsFormat::Millis, true);

    Some(format!(
        "<notification xmlns=\"{NOTIF_WRAP_NS}\">\
           <eventTime>{ts}</eventTime>\
           <push-change-update xmlns=\"{YANG_PUSH_NS}\">\
             <id>{sub_id}</id>\
             <datastore-changes>\
               <yang-patch xmlns=\"{YANG_PATCH_NS}\">\
                 <patch-id>seq-{}</patch-id>\
                 {edits_xml}\
               </yang-patch>\
             </datastore-changes>\
             <provenance xmlns=\"{PROVENANCE_NS}\">\
               <writer-principal>{}</writer-principal>\
               <session-id>{sid_num}</session-id>\
               <writer-origin>{}</writer-origin>\
               {tx_xml}{tp_xml}\
               <audit-entry-hash>{}</audit-entry-hash>\
             </provenance>\
           </push-change-update>\
         </notification>",
        rec.seq,
        xml_escape(&principal),
        writer_origin.as_str(),
        xml_escape(&rec.entry_hash),
    ))
}

pub fn build_push_update_xml(sub_id: u64, datastore_contents_xml: &str) -> String {
    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    format!(
        "<notification xmlns=\"{NOTIF_WRAP_NS}\">\
           <eventTime>{ts}</eventTime>\
           <push-update xmlns=\"{YANG_PUSH_NS}\">\
             <id>{sub_id}</id>\
             <datastore-contents>{datastore_contents_xml}</datastore-contents>\
           </push-update>\
         </notification>"
    )
}

fn build_subscription_modified_xml(sub_id: u64, params: &YangPushParams) -> String {
    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let period_xml = params
        .period_centisecs
        .map(|p| format!("<period xmlns=\"{YANG_PUSH_NS}\">{p}</period>"))
        .unwrap_or_default();
    format!(
        "<notification xmlns=\"{NOTIF_WRAP_NS}\">\
           <eventTime>{ts}</eventTime>\
           <subscription-modified xmlns=\"{SUB_NOTIF_NS}\">\
             <id>{sub_id}</id>\
             {period_xml}\
           </subscription-modified>\
         </notification>"
    )
}

fn build_subscription_terminated_xml(sub_id: u64) -> String {
    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    format!(
        "<notification xmlns=\"{NOTIF_WRAP_NS}\">\
           <eventTime>{ts}</eventTime>\
           <subscription-terminated xmlns=\"{SUB_NOTIF_NS}\">\
             <id>{sub_id}</id>\
             <reason>no-such-subscription</reason>\
           </subscription-terminated>\
         </notification>"
    )
}
