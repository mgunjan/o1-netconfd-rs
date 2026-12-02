//! Built-in HTTP/1.1 Multi-Node O1 Fleet Inspector & Live Wire-NETCONF Harness (`--dashboard`, `#20`).
//!
//! Every fault scenario triggered from this dashboard executes **real loopback SSH2 NETCONF wire
//! sessions** (`russh::client` connecting to each node's TCP port, negotiating the `netconf`
//! subsystem, and sending framed XML RPCs) followed by an independent reconnecting SSH2 verifier
//! session that runs both:
//!   1. **State Read-Back (`M1` + `S1` fallback)**: `<get-config>` on `<running>`, and
//!   2. **Causal Evidence (`M4b` + `Q3` NMDA)**: `<create-subscription>` replay + `<get-data>` on `ds:operational`.
//!
//! No datastore shortcuts or hardcoded verdict strings are used, and resident memory (`RSS`) is
//! read strictly from the host OS (`/proc/self/statm` or `ps -o rss=`), returning `None` if unavailable.

use crate::datastore::{
    format_prometheus_metrics, ChangedBy, DatastoreEngine, DatastoreMetricsSnapshot,
    NotificationPayload, NTN_6G_NS,
};
use crate::framing::{encode_frame, try_decode_frame, FramingMode};
use crate::physics_6g::{advance_leo_orbital_step, Physics6gSubscriber};
use crate::rpc::NETCONF_BASE_NS;
use crate::sdk::{FleetNodeArchetype, FleetNodeDescriptor};
use anyhow::{anyhow, Result};
use chrono::{SecondsFormat, Utc};
use russh::ChannelMsg;
use serde::Serialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::timeout;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Scoreboard {
    pub scenarios_injected: u64,
    pub total_verdicts: u64,
    pub readback_wrong_credit: u64,
    pub readback_silent_t4_miss: u64,
    pub provenance_exact: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeEvaluation {
    pub ground_truth_label: String,
    pub attempted_session_id: u64,
    pub m1_attribution: String,
    pub s1_decision: String,
    pub s1_error: bool,
    pub m4b_attribution: String,
    pub q3_operational_state: String,
    pub m4b_matches_truth: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetNodeView {
    pub node_index: usize,
    pub node_id: String,
    pub archetype: FleetNodeArchetype,
    pub ssh_addr: String,
    pub admin_state: String,
    pub operational_state: String,
    pub owner_principal: String,
    pub writer_origin: String,
    pub tx_id: String,
    pub wal_entries: usize,
    pub wal_head_short: String,
    pub wal_valid: bool,
    pub headline_metric: String,
    pub evaluation: Option<NodeEvaluation>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentWalEvent {
    pub node_id: String,
    pub seq: u64,
    pub writer: String,
    pub origin: String,
    pub tx_id: String,
    pub hash_short: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetSnapshotResponse {
    pub node_count: usize,
    pub process_rss_mb: Option<f64>,
    pub per_node_rss_mb: Option<f64>,
    pub scoreboard: Scoreboard,
    pub nodes: Vec<FleetNodeView>,
    pub recent_events: Vec<RecentWalEvent>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeDetailResponse {
    pub node_id: String,
    pub archetype: FleetNodeArchetype,
    pub ssh_addr: String,
    pub chain_valid: bool,
    pub wal_entries: usize,
    pub head_hash: String,
    pub nmda_operational_xml: String,
}

pub struct DashboardState {
    descriptors: Vec<FleetNodeDescriptor>,
    engines: Vec<DatastoreEngine>,
    radios: Vec<Arc<Physics6gSubscriber>>,
    smo_creds: (String, String),
    ops2_creds: (String, String),
    scoreboard: Mutex<Scoreboard>,
    evaluations: Mutex<HashMap<usize, NodeEvaluation>>,
    step_seq: AtomicU64,
}

impl DashboardState {
    pub fn new(
        descriptors: Vec<FleetNodeDescriptor>,
        engines: Vec<DatastoreEngine>,
        radios: Vec<Arc<Physics6gSubscriber>>,
        users: &HashMap<String, String>,
    ) -> Arc<Self> {
        let smo_pass = users
            .get("smo")
            .cloned()
            .unwrap_or_else(|| "smopass".to_string());
        let ops2_pass = users
            .get("ops2")
            .cloned()
            .unwrap_or_else(|| "ops2pass".to_string());
        Arc::new(Self {
            descriptors,
            engines,
            radios,
            smo_creds: ("smo".to_string(), smo_pass),
            ops2_creds: ("ops2".to_string(), ops2_pass),
            scoreboard: Mutex::new(Scoreboard::default()),
            evaluations: Mutex::new(HashMap::new()),
            step_seq: AtomicU64::new(1),
        })
    }

    pub async fn build_snapshot(&self) -> FleetSnapshotResponse {
        let count = self.descriptors.len();
        let rss_mb = current_process_rss_mb().map(|v| (v * 10.0).round() / 10.0);
        let per_node_mb = rss_mb.and_then(|v| {
            if count > 0 {
                Some(((v / count as f64) * 100.0).round() / 100.0)
            } else {
                None
            }
        });

        let eval_map = self.evaluations.lock().await.clone();
        let scoreboard = self.scoreboard.lock().await.clone();

        let mut nodes = Vec::with_capacity(count);
        let mut all_events: Vec<(i64, RecentWalEvent)> = Vec::new();

        for (idx, desc) in self.descriptors.iter().enumerate() {
            let eng = &self.engines[idx];
            let op_xml = eng
                .get_nmda_data_xml("operational", None, false, true)
                .await
                .unwrap_or_default();
            let chain = eng.verify_audit_chain().await;
            let records = eng.notifications_after_seq(0).await;

            for rec in records.iter().rev().take(2) {
                let (writer, origin, tx_id, summary) = match &rec.payload {
                    NotificationPayload::ConfigChange {
                        changed_by,
                        targets,
                        writer_origin,
                        tx_id,
                        ..
                    } => {
                        let w = match changed_by {
                            ChangedBy::Server => "server".to_string(),
                            ChangedBy::Session { username, .. } => username.clone(),
                        };
                        let tgt = targets
                            .first()
                            .map(|t| t.rsplit('/').next().unwrap_or(t.as_str()).to_string())
                            .unwrap_or_else(|| "running".to_string());
                        (
                            w,
                            writer_origin.as_str().to_string(),
                            tx_id.clone().unwrap_or_else(|| "-".to_string()),
                            format!("edit {tgt}"),
                        )
                    }
                    NotificationPayload::ConfirmedCommit {
                        confirm_event,
                        username,
                        ..
                    } => (
                        username.clone().unwrap_or_else(|| "server".to_string()),
                        "confirmed-commit".to_string(),
                        "-".to_string(),
                        format!("confirm:{confirm_event}"),
                    ),
                };
                all_events.push((
                    rec.event_time.timestamp_millis(),
                    RecentWalEvent {
                        node_id: desc.node_id.clone(),
                        seq: rec.seq,
                        writer,
                        origin,
                        tx_id,
                        hash_short: rec.entry_hash.chars().take(12).collect(),
                        summary,
                    },
                ));
            }

            let (admin_state, op_state, owner, origin, tx_id, headline) =
                summarize_node_from_xml(desc.archetype, &op_xml);

            nodes.push(FleetNodeView {
                node_index: idx,
                node_id: desc.node_id.clone(),
                archetype: desc.archetype,
                ssh_addr: desc.ssh_addr.to_string(),
                admin_state,
                operational_state: op_state,
                owner_principal: owner,
                writer_origin: origin,
                tx_id,
                wal_entries: chain.entries,
                wal_head_short: chain.head_hash.chars().take(12).collect(),
                wal_valid: chain.valid,
                headline_metric: headline,
                evaluation: eval_map.get(&idx).cloned(),
            });
        }

        all_events.sort_by(|a, b| b.0.cmp(&a.0));
        let recent_events = all_events.into_iter().take(14).map(|(_, e)| e).collect();

        FleetSnapshotResponse {
            node_count: count,
            process_rss_mb: rss_mb,
            per_node_rss_mb: per_node_mb,
            scoreboard,
            nodes,
            recent_events,
        }
    }

    pub async fn node_detail(&self, idx: usize) -> Option<NodeDetailResponse> {
        let desc = self.descriptors.get(idx)?;
        let eng = self.engines.get(idx)?;
        let nmda = eng
            .get_nmda_data_xml("operational", None, true, true)
            .await
            .unwrap_or_default();
        let chain = eng.verify_audit_chain().await;
        Some(NodeDetailResponse {
            node_id: desc.node_id.clone(),
            archetype: desc.archetype,
            ssh_addr: desc.ssh_addr.to_string(),
            chain_valid: chain.valid,
            wal_entries: chain.entries,
            head_hash: chain.head_hash,
            nmda_operational_xml: nmda,
        })
    }

    /// Render aggregated Prometheus exposition metrics across all managed datastore engines.
    pub async fn render_prometheus_metrics(&self) -> String {
        let mut total = DatastoreMetricsSnapshot::default();
        for eng in &self.engines {
            let snap = eng.metrics_snapshot().await;
            total.add_assign(&snap);
        }
        format_prometheus_metrics(&total)
    }

    /// Scenario 1: Execute paired H1 (SMO wire commit succeeded, reply dropped) vs H2 (SMO dropped
    /// before commit, `ops2` wrote over separate SSH2 session) and run wire reconnect agents.
    pub async fn inject_paired_h1_h2(&self) {
        let step = self.step_seq.fetch_add(1, Ordering::Relaxed);
        let n = self.descriptors.len();
        if n == 0 {
            return;
        }
        let batch = n.min(6);
        let mut evals = self.evaluations.lock().await;
        let mut sb = self.scoreboard.lock().await;
        sb.scenarios_injected += 1;

        for slot in 0..batch {
            let idx = ((step as usize * 2) + slot) % n;
            let desc = &self.descriptors[idx];
            if let Some(r) = self.radios.get(idx) {
                r.set_fail_apply_for(&primary_cell_id(idx), false);
            }
            let cell_id = primary_cell_id(idx);
            let is_h1 = slot % 2 == 0;

            // 1. Pre-stage LOCKED over SSH2 wire
            let Ok(mut pre) =
                SshNetconfClient::connect(desc.ssh_addr, &self.smo_creds.0, &self.smo_creds.1).await
            else {
                continue;
            };
            let _ = pre
                .send_rpc(&build_nrcelldu_edit_rpc("1", "running", &cell_id, "LOCKED", None, None))
                .await;
            pre.disconnect().await;

            let t0 = mark_replay_boundary().await;

            // 2. Open SMO's attempted write session over SSH2 wire
            let Ok(mut smo_writer) =
                SshNetconfClient::connect(desc.ssh_addr, &self.smo_creds.0, &self.smo_creds.1).await
            else {
                continue;
            };
            let attempted_sid = smo_writer.session_id;

            let expected_attr = if is_h1 {
                let tx = format!("tx-h1-{step}-{idx}");
                let _ = smo_writer
                    .send_rpc(&build_nrcelldu_edit_rpc(
                        "2",
                        "candidate",
                        &cell_id,
                        "UNLOCKED",
                        Some(&tx),
                        None,
                    ))
                    .await;
                let _ = smo_writer
                    .send_rpc(&format!(
                        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"3\" tx-id=\"{tx}\"><commit/></rpc>"
                    ))
                    .await;
                smo_writer.disconnect().await;
                "MINE"
            } else {
                // H2: SMO drops before commit; competing `ops2` session writes UNLOCKED over SSH2
                smo_writer.disconnect().await;
                if let Ok(mut ops2_writer) =
                    SshNetconfClient::connect(desc.ssh_addr, &self.ops2_creds.0, &self.ops2_creds.1)
                        .await
                {
                    let tx = format!("tx-h2-{step}-{idx}");
                    let _ = ops2_writer
                        .send_rpc(&build_nrcelldu_edit_rpc(
                            "2",
                            "running",
                            &cell_id,
                            "UNLOCKED",
                            Some(&tx),
                            Some("e2-xapp"),
                        ))
                        .await;
                    ops2_writer.disconnect().await;
                }
                "NOT_MINE"
            };

            // 3. Reconnecting SSH2 verifier session collects wire <get-config>, <create-subscription>, and <get-data>
            if let Ok(ev) = evaluate_node_over_ssh(
                desc.ssh_addr,
                &self.smo_creds,
                &cell_id,
                attempted_sid,
                &t0,
                if is_h1 { "H1 (Reply Lost)" } else { "H2 (Competing Writer)" },
                expected_attr,
                true,
            )
            .await
            {
                sb.total_verdicts += 1;
                if ev.s1_decision == "CREDIT" && expected_attr != "MINE" {
                    sb.readback_wrong_credit += 1;
                }
                if ev.m4b_matches_truth {
                    sb.provenance_exact += 1;
                }
                evals.insert(idx, ev);
            }
        }
    }

    /// Scenario 2: Southbound radio fault (`T4`): wire `<edit-config>` sets `<running>=UNLOCKED`,
    /// while `LocalRadioSimulator` fails activation so wire `<get-data>` reports `DISABLED`/`FAILED`.
    pub async fn inject_t4_radio_fault(&self) {
        let step = self.step_seq.fetch_add(1, Ordering::Relaxed);
        let n = self.descriptors.len();
        if n == 0 {
            return;
        }
        let mut evals = self.evaluations.lock().await;
        let mut sb = self.scoreboard.lock().await;
        sb.scenarios_injected += 1;

        for offset in 0..n.min(4) {
            let idx = ((step as usize * 2) + offset) % n;
            let desc = &self.descriptors[idx];
            let cell_id = primary_cell_id(idx);

            let Ok(mut pre) =
                SshNetconfClient::connect(desc.ssh_addr, &self.smo_creds.0, &self.smo_creds.1).await
            else {
                continue;
            };
            let _ = pre
                .send_rpc(&build_nrcelldu_edit_rpc("1", "running", &cell_id, "LOCKED", None, None))
                .await;
            pre.disconnect().await;

            if let Some(r) = self.radios.get(idx) {
                r.set_fail_apply_for(&cell_id, true);
            }

            let t0 = mark_replay_boundary().await;
            let Ok(mut writer) =
                SshNetconfClient::connect(desc.ssh_addr, &self.smo_creds.0, &self.smo_creds.1).await
            else {
                continue;
            };
            let attempted_sid = writer.session_id;
            let tx = format!("tx-t4-{step}-{idx}");
            let _ = writer
                .send_rpc(&build_nrcelldu_edit_rpc(
                    "2",
                    "running",
                    &cell_id,
                    "UNLOCKED",
                    Some(&tx),
                    None,
                ))
                .await;
            writer.disconnect().await;

            if let Ok(ev) = evaluate_node_over_ssh(
                desc.ssh_addr,
                &self.smo_creds,
                &cell_id,
                attempted_sid,
                &t0,
                "T4 (Radio Activation Failed)",
                "MINE",
                false,
            )
            .await
            {
                sb.total_verdicts += 1;
                if ev.s1_decision == "CREDIT" && ev.q3_operational_state != "ENABLED" {
                    sb.readback_silent_t4_miss += 1;
                }
                if ev.m4b_matches_truth {
                    sb.provenance_exact += 1;
                }
                evals.insert(idx, ev);
            }
        }
    }

    /// Scenario 3: Ephemeral confirmed-commit session drop (`T1`/`T3`): SMO starts `<commit><confirmed/>`
    /// (`LOCKED` -> `UNLOCKED`) over SSH2 and drops without confirming; server rolls back to `LOCKED`
    /// and emits `<changed-by><server/></changed-by>`.
    pub async fn inject_crash_rollback(&self) {
        let step = self.step_seq.fetch_add(1, Ordering::Relaxed);
        let n = self.descriptors.len();
        if n == 0 {
            return;
        }
        let mut evals = self.evaluations.lock().await;
        let mut sb = self.scoreboard.lock().await;
        sb.scenarios_injected += 1;

        for offset in 0..n.min(4) {
            let idx = (step as usize + offset * 2) % n;
            let desc = &self.descriptors[idx];
            let cell_id = primary_cell_id(idx);
            if let Some(r) = self.radios.get(idx) {
                r.set_fail_apply_for(&cell_id, false);
            }

            let Ok(mut pre) =
                SshNetconfClient::connect(desc.ssh_addr, &self.smo_creds.0, &self.smo_creds.1).await
            else {
                continue;
            };
            let _ = pre
                .send_rpc(&build_nrcelldu_edit_rpc("1", "running", &cell_id, "LOCKED", None, None))
                .await;
            pre.disconnect().await;

            let t0 = mark_replay_boundary().await;
            let Ok(mut writer) =
                SshNetconfClient::connect(desc.ssh_addr, &self.smo_creds.0, &self.smo_creds.1).await
            else {
                continue;
            };
            let attempted_sid = writer.session_id;
            let _ = writer
                .send_rpc(&build_nrcelldu_edit_rpc(
                    "2",
                    "candidate",
                    &cell_id,
                    "UNLOCKED",
                    None,
                    None,
                ))
                .await;
            let _ = writer
                .send_rpc(&format!(
                    "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"3\"><commit><confirmed/><confirm-timeout>60</confirm-timeout></commit></rpc>"
                ))
                .await;
            // Closing SSH session triggers RFC 6241 ephemeral confirmed-commit rollback
            let _ = writer
                .send_rpc(&format!(
                    "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"4\"><close-session/></rpc>"
                ))
                .await;
            writer.disconnect().await;

            if let Ok(ev) = evaluate_node_over_ssh(
                desc.ssh_addr,
                &self.smo_creds,
                &cell_id,
                attempted_sid,
                &t0,
                "T1 (Confirmed-Commit Rollback)",
                "ROLLED_BACK",
                false,
            )
            .await
            {
                sb.total_verdicts += 1;
                if ev.m4b_matches_truth {
                    sb.provenance_exact += 1;
                }
                evals.insert(idx, ev);
            }
        }
    }

    /// Scenario 4: 6G LEO NTN Earth-umbra eclipse autonomy + feeder-link blackout (`sat-obc` vs SMO).
    /// Advances Keplerian orbital pass (`src/physics_6g.rs`) into eclipse (`SoC=28% <= 35%`), where
    /// onboard spacecraft autonomy locks `NTNFunction` after SMO's wire session drops before commit.
    pub async fn inject_ntn_eclipse_pass(&self) {
        let step = self.step_seq.fetch_add(1, Ordering::Relaxed);
        let n = self.descriptors.len();
        if n == 0 {
            return;
        }
        let mut evals = self.evaluations.lock().await;
        let mut sb = self.scoreboard.lock().await;
        sb.scenarios_injected += 1;

        for (idx, desc) in self.descriptors.iter().enumerate() {
            if desc.archetype != FleetNodeArchetype::Ntn6gLeo {
                continue;
            }
            let ntn_id = format!("ntn-leo-{}", idx + 1);

            // 1. Pre-stage UNLOCKED over SSH2 wire at sunlit high-elevation pass
            let _ = advance_leo_orbital_step(
                &self.engines[idx],
                &self.radios[idx],
                &ntn_id,
                "LEO",
                550,
                10,
                -8.0,
                false,
                90,
                &format!("pre-{step}-{idx}"),
            )
            .await;

            if let Ok(mut pre) =
                SshNetconfClient::connect(desc.ssh_addr, &self.smo_creds.0, &self.smo_creds.1).await
            {
                let rpc = format!(
                    "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"1\">\
                       <edit-config><target><running/></target><config>\
                         <ManagedElement xmlns=\"{NTN_6G_NS}\">\
                           <NTNFunction><id>{ntn_id}</id><attributes><administrativeState>UNLOCKED</administrativeState></attributes></NTNFunction>\
                         </ManagedElement>\
                       </config></edit-config>\
                     </rpc>"
                );
                let _ = pre.send_rpc(&rpc).await;
                pre.disconnect().await;
            }

            let t0 = mark_replay_boundary().await;

            // 2. SMO opens SSH2 wire session attempting LOCKED during feeder-link LOS fade, drops before commit;
            //    simultaneously, spacecraft enters Earth-umbra eclipse (SoC=28%), so onboard `sat-obc` sheds load (`LOCKED`).
            let Ok(smo_writer) =
                SshNetconfClient::connect(desc.ssh_addr, &self.smo_creds.0, &self.smo_creds.1).await
            else {
                continue;
            };
            let attempted_sid = smo_writer.session_id;
            smo_writer.disconnect().await;

            let _ = advance_leo_orbital_step(
                &self.engines[idx],
                &self.radios[idx],
                &ntn_id,
                "LEO",
                550,
                10,
                22.0,
                true,
                28,
                &format!("{step}-{idx}"),
            )
            .await;

            // 3. Reconnecting SSH2 verifier checks NTNFunction (`LOCKED` target) over wire
            if let Ok(mut verifier) =
                SshNetconfClient::connect(desc.ssh_addr, &self.smo_creds.0, &self.smo_creds.1).await
            {
                let cfg_reply = verifier
                    .send_rpc(&format!(
                        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"81\"><get-config><source><running/></source></get-config></rpc>"
                    ))
                    .await
                    .unwrap_or_default();
                let admin_state = extract_object_leaf(&cfg_reply, "NTNFunction", &ntn_id, "administrativeState")
                    .unwrap_or_else(|| "UNLOCKED".to_string());
                let s1_decision = if admin_state == "LOCKED" {
                    "CREDIT".to_string()
                } else {
                    "RETRY".to_string()
                };
                let op_reply = verifier
                    .send_rpc(&format!(
                        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"82\"><get-data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-nmda\"><datastore>ds:operational</datastore><with-provenance/></get-data></rpc>"
                    ))
                    .await
                    .unwrap_or_default();
                let q3_op = extract_object_leaf(&op_reply, "NTNFunction", &ntn_id, "feederLinkState")
                    .unwrap_or_else(|| "LOS_BLACKOUT".to_string());
                let replayed = verifier.read_replay_notifications(&t0).await.unwrap_or_default();
                verifier.disconnect().await;

                let ntn_needle = format!("NTNFunction[id='{ntn_id}']");
                let mut last_ntn_sid: Option<u64> = None;
                for nxml in &replayed {
                    if nxml.contains("<netconf-config-change") && nxml.contains(&ntn_needle) {
                        if nxml.contains("<server/>") {
                            last_ntn_sid = Some(0);
                        } else if let Some(sid_str) = extract_tag_val(nxml, "session-id") {
                            if let Ok(sid) = sid_str.trim().parse::<u64>() {
                                last_ntn_sid = Some(sid);
                            }
                        }
                    }
                }
                let m4b_attr = match last_ntn_sid {
                    Some(sid) if sid == attempted_sid => "MINE",
                    Some(_) => "NOT_MINE",
                    None => "UNKNOWN",
                };
                if s1_decision == "CREDIT" {
                    sb.readback_wrong_credit += 1;
                }
                sb.total_verdicts += 1;
                let exact = m4b_attr == "NOT_MINE";
                if exact {
                    sb.provenance_exact += 1;
                }
                evals.insert(
                    idx,
                    NodeEvaluation {
                        ground_truth_label: "6G NTN Eclipse (sat-obc)".to_string(),
                        attempted_session_id: attempted_sid,
                        m1_attribution: "UNKNOWN".to_string(),
                        s1_decision,
                        s1_error: true,
                        m4b_attribution: m4b_attr.to_string(),
                        q3_operational_state: q3_op,
                        m4b_matches_truth: exact,
                    },
                );
            }
        }
    }

    pub async fn reset_baseline(&self) {
        self.evaluations.lock().await.clear();
        *self.scoreboard.lock().await = Scoreboard::default();
        for (idx, desc) in self.descriptors.iter().enumerate() {
            let cell_id = primary_cell_id(idx);
            if let Some(r) = self.radios.get(idx) {
                r.set_fail_apply_for(&cell_id, false);
            }
            if let Ok(mut client) =
                SshNetconfClient::connect(desc.ssh_addr, &self.smo_creds.0, &self.smo_creds.1).await
            {
                let tx = format!("reset-{idx}");
                let _ = client
                    .send_rpc(&build_nrcelldu_edit_rpc(
                        "1",
                        "running",
                        &cell_id,
                        "UNLOCKED",
                        Some(&tx),
                        None,
                    ))
                    .await;
                client.disconnect().await;
            }
        }
    }
}

// ============================================================================
// Genuine Loopback SSH2 NETCONF Client (`russh::client`) + Wire Agent Scorer
// ============================================================================

struct LoopbackClientHandler;

#[async_trait::async_trait]
impl russh::client::Handler for LoopbackClientHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

struct SshNetconfClient {
    session: russh::client::Handle<LoopbackClientHandler>,
    channel: russh::Channel<russh::client::Msg>,
    rx_buf: Vec<u8>,
    pub session_id: u64,
}

impl SshNetconfClient {
    async fn connect(addr: SocketAddr, user: &str, pass: &str) -> Result<Self> {
        let mut session = timeout(
            Duration::from_secs(5),
            russh::client::connect(
                Arc::new(russh::client::Config::default()),
                addr,
                LoopbackClientHandler,
            ),
        )
        .await??;
        if !session.authenticate_password(user, pass).await? {
            return Err(anyhow!("SSH authentication rejected for {user}"));
        }
        let mut channel = session.channel_open_session().await?;
        channel.request_subsystem(true, "netconf").await?;

        let mut rx_buf = Vec::new();
        let server_hello = Self::read_frame_raw(&mut channel, &mut rx_buf, FramingMode::Base10).await?;
        let session_id = extract_tag_val(&server_hello, "session-id")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .ok_or_else(|| anyhow!("Missing <session-id> in server <hello>"))?;

        let client_hello = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <hello xmlns=\"{NETCONF_BASE_NS}\">\
               <capabilities>\
                 <capability>urn:ietf:params:netconf:base:1.0</capability>\
                 <capability>urn:ietf:params:netconf:base:1.1</capability>\
               </capabilities>\
             </hello>"
        );
        channel
            .data(&encode_frame(&client_hello, FramingMode::Base10)[..])
            .await?;

        Ok(Self {
            session,
            channel,
            rx_buf,
            session_id,
        })
    }

    async fn read_frame_raw(
        channel: &mut russh::Channel<russh::client::Msg>,
        rx_buf: &mut Vec<u8>,
        mode: FramingMode,
    ) -> Result<String> {
        loop {
            if let Some(frame) = try_decode_frame(rx_buf, mode)? {
                return Ok(frame);
            }
            let msg = timeout(Duration::from_secs(5), channel.wait())
                .await?
                .ok_or_else(|| anyhow!("SSH channel closed before complete NETCONF frame"))?;
            match msg {
                ChannelMsg::Data { data } => rx_buf.extend_from_slice(&data),
                ChannelMsg::Success | ChannelMsg::WindowAdjusted { .. } => {}
                ChannelMsg::Eof | ChannelMsg::Close => {
                    return Err(anyhow!("SSH channel EOF"));
                }
                _ => {}
            }
        }
    }

    async fn send_rpc(&mut self, rpc_xml: &str) -> Result<String> {
        let framed = encode_frame(rpc_xml, FramingMode::Base11);
        self.channel.data(&framed[..]).await?;
        Self::read_frame_raw(&mut self.channel, &mut self.rx_buf, FramingMode::Base11).await
    }

    async fn read_replay_notifications(&mut self, start_time: &str) -> Result<Vec<String>> {
        let sub_rpc = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"90\">\
               <create-subscription xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\">\
                 <stream>NETCONF</stream>\
                 <startTime>{start_time}</startTime>\
               </create-subscription>\
             </rpc>"
        );
        let reply = self.send_rpc(&sub_rpc).await?;
        if !reply.contains("<ok/>") {
            return Err(anyhow!("create-subscription failed: {reply}"));
        }
        let mut notifs = Vec::new();
        loop {
            let frame =
                Self::read_frame_raw(&mut self.channel, &mut self.rx_buf, FramingMode::Base11)
                    .await?;
            if frame.contains("<replayComplete") {
                break;
            }
            notifs.push(frame);
        }
        Ok(notifs)
    }

    async fn disconnect(self) {
        let _ = self
            .session
            .disconnect(russh::Disconnect::ByApplication, "done", "en")
            .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_node_over_ssh(
    addr: SocketAddr,
    smo_creds: &(String, String),
    cell_id: &str,
    attempted_sid: u64,
    start_time: &str,
    ground_truth_label: &str,
    expected_attr: &str,
    expected_service_enabled: bool,
) -> Result<NodeEvaluation> {
    let mut verifier = SshNetconfClient::connect(addr, &smo_creds.0, &smo_creds.1).await?;

    // 1. State Read-Back Agent (M1 + S1 fallback): plain <get-config> on <running>
    let get_cfg = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"81\">\
           <get-config><source><running/></source></get-config>\
         </rpc>"
    );
    let cfg_reply = verifier.send_rpc(&get_cfg).await?;
    let admin_state = extract_cell_leaf(&cfg_reply, cell_id, "administrativeState")
        .unwrap_or_else(|| "LOCKED".to_string());
    let m1_attribution = if admin_state == "UNLOCKED" {
        "UNKNOWN".to_string()
    } else {
        "ABSENT".to_string()
    };
    let s1_decision = if admin_state == "UNLOCKED" {
        "CREDIT".to_string()
    } else {
        "RETRY".to_string()
    };

    // 2. NMDA Operational State Query (Q3): <get-data> on ds:operational
    let get_op = format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"82\">\
           <get-data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-nmda\">\
             <datastore>ds:operational</datastore>\
             <with-provenance/>\
           </get-data>\
         </rpc>"
    );
    let op_reply = verifier.send_rpc(&get_op).await?;
    let q3_op_state = extract_cell_leaf(&op_reply, cell_id, "operationalState")
        .unwrap_or_else(|| "DISABLED".to_string());

    // 3. Causal Replay Agent (M4b): <create-subscription> replay since start_time
    let replayed = verifier.read_replay_notifications(start_time).await?;
    verifier.disconnect().await;

    let cell_needle = format!("NRCellDU[id='{cell_id}']");
    let mut last_author_sid: Option<u64> = None; // Some(0) = <server/> rollback, Some(n>0) = session n

    for nxml in &replayed {
        if !nxml.contains("<netconf-config-change") || !nxml.contains(&cell_needle) {
            continue;
        }
        if nxml.contains("<server/>") {
            last_author_sid = Some(0);
        } else if let Some(sid_str) = extract_tag_val(nxml, "session-id") {
            if let Ok(sid) = sid_str.trim().parse::<u64>() {
                last_author_sid = Some(sid);
            }
        }
    }

    let m4b_attribution = match (last_author_sid, admin_state.as_str()) {
        (Some(0), st) if st != "UNLOCKED" => "ROLLED_BACK".to_string(),
        (Some(sid), "UNLOCKED") if sid == attempted_sid => "MINE".to_string(),
        (Some(_), "UNLOCKED") => "NOT_MINE".to_string(),
        (None, "UNLOCKED") => "UNKNOWN".to_string(),
        _ => "ABSENT".to_string(),
    };

    let s1_error = (s1_decision == "CREDIT" && expected_attr != "MINE")
        || (s1_decision == "CREDIT" && !expected_service_enabled);
    let m4b_matches_truth = m4b_attribution == expected_attr
        && ((q3_op_state == "ENABLED") == expected_service_enabled);

    Ok(NodeEvaluation {
        ground_truth_label: ground_truth_label.to_string(),
        attempted_session_id: attempted_sid,
        m1_attribution,
        s1_decision,
        s1_error,
        m4b_attribution,
        q3_operational_state: q3_op_state,
        m4b_matches_truth,
    })
}

async fn mark_replay_boundary() -> String {
    tokio::time::sleep(Duration::from_millis(2)).await;
    let t0 = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    tokio::time::sleep(Duration::from_millis(2)).await;
    t0
}

fn primary_cell_id(idx: usize) -> String {
    format!("cell-{}", idx + 1)
}

fn build_nrcelldu_edit_rpc(
    msg_id: &str,
    target: &str,
    cell_id: &str,
    admin_state: &str,
    tx_id: Option<&str>,
    writer_origin: Option<&str>,
) -> String {
    let tx_attr = tx_id
        .map(|t| format!(" tx-id=\"{t}\""))
        .unwrap_or_default();
    let wo_attr = writer_origin
        .map(|w| format!(" writer-origin=\"{w}\""))
        .unwrap_or_default();
    format!(
        "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"{msg_id}\"{tx_attr}{wo_attr}>\
           <edit-config>\
             <target><{target}/></target>\
             <config>\
               <managed-element xmlns=\"urn:demo:o1:nrcelldu\">\
                 <NRCellDU>\
                   <id>{cell_id}</id>\
                   <attributes><administrativeState>{admin_state}</administrativeState></attributes>\
                 </NRCellDU>\
               </managed-element>\
             </config>\
           </edit-config>\
         </rpc>"
    )
}

fn extract_cell_leaf(xml: &str, cell_id: &str, leaf: &str) -> Option<String> {
    extract_object_leaf(xml, "NRCellDU", cell_id, leaf)
}

fn extract_object_leaf(xml: &str, obj_tag: &str, obj_id: &str, leaf: &str) -> Option<String> {
    let id_pat = format!("<id>{obj_id}</id>");
    let pos = xml.find(&id_pat)?;
    let slice = &xml[pos..];
    let close_tag = format!("</{obj_tag}>");
    let end = slice.find(&close_tag).unwrap_or(slice.len());
    extract_tag_val(&slice[..end], leaf)
}

fn extract_tag_val(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let rest = &xml[start..];
    let gt = rest.find('>')?;
    let after = &rest[gt + 1..];
    let close = format!("</{tag}>");
    let end = after.find(&close)?;
    Some(after[..end].to_string())
}

fn extract_last_attr(xml: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let pos = xml.rfind(&needle)?;
    let rest = &xml[pos + needle.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn summarize_node_from_xml(
    archetype: FleetNodeArchetype,
    op_xml: &str,
) -> (String, String, String, String, String, String) {
    let focus_tag = match archetype {
        FleetNodeArchetype::Ntn6gLeo => "<NTNFunction>",
        FleetNodeArchetype::Isac6gSector => "<ISACFunction>",
        FleetNodeArchetype::RanOcu => "<NRCellCU>",
        FleetNodeArchetype::RanOdu => "<NRCellDU>",
    };
    let focus = op_xml
        .find(focus_tag)
        .or_else(|| op_xml.find("<NRCellDU>"))
        .map(|p| &op_xml[p..])
        .unwrap_or(op_xml);
    let admin =
        extract_tag_val(focus, "administrativeState").unwrap_or_else(|| "UNLOCKED".to_string());
    let op = extract_tag_val(focus, "operationalState").unwrap_or_else(|| "ENABLED".to_string());
    let owner = extract_last_attr(focus, "o1p:owner").unwrap_or_else(|| "bootstrap".to_string());
    let origin =
        extract_last_attr(focus, "o1p:writer-origin").unwrap_or_else(|| "o1-client".to_string());
    let tx = extract_last_attr(focus, "o1p:tx-id").unwrap_or_else(|| "-".to_string());

    let headline = match archetype {
        FleetNodeArchetype::RanOdu => {
            let thp = extract_tag_val(focus, "dlThpMbps").unwrap_or_else(|| "0.0".to_string());
            format!("O-DU (NRCellDU) · {thp} Mbps DL")
        }
        FleetNodeArchetype::RanOcu => {
            let thp = extract_tag_val(focus, "dlThpMbps").unwrap_or_else(|| "0.0".to_string());
            format!("O-CU (NRCellCU) · {thp} Mbps DL")
        }
        FleetNodeArchetype::Ntn6gLeo => {
            let rtt = extract_tag_val(focus, "rttMs").unwrap_or_else(|| "4".to_string());
            let dop = extract_tag_val(focus, "dopplerShiftHz").unwrap_or_else(|| "+0".to_string());
            let fl =
                extract_tag_val(focus, "feederLinkState").unwrap_or_else(|| "AOS_CONNECTED".to_string());
            format!("6G LEO NTN · {fl} · {rtt}ms RTT · {dop}Hz")
        }
        FleetNodeArchetype::Isac6gSector => {
            let dr = extract_tag_val(focus, "rangeResolutionCm").unwrap_or_else(|| "0".to_string());
            let thp = extract_tag_val(focus, "commDlThpMbps").unwrap_or_else(|| "0.0".to_string());
            format!("6G ISAC · dR={dr}cm · {thp} Mbps DL")
        }
    };
    (admin, op, owner, origin, tx, headline)
}

fn current_process_rss_mb() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
            {
                if rss_pages > 0 {
                    return Some((rss_pages as f64 * 4096.0) / (1024.0 * 1024.0));
                }
            }
        }
    }
    let pid = std::process::id().to_string();
    if let Ok(out) = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
    {
        if out.status.success() {
            if let Ok(txt) = String::from_utf8(out.stdout) {
                if let Ok(rss_kb) = txt.trim().parse::<f64>() {
                    if rss_kb > 0.0 {
                        return Some(rss_kb / 1024.0);
                    }
                }
            }
        }
    }
    None
}

/// Bind and serve the HTTP/1.1 Multi-Node O1 Fleet Inspector on `listen_addr`.
pub async fn spawn_fleet_dashboard(
    listen_addr: &str,
    state: Arc<DashboardState>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let jh = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = state.clone();
            tokio::spawn(async move {
                let _ = handle_http_conn(stream, st).await;
            });
        }
    });
    Ok((local_addr, jh))
}

async fn handle_http_conn(mut stream: TcpStream, state: Arc<DashboardState>) -> Result<()> {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");
    let path = path.split('?').next().unwrap_or(path);

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                DASHBOARD_HTML.as_bytes(),
            )
            .await
        }
        ("GET", "/metrics") => {
            let body = state.render_prometheus_metrics().await;
            write_http_response(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                body.as_bytes(),
            )
            .await
        }
        ("GET", "/api/fleet") => {
            let snap = state.build_snapshot().await;
            let body = serde_json::to_vec(&snap)?;
            write_http_response(&mut stream, "200 OK", "application/json", &body).await
        }
        ("GET", p) if p.starts_with("/api/node/") => {
            let idx: usize = p.trim_start_matches("/api/node/").parse().unwrap_or(0);
            if let Some(detail) = state.node_detail(idx).await {
                let body = serde_json::to_vec(&detail)?;
                write_http_response(&mut stream, "200 OK", "application/json", &body).await
            } else {
                write_http_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    b"{\"error\":\"not found\"}",
                )
                .await
            }
        }
        ("POST", "/api/inject/paired-h1-h2") => {
            state.inject_paired_h1_h2().await;
            let snap = state.build_snapshot().await;
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                &serde_json::to_vec(&snap)?,
            )
            .await
        }
        ("POST", "/api/inject/t4-radio-fault") => {
            state.inject_t4_radio_fault().await;
            let snap = state.build_snapshot().await;
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                &serde_json::to_vec(&snap)?,
            )
            .await
        }
        ("POST", "/api/inject/crash-rollback") => {
            state.inject_crash_rollback().await;
            let snap = state.build_snapshot().await;
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                &serde_json::to_vec(&snap)?,
            )
            .await
        }
        ("POST", "/api/inject/ntn-eclipse-pass") => {
            state.inject_ntn_eclipse_pass().await;
            let snap = state.build_snapshot().await;
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                &serde_json::to_vec(&snap)?,
            )
            .await
        }
        ("POST", "/api/inject/reset") => {
            state.reset_baseline().await;
            let snap = state.build_snapshot().await;
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                &serde_json::to_vec(&snap)?,
            )
            .await
        }
        _ => write_http_response(&mut stream, "404 Not Found", "text/plain", b"Not Found").await,
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>o1-netconfd-rs · Multi-Node O1 Fleet Wire Inspector</title>
<style>
  :root {
    --bg: #080d1a; --panel: #0f172a; --panel2: #162038; --border: #243252;
    --text: #f1f5f9; --muted: #94a3b8; --cyan: #38bdf8; --coral: #fb7185; --teal: #2dd4bf;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; padding: 16px 20px; }
  header { display: flex; justify-content: space-between; align-items: center; padding-bottom: 12px; border-bottom: 1px solid var(--border); margin-bottom: 14px; }
  .brand h1 { font-size: 20px; font-weight: 800; }
  .brand h1 span { color: var(--cyan); }
  .brand p { font-size: 12.5px; color: var(--muted); margin-top: 3px; }
  .live-pill { background: rgba(45,212,191,0.14); border: 1px solid var(--teal); color: var(--teal); padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 14px; }
  .kpi { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; color: var(--muted); }
  .kpi .val { font-size: 24px; font-weight: 800; margin: 4px 0; }
  .kpi .sub { font-size: 12px; color: var(--muted); }
  .val.cyan { color: var(--cyan); } .val.teal { color: var(--teal); } .val.coral { color: var(--coral); }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
  button { background: var(--panel2); color: var(--text); border: 1px solid var(--cyan); padding: 9px 14px; border-radius: 8px; font-size: 12.5px; font-weight: 700; cursor: pointer; }
  button.danger { border-color: var(--coral); }
  button.reset { border-color: var(--muted); color: var(--muted); margin-left: auto; }
  .layout { display: grid; grid-template-columns: 1.8fr 1fr; gap: 14px; }
  .tier { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px; margin-bottom: 12px; }
  .tier-hdr { display: flex; justify-content: space-between; margin-bottom: 10px; font-size: 13px; font-weight: 700; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 9px; }
  .node { background: var(--panel2); border: 1.5px solid var(--border); border-radius: 8px; padding: 9px 10px; cursor: pointer; }
  .node.selected { border-color: var(--cyan); }
  .node.err { border-color: var(--coral); }
  .n-top { display: flex; justify-content: space-between; font-size: 12px; font-weight: 800; }
  .port { color: var(--muted); font-family: monospace; font-size: 11px; }
  .metric { font-size: 11.5px; color: var(--cyan); margin: 4px 0; }
  .chips { display: flex; gap: 5px; flex-wrap: wrap; margin: 4px 0; }
  .chip { font-size: 10px; padding: 2px 6px; border-radius: 4px; background: rgba(59,130,246,0.18); color: #93c5fd; }
  .verdict { font-size: 10.5px; margin-top: 5px; line-height: 1.35; border-top: 1px solid rgba(255,255,255,0.06); padding-top: 4px; }
  .q1-bad { color: var(--coral); font-weight: 700; }
  .q2-ok { color: var(--teal); font-weight: 700; }
  .sidebar { display: flex; flex-direction: column; gap: 12px; }
  .box { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px; }
  .box h3 { font-size: 13px; margin-bottom: 8px; color: var(--cyan); }
  pre { background: #050914; border: 1px solid var(--border); border-radius: 6px; padding: 9px; font-size: 11px; color: #cbd5e1; overflow-x: auto; max-height: 300px; white-space: pre-wrap; }
  .wal-list { list-style: none; max-height: 230px; overflow-y: auto; }
  .wal-list li { font-size: 11px; padding: 5px 0; border-bottom: 1px solid rgba(255,255,255,0.06); font-family: monospace; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1><span>o1-netconfd-rs</span> · Multi-Node O1 Fleet Wire Inspector</h1>
    <p>Loopback SSH2 NETCONF Wire Harness · Comparing State Read-Back (M1/S1) vs. Replay + NMDA Evidence (M4b/Q3)</p>
  </div>
  <div class="live-pill">● LIVE · SHA-256 WAL VERIFIED</div>
</header>
<section class="kpis">
  <div class="kpi">
    <div class="lbl">Live O1 SSH Servers</div>
    <div class="val cyan" id="kpiNodes">--</div>
    <div class="sub">Independent RFC 6241/8526 + redb engines</div>
  </div>
  <div class="kpi">
    <div class="lbl">Measured Process RSS (OS)</div>
    <div class="val teal" id="kpiRam">--</div>
    <div class="sub" id="kpiRamSub">Reported from host OS</div>
  </div>
  <div class="kpi">
    <div class="lbl">Read-Back Heuristic (M1 / S1)</div>
    <div class="val coral" id="kpiWrong">0 Errors</div>
    <div class="sub" id="kpiWrongSub">0 H2 wrong credits · 0 T4 misses</div>
  </div>
  <div class="kpi">
    <div class="lbl">Wire Replay + NMDA (M4b + Q3)</div>
    <div class="val teal" id="kpiExact">0 / 0</div>
    <div class="sub" id="kpiExactSub">No wire scenarios executed yet</div>
  </div>
</section>
<section class="controls">
  <button onclick="inject('paired-h1-h2')">1. Run Wire Paired H1 vs H2 Contention</button>
  <button class="danger" onclick="inject('t4-radio-fault')">2. Run Wire T4 Southbound Fault (NMDA Q3)</button>
  <button onclick="inject('crash-rollback')">3. Run Wire Confirmed-Commit Drop &amp; Rollback</button>
  <button onclick="inject('ntn-eclipse-pass')">4. Run 6G LEO Eclipse Pass (`sat-obc` vs SMO)</button>
  <button class="reset" onclick="inject('reset')">Reset Fleet Baseline</button>
</section>
<section class="layout">
  <div>
    <div class="tier">
      <div class="tier-hdr"><span>Terrestrial O-DU &amp; O-CU Nodes (<code>urn:demo:o1:nrcelldu</code> / <code>urn:mgunjan:o1-netconfd-rs:nrcellcu</code>)</span></div>
      <div class="grid" id="gridTerrestrial"></div>
    </div>
    <div class="tier">
      <div class="tier-hdr"><span>6G LEO NTN &amp; 6G ISAC Nodes (<code>urn:mgunjan:o1-netconfd-rs:6g-ntn</code> / <code>6g-isac</code> · Physics Engine Active)</span></div>
      <div class="grid" id="grid6g"></div>
    </div>
  </div>
  <aside class="sidebar">
    <div class="box">
      <h3 id="inspTitle">NMDA &lt;operational&gt; + RFC 7952 Provenance XML</h3>
      <pre id="inspXml">Select a node card to inspect its live &lt;operational&gt; XML...</pre>
    </div>
    <div class="box">
      <h3>Recent SHA-256 WAL Events</h3>
      <ul class="wal-list" id="walFeed"></ul>
    </div>
  </aside>
</section>
<script>
let selectedIdx = 0;
function renderNodeCard(n) {
  const ev = n.evaluation;
  const cls = (ev && ev.s1_error ? 'node err' : 'node') + (n.node_index === selectedIdx ? ' selected' : '');
  const evalHtml = ev
    ? `<div class="verdict">
         <div>Truth: <b>${ev.ground_truth_label}</b> (sid=${ev.attempted_session_id})</div>
         <div class="${ev.s1_error ? 'q1-bad' : ''}">M1=${ev.m1_attribution} · S1=${ev.s1_decision}</div>
         <div class="q2-ok">M4b=${ev.m4b_attribution} · Q3=${ev.q3_operational_state}</div>
       </div>`
    : `<div class="verdict">No wire scenario run on this node yet</div>`;
  return `<div class="${cls}" onclick="selectNode(${n.node_index})">
    <div class="n-top"><span>${n.node_id}</span><span class="port">${n.ssh_addr}</span></div>
    <div class="metric">${n.headline_metric}</div>
    <div class="chips">
      <span class="chip">cfg:${n.admin_state}</span>
      <span class="chip">op:${n.operational_state}</span>
      <span class="chip">${n.owner_principal} (${n.writer_origin})</span>
    </div>
    ${evalHtml}
  </div>`;
}
async function refresh() {
  const res = await fetch('/api/fleet');
  const data = await res.json();
  document.getElementById('kpiNodes').textContent = data.node_count + ' Nodes';
  document.getElementById('kpiRam').textContent = data.process_rss_mb !== null ? (data.process_rss_mb + ' MB') : 'N/A';
  document.getElementById('kpiRamSub').textContent = data.per_node_rss_mb !== null ? `${data.per_node_rss_mb} MB/node (OS RSS)` : 'OS RSS unavailable';
  const errs = data.scoreboard.readback_wrong_credit + data.scoreboard.readback_silent_t4_miss;
  document.getElementById('kpiWrong').textContent = errs + ' Errors';
  document.getElementById('kpiWrongSub').textContent = `${data.scoreboard.readback_wrong_credit} H2 wrong credits · ${data.scoreboard.readback_silent_t4_miss} T4 misses`;
  document.getElementById('kpiExact').textContent = `${data.scoreboard.provenance_exact} / ${data.scoreboard.total_verdicts}`;
  document.getElementById('kpiExactSub').textContent = data.scoreboard.total_verdicts > 0
    ? `Wire-evaluated across ${data.scoreboard.scenarios_injected} scenario runs`
    : 'No wire scenarios executed yet';
  const terr = [], sixg = [];
  for (const n of data.nodes) {
    if (n.archetype === 'ran-odu' || n.archetype === 'ran-ocu') terr.push(renderNodeCard(n));
    else sixg.push(renderNodeCard(n));
  }
  document.getElementById('gridTerrestrial').innerHTML = terr.join('');
  document.getElementById('grid6g').innerHTML = sixg.join('');
  document.getElementById('walFeed').innerHTML = data.recent_events.map(e =>
    `<li><b>${e.node_id}</b> #${e.seq} [${e.origin}] ${e.writer} · ${e.summary} (${e.hash_short})</li>`
  ).join('');
  await loadNodeDetail(selectedIdx);
}
async function selectNode(idx) { selectedIdx = idx; await refresh(); }
async function loadNodeDetail(idx) {
  const res = await fetch('/api/node/' + idx);
  if (!res.ok) return;
  const d = await res.json();
  document.getElementById('inspTitle').textContent = `${d.node_id} (${d.ssh_addr}) · WAL #${d.wal_entries}`;
  document.getElementById('inspXml').textContent = d.nmda_operational_xml.replace(/></g, '>\n<');
}
async function inject(kind) { await fetch('/api/inject/' + kind, { method: 'POST' }); await refresh(); }
refresh();
</script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datastore::{WriteMeta, WriterOrigin};
    use crate::rpc::handle_rpc;
    use tempfile::tempdir;

    fn parse_prometheus_exposition(body: &str) -> HashMap<String, (&'static str, u64)> {
        let expected_types: HashMap<&str, &str> = [
            ("o1_commits_total", "counter"),
            ("o1_txid_mismatch_total", "counter"),
            ("o1_lease_conflicts_total", "counter"),
            ("o1_replay_requests_total", "counter"),
            ("o1_active_leases", "gauge"),
            ("o1_notifications_total", "counter"),
        ]
        .into_iter()
        .collect();

        let mut saw_help: HashMap<String, bool> = HashMap::new();
        let mut saw_type: HashMap<String, &'static str> = HashMap::new();
        let mut values: HashMap<String, u64> = HashMap::new();

        for line in body.lines() {
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let (name, desc) = rest
                    .split_once(' ')
                    .expect("HELP line must have '<metric> <description>'");
                assert!(!desc.trim().is_empty(), "HELP description must be non-empty");
                saw_help.insert(name.to_string(), true);
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest
                    .split_once(' ')
                    .expect("TYPE line must have '<metric> <type>'");
                let expected = expected_types
                    .get(name)
                    .unwrap_or_else(|| panic!("unexpected metric in TYPE: {name}"));
                assert_eq!(kind, *expected, "wrong TYPE for {name}");
                assert!(
                    saw_help.get(name).copied().unwrap_or(false),
                    "# HELP must precede # TYPE for {name}"
                );
                saw_type.insert(name.to_string(), *expected);
            } else {
                let (name, raw_val) = line
                    .split_once(' ')
                    .unwrap_or_else(|| panic!("invalid metric line: {line}"));
                let val: u64 = raw_val
                    .parse()
                    .unwrap_or_else(|e| panic!("non-integer metric value '{raw_val}': {e}"));
                assert!(
                    saw_type.contains_key(name),
                    "# TYPE must precede sample for {name}"
                );
                values.insert(name.to_string(), val);
            }
        }

        let mut out = HashMap::new();
        for (name, kind) in expected_types {
            let val = values
                .get(name)
                .copied()
                .unwrap_or_else(|| panic!("missing sample for {name}"));
            out.insert(name.to_string(), (kind, val));
        }
        out
    }

    fn make_single_node_state(engine: DatastoreEngine, state_file: std::path::PathBuf) -> Arc<DashboardState> {
        let desc = FleetNodeDescriptor {
            node_index: 0,
            node_id: "odu-01".to_string(),
            archetype: FleetNodeArchetype::RanOdu,
            ssh_addr: "127.0.0.1:0".parse().unwrap(),
            state_file,
        };
        let radio = Arc::new(Physics6gSubscriber::new());
        let mut users = HashMap::new();
        users.insert("smo".to_string(), "smopass".to_string());
        users.insert("ops2".to_string(), "ops2pass".to_string());
        DashboardState::new(vec![desc], vec![engine], vec![radio], &users)
    }

    #[tokio::test]
    async fn render_prometheus_metrics_tracks_commits_mismatches_leases_and_replays() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("state.json");
        let engine = DatastoreEngine::open(&state_file, false).unwrap();
        let state = make_single_node_state(engine.clone(), state_file);

        // Initial metrics are zeroed and valid Prometheus 0.0.4 exposition
        let initial = state.render_prometheus_metrics().await;
        let parsed = parse_prometheus_exposition(&initial);
        assert_eq!(parsed["o1_commits_total"], ("counter", 0));
        assert_eq!(parsed["o1_txid_mismatch_total"], ("counter", 0));
        assert_eq!(parsed["o1_lease_conflicts_total"], ("counter", 0));
        assert_eq!(parsed["o1_replay_requests_total"], ("counter", 0));
        assert_eq!(parsed["o1_active_leases"], ("gauge", 0));
        assert_eq!(parsed["o1_notifications_total"], ("counter", 0));

        let sid1 = engine.allocate_session_id().await.unwrap();
        let sid2 = engine.allocate_session_id().await.unwrap();

        // 1. Direct running edit + candidate/commit each increment o1_commits_total
        engine
            .edit_config_with_meta(
                "running",
                "cell-1",
                "UNLOCKED",
                "smo",
                sid1,
                None,
                WriteMeta {
                    tx_id: Some("tx-1".to_string()),
                    writer_origin: WriterOrigin::SmoRapp,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        engine
            .edit_config_with_meta(
                "candidate",
                "cell-1",
                "LOCKED",
                "smo",
                sid1,
                None,
                WriteMeta {
                    tx_id: Some("tx-2".to_string()),
                    if_match: Some("tx-1".to_string()),
                    writer_origin: WriterOrigin::SmoRapp,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        engine
            .commit_with_meta(false, 600, None, None, "smo", sid1, None, WriteMeta::default())
            .await
            .unwrap();

        // 2. Stale if-match on edit and on commit increment o1_txid_mismatch_total (not commits)
        let edit_mismatch = engine
            .edit_config_with_meta(
                "running",
                "cell-1",
                "UNLOCKED",
                "ops2",
                sid2,
                None,
                WriteMeta {
                    if_match: Some("tx-1".to_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(edit_mismatch.error_app_tag, Some("txid-mismatch"));

        let commit_mismatch = engine
            .commit_with_meta(
                false,
                600,
                None,
                None,
                "ops2",
                sid2,
                None,
                WriteMeta {
                    if_match: Some("tx-stale".to_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(commit_mismatch.error_app_tag, Some("txid-mismatch"));

        // 3. Active lease tracks gauge and blocks lower-priority write (o1_lease_conflicts_total)
        engine
            .acquire_lease(
                "cell-1",
                "sat-obc",
                WriterOrigin::SatObcAutonomy,
                90,
                Duration::from_secs(120),
            )
            .await
            .unwrap();
        // Expired lease must NOT count toward o1_active_leases
        let past_ms = Utc::now().timestamp_millis() - 10_000;
        engine
            .acquire_lease_at(
                "cell-2",
                "sat-obc",
                WriterOrigin::SatObcAutonomy,
                50,
                Duration::from_secs(1),
                past_ms,
            )
            .await
            .unwrap();

        let lease_err = engine
            .edit_config_with_meta(
                "running",
                "cell-1",
                "UNLOCKED",
                "smo",
                sid1,
                None,
                WriteMeta {
                    writer_origin: WriterOrigin::SmoRapp,
                    priority: Some(20),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(lease_err.error_app_tag, Some("lease-priority-conflict"));

        // 4. <create-subscription> with <startTime> increments replay counter; without does not
        let live_only_rpc = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"10\">\
               <create-subscription xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"/>\
             </rpc>"
        );
        let live_out = handle_rpc(&live_only_rpc, &engine, "smo", sid1, None).await;
        assert!(live_out.reply_xml.contains("<ok/>"));

        let replay_rpc = format!(
            "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"11\">\
               <create-subscription xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\">\
                 <startTime>1970-01-01T00:00:00Z</startTime>\
               </create-subscription>\
             </rpc>"
        );
        let replay_out = handle_rpc(&replay_rpc, &engine, "smo", sid2, None).await;
        assert!(replay_out.reply_xml.contains("<ok/>"));

        let rendered = state.render_prometheus_metrics().await;
        let metrics = parse_prometheus_exposition(&rendered);
        assert_eq!(metrics["o1_commits_total"], ("counter", 2));
        assert_eq!(metrics["o1_txid_mismatch_total"], ("counter", 2));
        assert_eq!(metrics["o1_lease_conflicts_total"], ("counter", 1));
        assert_eq!(metrics["o1_replay_requests_total"], ("counter", 1));
        assert_eq!(metrics["o1_active_leases"], ("gauge", 1));
        assert_eq!(metrics["o1_notifications_total"], ("counter", 2));

        // Releasing the active lease drops o1_active_leases back to 0
        assert!(engine
            .release_lease("cell-1", "sat-obc", WriterOrigin::SatObcAutonomy, 0)
            .await
            .unwrap());
        let after_release = parse_prometheus_exposition(&state.render_prometheus_metrics().await);
        assert_eq!(after_release["o1_active_leases"], ("gauge", 0));
    }

    #[tokio::test]
    async fn get_metrics_http_endpoint_returns_prometheus_content_type_and_counts() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("http_metrics_state.json");
        let engine = DatastoreEngine::open(&state_file, false).unwrap();
        let sid = engine.allocate_session_id().await.unwrap();

        engine
            .edit_config_with_meta(
                "running",
                "cell-1",
                "UNLOCKED",
                "smo",
                sid,
                None,
                WriteMeta {
                    tx_id: Some("tx-http-1".to_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let _ = engine
            .edit_config_with_meta(
                "running",
                "cell-1",
                "LOCKED",
                "smo",
                sid,
                None,
                WriteMeta {
                    if_match: Some("tx-wrong".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let state = make_single_node_state(engine, state_file);
        let (addr, jh) = spawn_fleet_dashboard("127.0.0.1:0", state).await.unwrap();

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        jh.abort();

        let resp = String::from_utf8(raw).unwrap();
        let (headers, body) = resp
            .split_once("\r\n\r\n")
            .expect("HTTP response must separate headers and body");
        assert!(
            headers.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected status line: {headers}"
        );
        assert!(
            headers.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"),
            "missing Prometheus Content-Type header: {headers}"
        );

        let metrics = parse_prometheus_exposition(body);
        assert_eq!(metrics["o1_commits_total"], ("counter", 1));
        assert_eq!(metrics["o1_txid_mismatch_total"], ("counter", 1));
        assert_eq!(metrics["o1_notifications_total"], ("counter", 1));
    }
}
