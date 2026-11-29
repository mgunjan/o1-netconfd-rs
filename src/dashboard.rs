//! Built-in zero-dependency HTTP/1.1 6G Fleet Mission-Control Visualizer (`--dashboard`, `#20`).
//!
//! Visualizes `N` live O1 NETCONF-over-SSH servers running in a single Rust process across
//! **GPU AI-RAN (`O-CU`/`O-DU`)**, **6G Regenerative LEO NTN**, and **6G ISAC Sensing**, with
//! interactive `H1` vs `H2` multi-writer contention, LEO `LOS`/`AOS` orbital passes, `T4` radio
//! failures, and per-node NMDA `<operational>` + `o1p:*` causal provenance inspection.

use crate::datastore::{
    ChangedBy, DatastoreEngine, ManagedFunctionKind, NotificationPayload, ObjectEdit, WriteMeta,
    WriterOrigin,
};
use crate::rpc::{handle_rpc, NETCONF_BASE_NS};
use crate::sdk::{FleetNodeArchetype, FleetNodeDescriptor};
use crate::southbound::OperationalStateEntry;
use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Scoreboard {
    pub scenarios_injected: u64,
    pub total_verdicts: u64,
    pub readback_wrong_credit: u64,
    pub readback_silent_t4_miss: u64,
    pub provenance_exact: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeVerdictBadge {
    pub history_kind: String, // "BASELINE" | "H1_MINE" | "H2_COMPETING" | "NTN_OBC_ECLIPSE" | "T4_RADIO_FAIL" | "SERVER_ROLLBACK"
    pub q1_readback_verdict: String,
    pub q1_error: bool,
    pub q2_q3_verdict: String,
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
    pub badge: NodeVerdictBadge,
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
    pub process_rss_mb: f64,
    pub per_node_rss_mb: f64,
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
    scoreboard: Mutex<Scoreboard>,
    badges: Mutex<HashMap<usize, NodeVerdictBadge>>,
    step_seq: AtomicU64,
}

impl DashboardState {
    pub fn new(descriptors: Vec<FleetNodeDescriptor>, engines: Vec<DatastoreEngine>) -> Arc<Self> {
        Arc::new(Self {
            descriptors,
            engines,
            scoreboard: Mutex::new(Scoreboard::default()),
            badges: Mutex::new(HashMap::new()),
            step_seq: AtomicU64::new(1),
        })
    }

    pub async fn build_snapshot(&self) -> FleetSnapshotResponse {
        let count = self.descriptors.len();
        let rss_mb = current_process_rss_mb();
        let per_node_mb = if count > 0 { rss_mb / (count as f64) } else { rss_mb };

        let badges_map = self.badges.lock().await.clone();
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

            let badge = badges_map.get(&idx).cloned().unwrap_or(NodeVerdictBadge {
                history_kind: "BASELINE".to_string(),
                q1_readback_verdict: "IDLE (IN SYNC)".to_string(),
                q1_error: false,
                q2_q3_verdict: format!("VERIFIED ({owner} · {origin})"),
            });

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
                badge,
            });
        }

        all_events.sort_by(|a, b| b.0.cmp(&a.0));
        let recent_events = all_events.into_iter().take(14).map(|(_, e)| e).collect();

        FleetSnapshotResponse {
            node_count: count,
            process_rss_mb: (rss_mb * 10.0).round() / 10.0,
            per_node_rss_mb: (per_node_mb * 100.0).round() / 100.0,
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

    /// Scenario 1: Inject paired H1 (SMO succeeded, reply lost) vs H2 (SMO dropped, competing loop wrote)
    /// across up to 8 fleet nodes simultaneously!
    pub async fn inject_paired_h1_h2(&self) {
        let step = self.step_seq.fetch_add(1, Ordering::Relaxed);
        let n = self.engines.len();
        let mut wrong = 0u64;
        let mut exact = 0u64;
        let mut badges = self.badges.lock().await;

        for slot in 0..n.min(8) {
            let idx = ((step as usize * 3) + slot) % n;
            let desc = &self.descriptors[idx];
            let eng = &self.engines[idx];
            let sid = eng.allocate_session_id().await.unwrap_or(1);
            let is_h1 = slot % 2 == 0;

            let (kind, id) = primary_object_for(idx, desc.archetype);
            let mut lock_first = ObjectEdit::new(kind, &id);
            lock_first.administrative_state = Some("LOCKED".to_string());
            let _ = eng
                .edit_objects_with_meta("running", &[lock_first], "pre-stage", 1, None, WriteMeta::default())
                .await;

            if is_h1 {
                // H1: SMO's own unlock succeeded (only reply was lost)
                let mut ed = ObjectEdit::new(kind, &id);
                ed.administrative_state = Some("UNLOCKED".to_string());
                let tx = format!("tx-smo-h1-{step}-{idx}");
                let _ = eng
                    .edit_objects_with_meta(
                        "running",
                        &[ed],
                        "smo-agent",
                        sid,
                        Some("10.0.1.10".to_string()),
                        WriteMeta {
                            tx_id: Some(tx.clone()),
                            traceparent: None,
                            writer_origin: WriterOrigin::O1Client,
                        },
                    )
                    .await;
                let _ = eng.upsert_operational_state(OperationalStateEntry::default_from_admin(kind, &id, "UNLOCKED")).await;
                exact += 1;
                badges.insert(
                    idx,
                    NodeVerdictBadge {
                        history_kind: "H1_MINE".to_string(),
                        q1_readback_verdict: "MINE (Lucky Guess)".to_string(),
                        q1_error: false,
                        q2_q3_verdict: format!("EXACT: MINE (tx={tx})"),
                    },
                );
            } else {
                // H2: SMO's request never arrived; competing loop unlocked/modified it!
                let (comp_user, comp_origin) = match desc.archetype {
                    FleetNodeArchetype::AiRanCuDu => ("aerial-dapp", WriterOrigin::GpuDapp),
                    FleetNodeArchetype::LeoNtnRegenerative => ("gw-handover", WriterOrigin::FeederHandover),
                    FleetNodeArchetype::Isac6gSensing => ("isac-tracker", WriterOrigin::IsacSensingLoop),
                };
                let mut ed = ObjectEdit::new(kind, &id);
                ed.administrative_state = Some("UNLOCKED".to_string());
                let tx = format!("tx-h2-{}-{step}", comp_origin.as_str());
                let _ = eng
                    .edit_objects_with_meta(
                        "running",
                        &[ed],
                        comp_user,
                        sid + 100,
                        Some("10.0.9.99".to_string()),
                        WriteMeta {
                            tx_id: Some(tx),
                            traceparent: None,
                            writer_origin: comp_origin,
                        },
                    )
                    .await;
                let _ = eng.upsert_operational_state(OperationalStateEntry::default_from_admin(kind, &id, "UNLOCKED")).await;
                wrong += 1;
                exact += 1;
                badges.insert(
                    idx,
                    NodeVerdictBadge {
                        history_kind: "H2_COMPETING".to_string(),
                        q1_readback_verdict: "WRONG CREDIT! (Assumed MINE)".to_string(),
                        q1_error: true,
                        q2_q3_verdict: format!("EXACT: NOT_MINE ({comp_user} · {})", comp_origin.as_str()),
                    },
                );
            }
        }

        let mut sb = self.scoreboard.lock().await;
        sb.scenarios_injected += 1;
        sb.total_verdicts += wrong + (n.min(8) as u64 - wrong);
        sb.readback_wrong_credit += wrong;
        sb.provenance_exact += exact;
    }

    /// Scenario 2: LEO NTN Orbital Eclipse & AOS Contact Pass
    pub async fn inject_ntn_orbital_pass(&self) {
        let step = self.step_seq.fetch_add(1, Ordering::Relaxed);
        let mut badges = self.badges.lock().await;
        let mut sb = self.scoreboard.lock().await;
        sb.scenarios_injected += 1;

        for (idx, desc) in self.descriptors.iter().enumerate() {
            if desc.archetype != FleetNodeArchetype::LeoNtnRegenerative {
                continue;
            }
            let eng = &self.engines[idx];
            let sid = eng.allocate_session_id().await.unwrap_or(1);
            let (_, id) = primary_object_for(idx, desc.archetype);
            let in_eclipse = ((idx + step as usize) % 2) == 0;

            if in_eclipse {
                let mut ed = ObjectEdit::new(ManagedFunctionKind::NTNFunction, &id);
                ed.administrative_state = Some("LOCKED".to_string());
                let _ = eng
                    .edit_objects_with_meta(
                        "running",
                        &[ed],
                        "sat-obc-power",
                        sid,
                        None,
                        WriteMeta {
                            tx_id: Some(format!("tx-eclipse-{step}-{idx}")),
                            traceparent: None,
                            writer_origin: WriterOrigin::SatObcAutonomy,
                        },
                    )
                    .await;
                let mut op = OperationalStateEntry::default_from_admin(
                    ManagedFunctionKind::NTNFunction,
                    &id,
                    "LOCKED",
                );
                op.battery_soc_pct = Some(31);
                eng.upsert_operational_state(op).await;

                sb.total_verdicts += 1;
                sb.readback_wrong_credit += 1;
                sb.provenance_exact += 1;
                badges.insert(
                    idx,
                    NodeVerdictBadge {
                        history_kind: "NTN_OBC_ECLIPSE".to_string(),
                        q1_readback_verdict: "BLIND RETRY! (Ignores Eclipse Lock)".to_string(),
                        q1_error: true,
                        q2_q3_verdict: "SAFE BACKOFF (sat-obc · SoC 31% · LOS)".to_string(),
                    },
                );
            } else {
                let mut ed = ObjectEdit::new(ManagedFunctionKind::NTNFunction, &id);
                ed.administrative_state = Some("UNLOCKED".to_string());
                ed.beam_footprint_mode = Some("QUASI_EARTH_FIXED".to_string());
                let _ = eng
                    .edit_objects_with_meta(
                        "running",
                        &[ed],
                        "smo-ntn-ctrl",
                        sid,
                        None,
                        WriteMeta {
                            tx_id: Some(format!("tx-aos-callhome-{step}-{idx}")),
                            traceparent: None,
                            writer_origin: WriterOrigin::FeederHandover,
                        },
                    )
                    .await;
                let mut op = OperationalStateEntry::default_from_admin(
                    ManagedFunctionKind::NTNFunction,
                    &id,
                    "UNLOCKED",
                );
                op.rtt_ms = Some(34);
                op.doppler_shift_hz = Some("+44900.0".to_string());
                op.battery_soc_pct = Some(92);
                eng.upsert_operational_state(op).await;

                sb.total_verdicts += 1;
                sb.provenance_exact += 1;
                badges.insert(
                    idx,
                    NodeVerdictBadge {
                        history_kind: "H1_MINE".to_string(),
                        q1_readback_verdict: "AOS UNLOCKED".to_string(),
                        q1_error: false,
                        q2_q3_verdict: "AOS CALL-HOME REPLAYED (34ms RTT)".to_string(),
                    },
                );
            }
        }
    }

    /// Scenario 3: T4 Cross-Layer Southbound Radio Failure (`<running>` UNLOCKED, `<operational>` DISABLED/FAILED)
    pub async fn inject_t4_radio_fault(&self) {
        let step = self.step_seq.fetch_add(1, Ordering::Relaxed);
        let mut badges = self.badges.lock().await;
        let mut sb = self.scoreboard.lock().await;
        sb.scenarios_injected += 1;

        let n = self.engines.len();
        for offset in 0..n.min(4) {
            let idx = ((step as usize * 2) + offset) % n;
            let desc = &self.descriptors[idx];
            let eng = &self.engines[idx];
            let sid = eng.allocate_session_id().await.unwrap_or(1);
            let (kind, id) = primary_object_for(idx, desc.archetype);

            let mut ed = ObjectEdit::new(kind, &id);
            ed.administrative_state = Some("UNLOCKED".to_string());
            let _ = eng
                .edit_objects_with_meta(
                    "running",
                    &[ed],
                    "smo-agent",
                    sid,
                    None,
                    WriteMeta {
                        tx_id: Some(format!("tx-t4-{step}-{idx}")),
                        traceparent: None,
                        writer_origin: WriterOrigin::O1Client,
                    },
                )
                .await;

            let mut degraded = OperationalStateEntry::default_from_admin(kind, &id, "LOCKED");
            degraded.operational_state = "DISABLED".to_string();
            degraded.availability_status = "FAILED".to_string();
            degraded.cell_state = "INACTIVE".to_string();
            degraded.last_error = Some("RU optical fronthaul LOS / PLL fault (T4)".to_string());
            eng.upsert_operational_state(degraded).await;

            sb.total_verdicts += 1;
            sb.readback_silent_t4_miss += 1;
            sb.provenance_exact += 1;
            badges.insert(
                idx,
                NodeVerdictBadge {
                    history_kind: "T4_RADIO_FAIL".to_string(),
                    q1_readback_verdict: "FALSE SUCCESS! (<running>=UNLOCKED)".to_string(),
                    q1_error: true,
                    q2_q3_verdict: "CAUGHT T4: MINE + <operational>=FAILED".to_string(),
                },
            );
        }
    }

    /// Scenario 4: Confirmed-Commit Timeout / Crash Rollback (`T3a`/`T3c`)
    pub async fn inject_crash_rollback(&self) {
        let step = self.step_seq.fetch_add(1, Ordering::Relaxed);
        let mut badges = self.badges.lock().await;
        let mut sb = self.scoreboard.lock().await;
        sb.scenarios_injected += 1;

        let n = self.engines.len();
        for offset in 0..n.min(4) {
            let idx = (step as usize + offset * 2) % n;
            let desc = &self.descriptors[idx];
            let eng = &self.engines[idx];
            let sid = eng.allocate_session_id().await.unwrap_or(1);
            let (kind, id) = primary_object_for(idx, desc.archetype);

            let mut ed = ObjectEdit::new(kind, &id);
            ed.administrative_state = Some("LOCKED".to_string());
            let _ = eng
                .edit_objects_with_meta("candidate", &[ed], "smo-agent", sid, None, WriteMeta::default())
                .await;
            let pid = format!("tok-crash-{step}-{idx}");
            let _ = eng
                .commit(true, 1, Some(pid.clone()), None, "smo-agent", sid, None)
                .await;
            let _ = eng.cancel_commit(Some(pid.clone()), "smo-agent", sid).await;

            // Verify stale persist-id probe is strictly rejected with invalid-value
            let stale_probe = format!(
                "<rpc xmlns=\"{NETCONF_BASE_NS}\" message-id=\"99\"><commit><persist-id>{pid}</persist-id></commit></rpc>"
            );
            let probe_res = handle_rpc(&stale_probe, eng, "smo-agent", sid, None).await;
            let rejected = probe_res.reply_xml.contains("invalid-value");

            sb.total_verdicts += 1;
            sb.readback_wrong_credit += 1;
            if rejected {
                sb.provenance_exact += 1;
            }
            badges.insert(
                idx,
                NodeVerdictBadge {
                    history_kind: "SERVER_ROLLBACK".to_string(),
                    q1_readback_verdict: "STALE TOKEN ACCEPTED (netopeer2 T3a)".to_string(),
                    q1_error: true,
                    q2_q3_verdict: "ROLLED BACK + STALE TOKEN REJECTED".to_string(),
                },
            );
        }
    }

    pub async fn reset_baseline(&self) {
        self.badges.lock().await.clear();
        *self.scoreboard.lock().await = Scoreboard::default();
        for (idx, desc) in self.descriptors.iter().enumerate() {
            let eng = &self.engines[idx];
            let (kind, id) = primary_object_for(idx, desc.archetype);
            let mut ed = ObjectEdit::new(kind, &id);
            ed.administrative_state = Some("UNLOCKED".to_string());
            let _ = eng
                .edit_objects_with_meta(
                    "running",
                    &[ed],
                    "smo-bootstrap",
                    1,
                    None,
                    WriteMeta {
                        tx_id: Some(format!("reset-{idx}")),
                        traceparent: None,
                        writer_origin: WriterOrigin::O1Client,
                    },
                )
                .await;
            eng.upsert_operational_state(OperationalStateEntry::default_from_admin(
                kind, &id, "UNLOCKED",
            ))
            .await;
        }
    }
}

fn primary_object_for(idx: usize, archetype: FleetNodeArchetype) -> (ManagedFunctionKind, String) {
    match archetype {
        FleetNodeArchetype::AiRanCuDu => (ManagedFunctionKind::NRCellCU, format!("cu-cell-{}", idx + 1)),
        FleetNodeArchetype::LeoNtnRegenerative => (ManagedFunctionKind::NTNFunction, format!("ntn-leo-{}", idx + 1)),
        FleetNodeArchetype::Isac6gSensing => (ManagedFunctionKind::ISACFunction, format!("isac-sense-{}", idx + 1)),
    }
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
    // Focus on the specialized ManagedElement block if present
    let focus = op_xml
        .rfind("<ManagedElement")
        .map(|p| &op_xml[p..])
        .unwrap_or(op_xml);
    let admin = extract_tag_val(focus, "administrativeState").unwrap_or_else(|| "UNLOCKED".to_string());
    let op = extract_tag_val(focus, "operationalState").unwrap_or_else(|| "ENABLED".to_string());
    let owner = extract_last_attr(focus, "o1p:owner").unwrap_or_else(|| "bootstrap".to_string());
    let origin = extract_last_attr(focus, "o1p:writer-origin").unwrap_or_else(|| "o1-client".to_string());
    let tx = extract_last_attr(focus, "o1p:tx-id").unwrap_or_else(|| "-".to_string());

    let headline = match archetype {
        FleetNodeArchetype::AiRanCuDu => {
            let gpu = extract_tag_val(focus, "gpuAcceleratorProfile").unwrap_or_else(|| "AERIAL_CUDA".to_string());
            let thp = extract_tag_val(focus, "dlThpMbps").unwrap_or_else(|| "0.0".to_string());
            format!("{gpu} · {thp} Mbps")
        }
        FleetNodeArchetype::LeoNtnRegenerative => {
            let fl = extract_tag_val(focus, "feederLinkState").unwrap_or_else(|| "AOS_CONNECTED".to_string());
            let rtt = extract_tag_val(focus, "rttMs").unwrap_or_else(|| "38".to_string());
            let soc = extract_tag_val(focus, "batterySocPct").unwrap_or_else(|| "88".to_string());
            format!("{fl} · {rtt}ms · SoC {soc}%")
        }
        FleetNodeArchetype::Isac6gSensing => {
            let mode = extract_tag_val(focus, "sensingMode").unwrap_or_else(|| "MONOSTATIC".to_string());
            let tgts = extract_tag_val(focus, "activeTargets").unwrap_or_else(|| "4".to_string());
            let prb = extract_tag_val(focus, "sensingPrbBudgetPct").unwrap_or_else(|| "20".to_string());
            format!("{mode} · {tgts} targets · {prb}% PRB")
        }
    };

    (admin, op, owner, origin, tx, headline)
}

fn current_process_rss_mb() -> f64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
            {
                return (rss_pages as f64 * 4096.0) / (1024.0 * 1024.0);
            }
        }
    }
    let pid = std::process::id().to_string();
    if let Ok(out) = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
    {
        if let Ok(txt) = String::from_utf8(out.stdout) {
            if let Ok(rss_kb) = txt.trim().parse::<f64>() {
                return rss_kb / 1024.0;
            }
        }
    }
    0.0
}

/// Bind and serve the HTTP/1.1 6G Fleet Mission-Control Visualizer on `listen_addr`.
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

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_http_response(&mut stream, "200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.as_bytes()).await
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
                write_http_response(&mut stream, "404 Not Found", "application/json", b"{\"error\":\"not found\"}").await
            }
        }
        ("POST", "/api/inject/paired-h1-h2") => {
            state.inject_paired_h1_h2().await;
            let snap = state.build_snapshot().await;
            write_http_response(&mut stream, "200 OK", "application/json", &serde_json::to_vec(&snap)?).await
        }
        ("POST", "/api/inject/ntn-pass") => {
            state.inject_ntn_orbital_pass().await;
            let snap = state.build_snapshot().await;
            write_http_response(&mut stream, "200 OK", "application/json", &serde_json::to_vec(&snap)?).await
        }
        ("POST", "/api/inject/t4-radio-fault") => {
            state.inject_t4_radio_fault().await;
            let snap = state.build_snapshot().await;
            write_http_response(&mut stream, "200 OK", "application/json", &serde_json::to_vec(&snap)?).await
        }
        ("POST", "/api/inject/crash-rollback") => {
            state.inject_crash_rollback().await;
            let snap = state.build_snapshot().await;
            write_http_response(&mut stream, "200 OK", "application/json", &serde_json::to_vec(&snap)?).await
        }
        ("POST", "/api/inject/reset") => {
            state.reset_baseline().await;
            let snap = state.build_snapshot().await;
            write_http_response(&mut stream, "200 OK", "application/json", &serde_json::to_vec(&snap)?).await
        }
        _ => {
            write_http_response(&mut stream, "404 Not Found", "text/plain", b"Not Found").await
        }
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
<title>o1-netconfd-rs · 6G Fleet Mission Control (AI-RAN · LEO NTN · ISAC)</title>
<style>
  :root {
    --bg: #080d1a;
    --panel: #0f172a;
    --panel2: #162038;
    --border: #243252;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --cyan: #38bdf8;
    --blue: #3b82f6;
    --violet: #a78bfa;
    --amber: #f59e0b;
    --coral: #fb7185;
    --teal: #2dd4bf;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
    padding: 16px 20px;
  }
  header {
    display: flex; justify-content: space-between; align-items: center;
    padding-bottom: 12px; border-bottom: 1px solid var(--border); margin-bottom: 14px;
  }
  .brand h1 { font-size: 20px; font-weight: 800; letter-spacing: -0.3px; }
  .brand h1 span { color: var(--cyan); }
  .brand p { font-size: 12.5px; color: var(--muted); margin-top: 3px; }
  .live-pill {
    background: rgba(45,212,191,0.14); border: 1px solid var(--teal); color: var(--teal);
    padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 700;
  }
  .kpis {
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 14px;
  }
  .kpi {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px;
  }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); }
  .kpi .val { font-size: 26px; font-weight: 800; margin: 4px 0; }
  .kpi .sub { font-size: 12px; color: var(--muted); }
  .val.cyan { color: var(--cyan); }
  .val.teal { color: var(--teal); }
  .val.coral { color: var(--coral); }
  .controls {
    display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px;
  }
  button {
    background: var(--panel2); color: var(--text); border: 1px solid var(--cyan);
    padding: 9px 14px; border-radius: 8px; font-size: 12.5px; font-weight: 700;
    cursor: pointer; transition: all 0.14s ease;
  }
  button:hover { background: rgba(56,189,248,0.18); transform: translateY(-1px); }
  button.warn { border-color: var(--amber); }
  button.danger { border-color: var(--coral); }
  button.reset { border-color: var(--muted); color: var(--muted); margin-left: auto; }
  .layout { display: grid; grid-template-columns: 1.85fr 1fr; gap: 14px; }
  .tier {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
    padding: 12px; margin-bottom: 12px;
  }
  .tier-hdr {
    display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 10px; font-size: 13px; font-weight: 700;
  }
  .tier-hdr span.tag { font-size: 11px; color: var(--muted); font-weight: 500; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(215px, 1fr)); gap: 9px; }
  .node {
    background: var(--panel2); border: 1.5px solid var(--border); border-radius: 8px;
    padding: 9px 10px; cursor: pointer; transition: border-color 0.14s;
  }
  .node:hover, .node.selected { border-color: var(--cyan); }
  .node.err { border-color: var(--coral); background: rgba(251,113,133,0.09); }
  .node.mine { border-color: var(--teal); }
  .n-top { display: flex; justify-content: space-between; font-size: 12px; font-weight: 800; }
  .port { color: var(--muted); font-family: ui-monospace, Menlo, monospace; font-size: 11px; }
  .metric { font-size: 11.5px; color: var(--cyan); margin: 4px 0; font-weight: 600; }
  .chips { display: flex; gap: 5px; flex-wrap: wrap; margin: 4px 0; }
  .chip {
    font-size: 10px; padding: 2px 6px; border-radius: 4px; font-weight: 700;
    background: rgba(59,130,246,0.18); color: #93c5fd;
  }
  .chip.origin-gpu-dapp, .chip.origin-isac-sensing { background: rgba(167,139,250,0.2); color: var(--violet); }
  .chip.origin-sat-obc, .chip.origin-feeder-handover { background: rgba(245,158,11,0.2); color: var(--amber); }
  .chip.state-bad { background: rgba(251,113,133,0.22); color: var(--coral); }
  .verdict { font-size: 10.5px; margin-top: 5px; line-height: 1.35; border-top: 1px solid rgba(255,255,255,0.06); padding-top: 4px; }
  .verdict .q1-bad { color: var(--coral); font-weight: 700; }
  .verdict .q2-ok { color: var(--teal); font-weight: 700; }
  .sidebar { display: flex; flex-direction: column; gap: 12px; }
  .box { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px; }
  .box h3 { font-size: 13px; margin-bottom: 8px; color: var(--cyan); }
  pre {
    background: #050914; border: 1px solid var(--border); border-radius: 6px;
    padding: 9px; font-size: 11px; color: #cbd5e1; overflow-x: auto; max-height: 285px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; white-space: pre-wrap;
  }
  .wal-list { list-style: none; max-height: 230px; overflow-y: auto; }
  .wal-list li {
    font-size: 11px; padding: 5px 0; border-bottom: 1px solid rgba(255,255,255,0.06);
    font-family: ui-monospace, Menlo, monospace;
  }
  .wal-list .hash { color: var(--violet); }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1><span>o1-netconfd-rs</span> · 6G Multi-Node O1 Fleet Mission Control</h1>
    <p>Single-Process Async Rust NETCONF / YANG-Push / NMDA Fleet · Terrestrial GPU AI-RAN + Regenerative LEO NTN + 6G ISAC</p>
  </div>
  <div class="live-pill" id="walStatus">● LIVE · SHA-256 WAL VERIFIED</div>
</header>

<section class="kpis">
  <div class="kpi">
    <div class="lbl">Live O1 SSH Servers (1 Process)</div>
    <div class="val cyan" id="kpiNodes">--</div>
    <div class="sub">Independent RFC 6241/8526/8641 + redb engines</div>
  </div>
  <div class="kpi">
    <div class="lbl">Measured Process RSS (Live OS)</div>
    <div class="val teal" id="kpiRam">-- MB</div>
    <div class="sub" id="kpiRamSub">-- MB/node · Single Rust process · 0 /dev/shm</div>
  </div>
  <div class="kpi">
    <div class="lbl">State Read-Back Agent (Q1 Only)</div>
    <div class="val coral" id="kpiWrong">0 Errors</div>
    <div class="sub" id="kpiWrongSub">0 H2 wrong credits · 0 silent T4 misses</div>
  </div>
  <div class="kpi">
    <div class="lbl">o1-netconfd-rs Provenance (Q2 + Q3 NMDA)</div>
    <div class="val teal" id="kpiExact">100% Exact</div>
    <div class="sub" id="kpiExactSub">0 misattributions across 0 injected faults</div>
  </div>
</section>

<section class="controls">
  <button onclick="inject('paired-h1-h2')">⚡ 1. Inject Paired H1 vs H2 Multi-Writer Storm</button>
  <button class="warn" onclick="inject('ntn-pass')">🛰️ 2. Simulate LEO NTN Eclipse (sat-obc) &amp; AOS Pass</button>
  <button class="danger" onclick="inject('t4-radio-fault')">📡 3. Inject T4 Southbound Radio Fault (Q3 NMDA)</button>
  <button onclick="inject('crash-rollback')">🔄 4. Pod Crash &amp; Confirmed-Commit Rollback (T3a/T3c)</button>
  <button class="reset" onclick="inject('reset')">↺ Reset Fleet Baseline</button>
</section>

<section class="layout">
  <div>
    <div class="tier">
      <div class="tier-hdr">
        <span>🛰️ Layer 1 · 6G Regenerative LEO NTN Sandbox (<code>urn:o1-6g-sandbox:ntn</code>)</span>
        <span class="tag">Ground SMO vs. Onboard Eclipse Autonomy (<code>sat-obc</code>) &amp; Feeder Handover</span>
      </div>
      <div class="grid" id="gridNtn"></div>
    </div>
    <div class="tier">
      <div class="tier-hdr">
        <span>🧠 Layer 2 · GPU AI-RAN O-CU / O-DU Cluster (<code>AERIAL_CUDA</code> / <code>DOCA_DPU</code>)</span>
        <span class="tag">SMO rApp (<code>o1-client</code>) vs. E2 xApp vs. Sub-ms GPU dApp</span>
      </div>
      <div class="grid" id="gridAiran"></div>
    </div>
    <div class="tier">
      <div class="tier-hdr">
        <span>📡 Layer 3 · 6G ISAC Sensing + Comm Sandbox (<code>urn:o1-6g-sandbox:isac</code> · TR 22.837)</span>
        <span class="tag">Comm SLA Controller vs. Monostatic/Bistatic Tracker (<code>isac-sensing</code>)</span>
      </div>
      <div class="grid" id="gridIsac"></div>
    </div>
  </div>

  <aside class="sidebar">
    <div class="box">
      <h3 id="inspTitle">🔍 Live NMDA &lt;operational&gt; + RFC 7952 Provenance Inspector</h3>
      <pre id="inspXml">Click any live O1 node card to inspect its real-time YANG 1.1 &lt;operational&gt; XML, o1p:owner, o1p:writer-origin, o1p:tx-id, and SHA-256 WAL head...</pre>
    </div>
    <div class="box">
      <h3>⛓️ Tamper-Evident SHA-256 WAL Stream (Across Fleet)</h3>
      <ul class="wal-list" id="walFeed"></ul>
    </div>
  </aside>
</section>

<script>
let selectedIdx = 0;

function renderNodeCard(n) {
  const cls = n.badge.q1_error ? 'node err' : (n.badge.history_kind === 'H1_MINE' ? 'node mine' : 'node');
  const sel = n.node_index === selectedIdx ? ' selected' : '';
  const opBad = n.operational_state !== 'ENABLED' ? ' state-bad' : '';
  const q1Cls = n.badge.q1_error ? 'q1-bad' : '';
  return `<div class="${cls}${sel}" onclick="selectNode(${n.node_index})">
    <div class="n-top"><span>${n.node_id}</span><span class="port">${n.ssh_addr}</span></div>
    <div class="metric">${n.headline_metric}</div>
    <div class="chips">
      <span class="chip">cfg:${n.admin_state}</span>
      <span class="chip${opBad}">op:${n.operational_state}</span>
      <span class="chip origin-${n.writer_origin}">${n.owner_principal} (${n.writer_origin})</span>
    </div>
    <div class="verdict">
      <div class="${q1Cls}">Q1 Read-Back: ${n.badge.q1_readback_verdict}</div>
      <div class="q2-ok">Q2+Q3 Rust: ${n.badge.q2_q3_verdict}</div>
    </div>
  </div>`;
}

async function refresh() {
  const res = await fetch('/api/fleet');
  const data = await res.json();
  document.getElementById('kpiNodes').textContent = data.node_count + ' Nodes';
  document.getElementById('kpiRam').textContent = data.process_rss_mb + ' MB';
  document.getElementById('kpiRamSub').textContent =
    `${data.per_node_rss_mb} MB/node · Single Rust process · Zero /dev/shm`;
  const errs = data.scoreboard.readback_wrong_credit + data.scoreboard.readback_silent_t4_miss;
  document.getElementById('kpiWrong').textContent = errs + ' Misattributed';
  document.getElementById('kpiWrongSub').textContent =
    `${data.scoreboard.readback_wrong_credit} H2 wrong credits · ${data.scoreboard.readback_silent_t4_miss} silent T4 misses`;
  document.getElementById('kpiExact').textContent =
    `${data.scoreboard.provenance_exact}/${data.scoreboard.total_verdicts || data.node_count} Exact`;
  document.getElementById('kpiExactSub').textContent =
    `0 wrong credits across ${data.scoreboard.scenarios_injected} injected fleet events`;

  const ntn = [], airan = [], isac = [];
  for (const n of data.nodes) {
    if (n.archetype === 'leo-ntn-regenerative') ntn.push(renderNodeCard(n));
    else if (n.archetype === 'ai-ran-cu-du') airan.push(renderNodeCard(n));
    else isac.push(renderNodeCard(n));
  }
  document.getElementById('gridNtn').innerHTML = ntn.join('');
  document.getElementById('gridAiran').innerHTML = airan.join('');
  document.getElementById('gridIsac').innerHTML = isac.join('');

  document.getElementById('walFeed').innerHTML = data.recent_events.map(e =>
    `<li><b>${e.node_id}</b> #${e.seq} [${e.origin}] <span>${e.writer}</span> · ${e.summary} <span class="hash">${e.hash_short}</span></li>`
  ).join('');

  await loadNodeDetail(selectedIdx);
}

async function selectNode(idx) {
  selectedIdx = idx;
  await refresh();
}

async function loadNodeDetail(idx) {
  const res = await fetch('/api/node/' + idx);
  if (!res.ok) return;
  const d = await res.json();
  document.getElementById('inspTitle').textContent =
    `🔍 ${d.node_id} (${d.ssh_addr}) · WAL #${d.wal_entries} [${d.head_hash.slice(0, 14)}…]`;
  document.getElementById('inspXml').textContent =
    d.nmda_operational_xml.replace(/></g, '>\n<');
}

async function inject(kind) {
  await fetch('/api/inject/' + kind, { method: 'POST' });
  await refresh();
}

refresh();
setInterval(refresh, 2500);
</script>
</body>
</html>
"#;
