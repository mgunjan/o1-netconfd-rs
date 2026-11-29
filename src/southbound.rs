//! Memory-safe two-phase (`validate -> apply -> abort`) southbound radio/simulator subscriber bus
//! + RFC 8342 NMDA `<operational>` state (`#7`).
//!
//! Connects external C++ or Python radio stacks (`OCUDU`, `srsRAN`, `OpenAirInterface`, `nextgsim`)
//! over newline-delimited JSON Unix-domain sockets (`tokio::net::UnixStream`).

use crate::datastore::{xml_escape, ManagedFunctionKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlicePmMetrics {
    pub snssai: String,
    pub dl_thp_mbps: String,
    pub ul_thp_mbps: String,
    pub ran_latency_ms: String,
    pub prb_used_pct: u32,
    pub active_ues: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NtnOperationalTelemetry {
    pub feeder_link_state: String,
    pub elevation_deg: String,
    pub slant_range_km: u32,
    pub rtt_ms: u32,
    pub doppler_shift_hz: String,
    pub battery_soc_pct: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IsacOperationalTelemetry {
    pub range_resolution_cm: u32,
    pub velocity_resolution_cms: u32,
    pub comm_dl_thp_mbps: String,
    pub tracked_targets: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OperationalStateEntry {
    pub kind: ManagedFunctionKind,
    pub id: String,
    pub operational_state: String,
    pub availability_status: String,
    pub cell_state: String,
    pub origin: String,
    #[serde(default)]
    pub slices: Vec<SlicePmMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntn: Option<NtnOperationalTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isac: Option<IsacOperationalTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl OperationalStateEntry {
    pub fn default_from_admin(kind: ManagedFunctionKind, id: &str, admin_state: &str) -> Self {
        let unlocked = admin_state == "UNLOCKED";
        let slices = if unlocked
            && matches!(
                kind,
                ManagedFunctionKind::NRCellDU | ManagedFunctionKind::NRCellCU
            ) {
            vec![
                SlicePmMetrics {
                    snssai: "1-010203".to_string(),
                    dl_thp_mbps: "845.0".to_string(),
                    ul_thp_mbps: "142.5".to_string(),
                    ran_latency_ms: "3.8".to_string(),
                    prb_used_pct: 64,
                    active_ues: 48,
                },
                SlicePmMetrics {
                    snssai: "1-112233".to_string(),
                    dl_thp_mbps: "115.0".to_string(),
                    ul_thp_mbps: "65.0".to_string(),
                    ran_latency_ms: "1.2".to_string(),
                    prb_used_pct: 18,
                    active_ues: 12,
                },
            ]
        } else {
            Vec::new()
        };
        Self {
            kind,
            id: id.to_string(),
            operational_state: if unlocked {
                "ENABLED".to_string()
            } else {
                "DISABLED".to_string()
            },
            availability_status: if unlocked {
                "IN_SERVICE".to_string()
            } else {
                "OFF_LINE".to_string()
            },
            cell_state: if unlocked {
                "ACTIVE".to_string()
            } else {
                "IDLE".to_string()
            },
            origin: "or:system".to_string(),
            slices,
            ntn: None,
            isac: None,
            last_error: None,
        }
    }

    pub fn render_operational_attrs_xml(&self, include_origin: bool) -> String {
        let orig = if include_origin {
            format!(" or:origin=\"{}\"", xml_escape(&self.origin))
        } else {
            String::new()
        };
        let mut xml = format!(
            "<operationalState{orig}>{}</operationalState>",
            xml_escape(&self.operational_state)
        );
        if matches!(
            self.kind,
            ManagedFunctionKind::NRCellDU | ManagedFunctionKind::NRCellCU
        ) {
            xml.push_str(&format!(
                "<availabilityStatus{orig}>{}</availabilityStatus>",
                xml_escape(&self.availability_status)
            ));
        }
        if self.kind == ManagedFunctionKind::NRCellDU {
            xml.push_str(&format!(
                "<cellState{orig}>{}</cellState>",
                xml_escape(&self.cell_state)
            ));
        }
        if self.kind == ManagedFunctionKind::NTNFunction {
            if let Some(ref ntn) = self.ntn {
                xml.push_str(&format!(
                    "<feederLinkState{orig}>{}</feederLinkState>\
                     <elevationDeg{orig}>{}</elevationDeg>\
                     <slantRangeKm{orig}>{}</slantRangeKm>\
                     <rttMs{orig}>{}</rttMs>\
                     <dopplerShiftHz{orig}>{}</dopplerShiftHz>\
                     <batterySocPct{orig}>{}</batterySocPct>",
                    xml_escape(&ntn.feeder_link_state),
                    xml_escape(&ntn.elevation_deg),
                    ntn.slant_range_km,
                    ntn.rtt_ms,
                    xml_escape(&ntn.doppler_shift_hz),
                    ntn.battery_soc_pct,
                ));
            }
        }
        if self.kind == ManagedFunctionKind::ISACFunction {
            if let Some(ref isac) = self.isac {
                xml.push_str(&format!(
                    "<rangeResolutionCm{orig}>{}</rangeResolutionCm>\
                     <velocityResolutionCms{orig}>{}</velocityResolutionCms>\
                     <commDlThpMbps{orig}>{}</commDlThpMbps>\
                     <trackedTargets{orig}>{}</trackedTargets>",
                    isac.range_resolution_cm,
                    isac.velocity_resolution_cms,
                    xml_escape(&isac.comm_dl_thp_mbps),
                    isac.tracked_targets,
                ));
            }
        }
        xml
    }

    pub fn render_slice_pm_xml(&self, include_origin: bool) -> String {
        if !matches!(
            self.kind,
            ManagedFunctionKind::NRCellDU | ManagedFunctionKind::NRCellCU
        ) {
            return String::new();
        }
        let orig = if include_origin {
            format!(" or:origin=\"{}\"", xml_escape(&self.origin))
        } else {
            String::new()
        };
        let mut out = String::new();
        for s in &self.slices {
            out.push_str(&format!(
                "<slicePm{orig}>\
                   <sNssai>{}</sNssai>\
                   <dlThpMbps>{}</dlThpMbps>\
                   <ulThpMbps>{}</ulThpMbps>\
                   <ranLatencyMs>{}</ranLatencyMs>\
                   <prbUsedPct>{}</prbUsedPct>\
                   <activeUes>{}</activeUes>\
                 </slicePm>",
                xml_escape(&s.snssai),
                xml_escape(&s.dl_thp_mbps),
                xml_escape(&s.ul_thp_mbps),
                xml_escape(&s.ran_latency_ms),
                s.prb_used_pct,
                s.active_ues,
            ));
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SouthboundChangeItem {
    pub kind: ManagedFunctionKind,
    pub id: String,
    pub target_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub administrative_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rrm_policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orbit_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub altitude_km: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_elevation_deg: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beam_footprint_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensing_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier_freq_ghz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensing_prb_budget_pct: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SouthboundTxRequest {
    pub tx_id: String,
    pub commit_seq: u64,
    pub writer_principal: String,
    pub session_id: u64,
    pub writer_origin: String,
    pub changes: Vec<SouthboundChangeItem>,
}

#[async_trait::async_trait]
pub trait SouthboundSubscriber: Send + Sync {
    /// Phase 1 (`validate`): Called BEFORE durable `redb` commit. Returning `Err` aborts the commit cleanly!
    async fn validate(&self, req: &SouthboundTxRequest) -> Result<(), String>;

    /// Phase 2 (`apply`): Called AFTER durable `redb` commit. Returns updated `<operational>` entries
    /// (or `Err` if radio activation failed as in scenario `T4`, degrading `<operational>` to `DISABLED`/`FAILED`).
    async fn apply(&self, req: &SouthboundTxRequest) -> Result<Vec<OperationalStateEntry>, String>;

    /// Phase 3 (`abort`): Called if `validate` or persistence fails after prepare.
    async fn abort(&self, tx_id: &str, reason: &str);
}

/// Built-in deterministic in-process radio/simulator subscriber (`OCUDU` / `nextgsim` behavioral twin)
/// with fault-injection hooks for two-phase validation rejection and `T4` radio activation failure.
#[derive(Default)]
pub struct LocalRadioSimulator {
    reject_validate_ids: Mutex<BTreeSet<String>>,
    fail_apply_ids: Mutex<BTreeSet<String>>,
    aborted_txs: Mutex<Vec<(String, String)>>,
}

impl LocalRadioSimulator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_reject_validate_for(&self, obj_id: &str, reject: bool) {
        if let Ok(mut s) = self.reject_validate_ids.lock() {
            if reject {
                s.insert(obj_id.to_string());
            } else {
                s.remove(obj_id);
            }
        }
    }

    /// Simulate `T4`: NETCONF `<running>` accepts `UNLOCKED`, but radio hardware / simulator fails activation,
    /// leaving `operationalState = DISABLED` and `availabilityStatus = FAILED` with zero slice throughput!
    pub fn set_fail_apply_for(&self, obj_id: &str, fail: bool) {
        if let Ok(mut s) = self.fail_apply_ids.lock() {
            if fail {
                s.insert(obj_id.to_string());
            } else {
                s.remove(obj_id);
            }
        }
    }

    pub fn aborted_transactions(&self) -> Vec<(String, String)> {
        self.aborted_txs
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default()
    }
}

#[async_trait::async_trait]
impl SouthboundSubscriber for LocalRadioSimulator {
    async fn validate(&self, req: &SouthboundTxRequest) -> Result<(), String> {
        let reject_set = self
            .reject_validate_ids
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        for ch in &req.changes {
            if reject_set.contains(&ch.id) {
                return Err(format!(
                    "Southbound radio rejected validate for '{}' (RF front-end / PRB constraint)",
                    ch.id
                ));
            }
        }
        Ok(())
    }

    async fn apply(&self, req: &SouthboundTxRequest) -> Result<Vec<OperationalStateEntry>, String> {
        let fail_set = self
            .fail_apply_ids
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        let mut updates = Vec::new();
        for ch in &req.changes {
            if fail_set.contains(&ch.id) {
                return Err(format!(
                    "Southbound radio activation failed on '{}' (PLL unlock / RU link down)",
                    ch.id
                ));
            }
            if let Some(ref st) = ch.administrative_state {
                updates.push(OperationalStateEntry::default_from_admin(ch.kind, &ch.id, st));
            }
        }
        Ok(updates)
    }

    async fn abort(&self, tx_id: &str, reason: &str) {
        if let Ok(mut v) = self.aborted_txs.lock() {
            v.push((tx_id.to_string(), reason.to_string()));
        }
    }
}

// ============================================================================
// Memory-Safe Unix-Domain Socket Southbound Bus (`--southbound-sock`)
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "lowercase")]
pub enum WireSouthboundMsg {
    Validate { request: SouthboundTxRequest },
    Apply { request: SouthboundTxRequest },
    Abort { tx_id: String, reason: String },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WireSouthboundReply {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub operational: Vec<OperationalStateEntry>,
}

pub struct UnixSocketSouthboundBus {
    sock_path: PathBuf,
}

impl UnixSocketSouthboundBus {
    pub fn new(sock_path: impl AsRef<Path>) -> Self {
        Self {
            sock_path: sock_path.as_ref().to_path_buf(),
        }
    }

    async fn roundtrip(&self, msg: &WireSouthboundMsg) -> Result<WireSouthboundReply, String> {
        let mut stream = UnixStream::connect(&self.sock_path)
            .await
            .map_err(|e| format!("Southbound Unix socket connect failed ({}): {e}", self.sock_path.display()))?;
        let mut line = serde_json::to_string(msg).map_err(|e| e.to_string())?;
        line.push('\n');
        stream
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("Southbound Unix socket write failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("Southbound Unix socket flush failed: {e}"))?;

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader
            .read_line(&mut resp_line)
            .await
            .map_err(|e| format!("Southbound Unix socket read failed: {e}"))?;
        if resp_line.trim().is_empty() {
            return Err("Southbound subscriber closed Unix socket without reply".to_string());
        }
        serde_json::from_str::<WireSouthboundReply>(resp_line.trim())
            .map_err(|e| format!("Invalid JSON reply from southbound subscriber: {e}"))
    }
}

#[async_trait::async_trait]
impl SouthboundSubscriber for UnixSocketSouthboundBus {
    async fn validate(&self, req: &SouthboundTxRequest) -> Result<(), String> {
        let reply = self
            .roundtrip(&WireSouthboundMsg::Validate {
                request: req.clone(),
            })
            .await?;
        if reply.ok {
            Ok(())
        } else {
            Err(reply
                .error
                .unwrap_or_else(|| "Southbound subscriber rejected validate".to_string()))
        }
    }

    async fn apply(&self, req: &SouthboundTxRequest) -> Result<Vec<OperationalStateEntry>, String> {
        let reply = self
            .roundtrip(&WireSouthboundMsg::Apply {
                request: req.clone(),
            })
            .await?;
        if reply.ok {
            Ok(reply.operational)
        } else {
            Err(reply
                .error
                .unwrap_or_else(|| "Southbound subscriber failed apply".to_string()))
        }
    }

    async fn abort(&self, tx_id: &str, reason: &str) {
        let _ = self
            .roundtrip(&WireSouthboundMsg::Abort {
                tx_id: tx_id.to_string(),
                reason: reason.to_string(),
            })
            .await;
    }
}

pub fn op_state_key(kind: ManagedFunctionKind, id: &str) -> String {
    format!("{}:{id}", kind.xml_tag())
}

pub fn build_degraded_operational_entries(
    changes: &[SouthboundChangeItem],
    err_msg: &str,
) -> BTreeMap<String, OperationalStateEntry> {
    let mut out = BTreeMap::new();
    for ch in changes {
        out.insert(
            op_state_key(ch.kind, &ch.id),
            OperationalStateEntry {
                kind: ch.kind,
                id: ch.id.clone(),
                operational_state: "DISABLED".to_string(),
                availability_status: "FAILED".to_string(),
                cell_state: "INACTIVE".to_string(),
                origin: "or:system".to_string(),
                slices: Vec::new(),
                ntn: None,
                isac: None,
                last_error: Some(err_msg.to_string()),
            },
        );
    }
    out
}
