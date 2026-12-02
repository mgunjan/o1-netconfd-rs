//! Crash-consistent NETCONF datastore, algebraic confirmed-commit state machine,
//! and durable RFC 6470 / RFC 5277 notification log.

use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex};

pub const DEMO_NS: &str = "urn:demo:o1:nrcelldu";
pub const ODU_EXT_NS: &str = "urn:mgunjan:o1-netconfd-rs:nrcelldu";
pub const OCU_NRM_NS: &str = "urn:mgunjan:o1-netconfd-rs:nrcellcu";
pub const NTN_6G_NS: &str = "urn:mgunjan:o1-netconfd-rs:6g-ntn";
pub const ISAC_6G_NS: &str = "urn:mgunjan:o1-netconfd-rs:6g-isac";
pub const PROVENANCE_NS: &str = "urn:mgunjan:o1-netconfd-rs:provenance:1.0";
pub const NOTIF_WRAP_NS: &str = "urn:ietf:params:xml:ns:netconf:notification:1.0";
pub const REPLAY_MOD_NS: &str = "urn:ietf:params:xml:ns:netmod:notification";
pub const RFC6470_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-notifications";
pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
const AUDIT_WAL_TABLE: TableDefinition<u64, &str> = TableDefinition::new("audit_wal");
const STATE_META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("state_meta");
const STATE_META_KEY: &str = "persisted_store";

/// Deterministic failure-injection modes for testing the authoritative persistence boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FailPersistMode {
    None = 0,
    FailSnapshot = 1,
    FailRedb = 2,
}

impl FailPersistMode {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::FailSnapshot,
            2 => Self::FailRedb,
            _ => Self::None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NetconfError {
    pub error_type: &'static str,
    pub error_tag: &'static str,
    pub error_app_tag: Option<&'static str>,
    pub message: String,
}

impl std::fmt::Display for NetconfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(app_tag) = self.error_app_tag {
            write!(
                f,
                "[{}/{}/{}] {}",
                self.error_type, self.error_tag, app_tag, self.message
            )
        } else {
            write!(f, "[{}/{}] {}", self.error_type, self.error_tag, self.message)
        }
    }
}

impl std::error::Error for NetconfError {}

impl NetconfError {
    pub fn invalid_value(msg: impl Into<String>) -> Self {
        Self {
            error_type: "protocol",
            error_tag: "invalid-value",
            error_app_tag: None,
            message: msg.into(),
        }
    }

    pub fn lock_denied(msg: impl Into<String>) -> Self {
        Self {
            error_type: "protocol",
            error_tag: "lock-denied",
            error_app_tag: None,
            message: msg.into(),
        }
    }

    pub fn access_denied(msg: impl Into<String>) -> Self {
        Self {
            error_type: "protocol",
            error_tag: "access-denied",
            error_app_tag: None,
            message: msg.into(),
        }
    }

    pub fn operation_failed(msg: impl Into<String>) -> Self {
        Self {
            error_type: "application",
            error_tag: "operation-failed",
            error_app_tag: None,
            message: msg.into(),
        }
    }

    pub fn txid_mismatch(msg: impl Into<String>) -> Self {
        Self {
            error_type: "application",
            error_tag: "operation-failed",
            error_app_tag: Some("txid-mismatch"),
            message: msg.into(),
        }
    }

    pub fn lease_priority_conflict(msg: impl Into<String>) -> Self {
        Self {
            error_type: "application",
            error_tag: "operation-failed",
            error_app_tag: Some("lease-priority-conflict"),
            message: msg.into(),
        }
    }

    pub fn to_rpc_error_xml(&self) -> String {
        let app_tag_xml = self
            .error_app_tag
            .map(|t| format!("<error-app-tag>{}</error-app-tag>", xml_escape(t)))
            .unwrap_or_default();
        format!(
            "<rpc-error>\
               <error-type>{}</error-type>\
               <error-tag>{}</error-tag>\
               <error-severity>error</error-severity>\
               {app_tag_xml}\
               <error-message>{}</error-message>\
             </rpc-error>",
            xml_escape(self.error_type),
            xml_escape(self.error_tag),
            xml_escape(&self.message),
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ChangedBy {
    Server,
    Session {
        username: String,
        session_id: u64,
        source_host: Option<String>,
    },
}

/// Origin control loop that authored a configuration transition on shared RAN / 6G functions.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WriterOrigin {
    #[default]
    O1Client,
    SmoRapp,
    ServerRollback,
    E2Xapp,
    RanController,
    PlatformController,
    SatObcAutonomy,
    IsacSensingScheduler,
}

impl WriterOrigin {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::O1Client => "o1-client",
            Self::SmoRapp => "smo-rapp",
            Self::ServerRollback => "server-rollback",
            Self::E2Xapp => "e2-xapp",
            Self::RanController => "ran-controller",
            Self::PlatformController => "platform-controller",
            Self::SatObcAutonomy => "sat-obc",
            Self::IsacSensingScheduler => "isac-scheduler",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "o1-client" | "o1_client" | "o1" => Some(Self::O1Client),
            "smo-rapp" | "smo_rapp" => Some(Self::SmoRapp),
            "server-rollback" | "server_rollback" | "server" => Some(Self::ServerRollback),
            "e2-xapp" | "e2_xapp" | "e2" => Some(Self::E2Xapp),
            "ran-controller" | "ran_controller" | "son" => Some(Self::RanController),
            "platform-controller" | "platform_controller" | "platform" => {
                Some(Self::PlatformController)
            }
            "sat-obc" | "sat_obc" | "obc" => Some(Self::SatObcAutonomy),
            "isac-scheduler" | "isac_scheduler" | "isac" => Some(Self::IsacSensingScheduler),
            _ => None,
        }
    }
}

/// Supported O-DU, O-CU, 6G NTN, and 6G ISAC managed functions.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum ManagedFunctionKind {
    GNBCUCPFunction,
    GNBCUUPFunction,
    NRCellCU,
    NRCellDU,
    NTNFunction,
    ISACFunction,
}

impl ManagedFunctionKind {
    pub fn xml_tag(&self) -> &'static str {
        match self {
            Self::GNBCUCPFunction => "GNBCUCPFunction",
            Self::GNBCUUPFunction => "GNBCUUPFunction",
            Self::NRCellCU => "NRCellCU",
            Self::NRCellDU => "NRCellDU",
            Self::NTNFunction => "NTNFunction",
            Self::ISACFunction => "ISACFunction",
        }
    }

    pub fn module_prefix(&self) -> &'static str {
        match self {
            Self::NRCellDU => "/demo-nrcelldu:managed-element",
            Self::NTNFunction => "/mgunjan-6g-ntn:ManagedElement",
            Self::ISACFunction => "/mgunjan-6g-isac:ManagedElement",
            _ => "/mgunjan-nrcellcu:ManagedElement",
        }
    }

    pub fn yang_module_name(&self) -> &'static str {
        match self {
            Self::NRCellDU => "demo-nrcelldu",
            Self::NTNFunction => "mgunjan-6g-ntn",
            Self::ISACFunction => "mgunjan-6g-isac",
            _ => "mgunjan-nrcellcu",
        }
    }

    pub fn xml_namespace(&self) -> &'static str {
        match self {
            Self::NRCellDU => DEMO_NS,
            Self::NTNFunction => NTN_6G_NS,
            Self::ISACFunction => ISAC_6G_NS,
            _ => OCU_NRM_NS,
        }
    }
}

/// Managed configuration attributes on O-DU, O-CU, 6G NTN, and 6G ISAC functions.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedAttributes {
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

/// Persisted managed function record (`GNBCUCPFunction`, `GNBCUUPFunction`, `NRCellCU`, `NTNFunction`, `ISACFunction`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CuObjectRecord {
    pub kind: ManagedFunctionKind,
    pub id: String,
    #[serde(default)]
    pub attrs: ManagedAttributes,
}

/// Persisted arbitrary user-supplied YANG 1.1 XML subtree with causal provenance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenericXmlRecord {
    pub namespace: String,
    pub root_tag: String,
    pub raw_xml: String,
    pub provenance: LeafProvenance,
}

/// Parsed edit payload targeting an O-DU, O-CU, 6G NTN, or 6G ISAC managed function.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObjectEdit {
    pub kind: ManagedFunctionKind,
    pub id: String,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_match: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub leaf_if_match: BTreeMap<String, String>,
}

impl Default for ObjectEdit {
    fn default() -> Self {
        Self::new(ManagedFunctionKind::NRCellDU, "cell-1")
    }
}

impl ObjectEdit {
    pub fn new(kind: ManagedFunctionKind, id: impl Into<String>) -> Self {
        Self {
            kind,
            id: id.into(),
            administrative_state: None,
            rrm_policy_id: None,
            orbit_type: None,
            altitude_km: None,
            min_elevation_deg: None,
            beam_footprint_mode: None,
            sensing_mode: None,
            bandwidth_mhz: None,
            carrier_freq_ghz: None,
            sensing_prb_budget_pct: None,
            if_match: None,
            leaf_if_match: BTreeMap::new(),
        }
    }
}

/// Optional IETF transaction-id, conditional If-Match, lease priority/TTL,
/// W3C traceparent, and control-loop `writer-origin`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WriteMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    #[serde(default)]
    pub writer_origin: WriterOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_match: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_ttl_secs: Option<u64>,
}

/// O-RAN WG2 priority lease binding a configuration subtree to a control-loop principal/origin.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubtreeLease {
    pub target: String,
    pub owner_principal: String,
    pub owner_origin: WriterOrigin,
    pub priority: u8,
    pub acquired_at_ms: i64,
    pub expires_at_ms: i64,
}

impl SubtreeLease {
    pub fn is_active_at(&self, now_ms: i64) -> bool {
        now_ms < self.expires_at_ms
    }
}

/// Priority lease table with deterministic epoch-ms expiry and O-RAN WG2 conflict arbitration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaseTable {
    #[serde(default)]
    pub leases: BTreeMap<String, SubtreeLease>,
}

impl LeaseTable {
    pub fn prune_expired(&mut self, now_ms: i64) {
        self.leases.retain(|_, lease| lease.is_active_at(now_ms));
    }

    pub fn active_leases_at(&self, now_ms: i64) -> Vec<SubtreeLease> {
        self.leases
            .values()
            .filter(|lease| lease.is_active_at(now_ms))
            .cloned()
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn check_lease_conflict(
        &self,
        target_path: &str,
        kind: Option<ManagedFunctionKind>,
        id: Option<&str>,
        writer_principal: &str,
        writer_origin: WriterOrigin,
        writer_priority: u8,
        now_ms: i64,
    ) -> Result<(), NetconfError> {
        for lease in self.leases.values() {
            if !lease.is_active_at(now_ms) {
                continue;
            }
            if !lease_covers_target(&lease.target, target_path, kind, id) {
                continue;
            }
            let same_holder =
                lease.owner_principal == writer_principal && lease.owner_origin == writer_origin;
            if same_holder {
                continue;
            }
            if writer_priority < lease.priority {
                return Err(NetconfError::lease_priority_conflict(format!(
                    "Write to '{}' blocked by active priority lease on '{}' held by '{}' ({}) with priority {} > incoming priority {}",
                    target_path,
                    lease.target,
                    lease.owner_principal,
                    lease.owner_origin.as_str(),
                    lease.priority,
                    writer_priority,
                )));
            }
        }
        Ok(())
    }

    pub fn acquire_lease(
        &mut self,
        target: impl Into<String>,
        owner_principal: impl Into<String>,
        owner_origin: WriterOrigin,
        priority: u8,
        ttl: std::time::Duration,
        now_ms: i64,
    ) -> Result<SubtreeLease, NetconfError> {
        let target = target.into().trim().to_string();
        if target.is_empty() {
            return Err(NetconfError::invalid_value("Lease target must not be empty"));
        }
        let owner_principal = owner_principal.into();
        if owner_principal.trim().is_empty() {
            return Err(NetconfError::invalid_value(
                "Lease owner_principal must not be empty",
            ));
        }
        self.prune_expired(now_ms);

        let (req_kind, req_id) = extract_kind_and_id_from_target(&target);
        for existing in self.leases.values() {
            if !existing.is_active_at(now_ms) {
                continue;
            }
            if !leases_overlap(&existing.target, &target, req_kind, req_id.as_deref()) {
                continue;
            }
            let same_holder = existing.owner_principal == owner_principal
                && existing.owner_origin == owner_origin;
            if !same_holder && priority < existing.priority {
                return Err(NetconfError::lease_priority_conflict(format!(
                    "Cannot acquire priority {} lease on '{}': active lease on '{}' held by '{}' ({}) has higher priority {}",
                    priority,
                    target,
                    existing.target,
                    existing.owner_principal,
                    existing.owner_origin.as_str(),
                    existing.priority,
                )));
            }
        }

        // Remove superseded leases covered by the newly acquired target
        self.leases.retain(|existing_key, _| {
            if existing_key == &target {
                return false;
            }
            let (ek, eid) = extract_kind_and_id_from_target(existing_key);
            !lease_covers_target(&target, existing_key, ek, eid.as_deref())
        });

        let ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
        let lease = SubtreeLease {
            target: target.clone(),
            owner_principal,
            owner_origin,
            priority,
            acquired_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
        };
        self.leases.insert(target, lease.clone());
        Ok(lease)
    }

    pub fn release_lease(
        &mut self,
        target: &str,
        writer_principal: &str,
        writer_origin: WriterOrigin,
        writer_priority: u8,
        now_ms: i64,
    ) -> Result<bool, NetconfError> {
        let target_key = target.trim();
        self.prune_expired(now_ms);
        if let Some(existing) = self.leases.get(target_key) {
            let same_holder =
                existing.owner_principal == writer_principal && existing.owner_origin == writer_origin;
            if !same_holder && writer_priority < existing.priority {
                return Err(NetconfError::lease_priority_conflict(format!(
                    "Cannot release lease on '{}' held by '{}' ({}) with priority {} > incoming priority {}",
                    existing.target,
                    existing.owner_principal,
                    existing.owner_origin.as_str(),
                    existing.priority,
                    writer_priority,
                )));
            }
            self.leases.remove(target_key);
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Per-leaf RFC 7952 causal ownership metadata persisted alongside running state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeafProvenance {
    pub owner_principal: String,
    pub owner_session_id: u64,
    #[serde(default)]
    pub writer_origin: WriterOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NotificationPayload {
    ConfigChange {
        changed_by: ChangedBy,
        datastore: String,
        targets: Vec<String>,
        #[serde(default)]
        writer_origin: WriterOrigin,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tx_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        traceparent: Option<String>,
    },
    ConfirmedCommit {
        confirm_event: String,
        username: Option<String>,
        session_id: Option<u64>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationRecord {
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub prev_hash: String,
    #[serde(default)]
    pub entry_hash: String,
    pub event_time: DateTime<Utc>,
    pub payload: NotificationPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditChainReport {
    pub valid: bool,
    pub entries: usize,
    pub head_hash: String,
    pub tampered_seq: Option<u64>,
    pub reason: Option<String>,
}

impl NotificationRecord {
    pub fn to_notification_xml(&self) -> String {
        let ts = self.event_time.to_rfc3339_opts(SecondsFormat::Millis, true);
        let inner = match &self.payload {
            NotificationPayload::ConfigChange {
                changed_by,
                datastore,
                targets,
                writer_origin,
                tx_id,
                traceparent,
            } => {
                let cb_xml = match changed_by {
                    ChangedBy::Server => "<changed-by><server/></changed-by>".to_string(),
                    ChangedBy::Session {
                        username,
                        session_id,
                        source_host,
                    } => {
                        let sh = source_host
                            .as_ref()
                            .map(|h| format!("<source-host>{}</source-host>", xml_escape(h)))
                            .unwrap_or_default();
                        format!(
                            "<changed-by><username>{}</username><session-id>{}</session-id>{}</changed-by>",
                            xml_escape(username),
                            session_id,
                            sh
                        )
                    }
                };
                let edits_xml: String = targets
                    .iter()
                    .map(|t| format!("<edit><target>{}</target><operation>replace</operation></edit>", xml_escape(t)))
                    .collect();
                let wo_xml = format!("<writer-origin>{}</writer-origin>", writer_origin.as_str());
                let tx_xml = tx_id
                    .as_ref()
                    .map(|t| format!("<tx-id>{}</tx-id>", xml_escape(t)))
                    .unwrap_or_default();
                let tp_xml = traceparent
                    .as_ref()
                    .map(|t| format!("<traceparent>{}</traceparent>", xml_escape(t)))
                    .unwrap_or_default();
                format!(
                    "<netconf-config-change xmlns=\"{RFC6470_NS}\">{cb_xml}<datastore>{}</datastore>{edits_xml}{wo_xml}{tx_xml}{tp_xml}</netconf-config-change>",
                    xml_escape(datastore)
                )
            }
            NotificationPayload::ConfirmedCommit {
                confirm_event,
                username,
                session_id,
            } => {
                let u_xml = username
                    .as_ref()
                    .map(|u| format!("<username>{}</username>", xml_escape(u)))
                    .unwrap_or_default();
                let s_xml = session_id
                    .map(|s| format!("<session-id>{s}</session-id>"))
                    .unwrap_or_default();
                format!(
                    "<netconf-confirmed-commit xmlns=\"{RFC6470_NS}\">{u_xml}{s_xml}<confirm-event>{}</confirm-event></netconf-confirmed-commit>",
                    xml_escape(confirm_event)
                )
            }
        };
        format!(
            "<notification xmlns=\"{NOTIF_WRAP_NS}\"><eventTime>{ts}</eventTime>{inner}</notification>"
        )
    }
}

/// Algebraic confirmed-commit state: makes stale or unissued persist-id acceptance unrepresentable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PendingCommitState {
    Idle,
    Pending {
        persist_id: Option<String>,
        owner_user: String,
        owner_session_id: u64,
        deadline_ms: i64,
        rollback_cells: BTreeMap<String, String>,
        #[serde(default)]
        rollback_du_ext: BTreeMap<String, ManagedAttributes>,
        #[serde(default)]
        rollback_cu_objects: BTreeMap<String, CuObjectRecord>,
        #[serde(default)]
        rollback_provenance: BTreeMap<String, LeafProvenance>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedStore {
    #[serde(default)]
    pub commit_seq: u64,
    pub next_session_id: u64,
    pub running_cells: BTreeMap<String, String>,
    #[serde(default)]
    pub running_du_ext: BTreeMap<String, ManagedAttributes>,
    #[serde(default)]
    pub running_cu_objects: BTreeMap<String, CuObjectRecord>,
    #[serde(default)]
    pub running_provenance: BTreeMap<String, LeafProvenance>,
    #[serde(default)]
    pub generic_modules: BTreeMap<String, GenericXmlRecord>,
    #[serde(default)]
    pub leases: LeaseTable,
    pub pending_commit: PendingCommitState,
    pub notifications: Vec<NotificationRecord>,
}

impl Default for PersistedStore {
    fn default() -> Self {
        let mut running_cells = BTreeMap::new();
        running_cells.insert("cell-1".to_string(), "LOCKED".to_string());
        Self {
            commit_seq: 0,
            next_session_id: 1,
            running_cells,
            running_du_ext: BTreeMap::new(),
            running_cu_objects: BTreeMap::new(),
            running_provenance: BTreeMap::new(),
            generic_modules: BTreeMap::new(),
            leases: LeaseTable::default(),
            pending_commit: PendingCommitState::Idle,
            notifications: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct DatastoreSnapshot {
    persisted: PersistedStore,
    candidate_cells: BTreeMap<String, String>,
    candidate_du_ext: BTreeMap<String, ManagedAttributes>,
    candidate_cu_objects: BTreeMap<String, CuObjectRecord>,
    candidate_provenance: BTreeMap<String, LeafProvenance>,
    candidate_generic_modules: BTreeMap<String, GenericXmlRecord>,
    candidate_dirty: std::collections::BTreeSet<String>,
    candidate_if_match: BTreeMap<String, String>,
    candidate_priority: BTreeMap<String, u8>,
}

impl DatastoreSnapshot {
    fn from_persisted(persisted: PersistedStore) -> Self {
        let candidate_cells = persisted.running_cells.clone();
        let candidate_du_ext = persisted.running_du_ext.clone();
        let candidate_cu_objects = persisted.running_cu_objects.clone();
        let candidate_provenance = persisted.running_provenance.clone();
        let candidate_generic_modules = persisted.generic_modules.clone();
        Self {
            persisted,
            candidate_cells,
            candidate_du_ext,
            candidate_cu_objects,
            candidate_provenance,
            candidate_generic_modules,
            candidate_dirty: std::collections::BTreeSet::new(),
            candidate_if_match: BTreeMap::new(),
            candidate_priority: BTreeMap::new(),
        }
    }
}

struct InnerState {
    snapshot: DatastoreSnapshot,
    candidate_lock: Option<u64>,
    running_lock: Option<u64>,
    operational_overrides: BTreeMap<String, crate::southbound::OperationalStateEntry>,
}

#[derive(Debug, Default)]
struct DatastoreMetrics {
    commits_total: AtomicU64,
    txid_mismatch_total: AtomicU64,
    lease_conflicts_total: AtomicU64,
    replay_requests_total: AtomicU64,
}

/// Point-in-time snapshot of datastore Prometheus telemetry counters and gauges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DatastoreMetricsSnapshot {
    pub commits_total: u64,
    pub txid_mismatch_total: u64,
    pub lease_conflicts_total: u64,
    pub replay_requests_total: u64,
    pub active_leases: u64,
    pub notifications_total: u64,
}

impl DatastoreMetricsSnapshot {
    /// Accumulate another datastore's snapshot into this aggregate snapshot.
    pub fn add_assign(&mut self, other: &Self) {
        self.commits_total += other.commits_total;
        self.txid_mismatch_total += other.txid_mismatch_total;
        self.lease_conflicts_total += other.lease_conflicts_total;
        self.replay_requests_total += other.replay_requests_total;
        self.active_leases += other.active_leases;
        self.notifications_total += other.notifications_total;
    }
}

/// Render a [`DatastoreMetricsSnapshot`] in Prometheus text exposition format (`0.0.4`).
pub fn format_prometheus_metrics(m: &DatastoreMetricsSnapshot) -> String {
    format!(
        "# HELP o1_commits_total Total number of committed datastore transactions.\n\
         # TYPE o1_commits_total counter\n\
         o1_commits_total {}\n\
         # HELP o1_txid_mismatch_total Total number of NETCONF operations rejected with txid-mismatch.\n\
         # TYPE o1_txid_mismatch_total counter\n\
         o1_txid_mismatch_total {}\n\
         # HELP o1_lease_conflicts_total Total number of NETCONF operations rejected with lease-priority-conflict.\n\
         # TYPE o1_lease_conflicts_total counter\n\
         o1_lease_conflicts_total {}\n\
         # HELP o1_replay_requests_total Total number of NETCONF create-subscription replay requests.\n\
         # TYPE o1_replay_requests_total counter\n\
         o1_replay_requests_total {}\n\
         # HELP o1_active_leases Current number of active non-expired subtree leases.\n\
         # TYPE o1_active_leases gauge\n\
         o1_active_leases {}\n\
         # HELP o1_notifications_total Total number of stored RFC 6470 notifications.\n\
         # TYPE o1_notifications_total counter\n\
         o1_notifications_total {}\n",
        m.commits_total,
        m.txid_mismatch_total,
        m.lease_conflicts_total,
        m.replay_requests_total,
        m.active_leases,
        m.notifications_total,
    )
}

#[derive(Clone)]
pub struct DatastoreEngine {
    state_path: PathBuf,
    strict_persist_owner: bool,
    inner: Arc<Mutex<InnerState>>,
    wal_db: Arc<std::sync::Mutex<Database>>,
    notif_tx: broadcast::Sender<NotificationRecord>,
    startup_events: Arc<Vec<NotificationRecord>>,
    fail_next_persist: Arc<AtomicU8>,
    metrics: Arc<DatastoreMetrics>,
    yang: Arc<std::sync::RwLock<crate::yang::YangRegistry>>,
    nacm: Arc<crate::nacm::NacmEngine>,
    southbound: Arc<tokio::sync::RwLock<Arc<dyn crate::southbound::SouthboundSubscriber>>>,
}

impl DatastoreEngine {
    /// Open or initialize the crash-safe datastore at `state_path` with default broadcast capacity (256).
    ///
    /// Authoritative commit boundary:
    ///   1. Temp JSON snapshot (`state.json.tmp`) is written and synced (`fsync`).
    ///   2. `state.redb` commits both `state_meta` (`PersistedStore`) and `audit_wal` (`NotificationRecord`s)
    ///      in a single ACID transaction.
    ///   3. `state.json.tmp` is atomically renamed over `state.json` and the parent directory is synced.
    ///   4. Only after durability succeeds are in-memory state swapped and live notifications broadcast.
    ///
    /// On startup, if `state.redb` contains a valid committed `state_meta` snapshot newer than `state.json`
    /// (`redb.commit_seq > json.commit_seq`), recovery restores from `state.redb` and re-syncs `state.json`.
    /// Any pending unconfirmed commit from before a crash/restart is atomically rolled back to `Idle`.
    pub fn open(state_path: impl AsRef<Path>, strict_persist_owner: bool) -> Result<Self> {
        Self::open_with_capacity(state_path, strict_persist_owner, 256)
    }

    /// Open or initialize the datastore with an explicit broadcast channel capacity (useful for lag testing).
    pub fn open_with_capacity(
        state_path: impl AsRef<Path>,
        strict_persist_owner: bool,
        notif_capacity: usize,
    ) -> Result<Self> {
        let state_path = state_path.as_ref().to_path_buf();
        let wal_path = state_path.with_extension("redb");
        if let Some(parent) = state_path.parent() {
            fs::create_dir_all(parent)?;
        }

        if !state_path.exists() && wal_path.exists() {
            let _ = fs::remove_file(&wal_path);
        }

        let mut persisted: PersistedStore = if state_path.exists() {
            let raw = fs::read_to_string(&state_path)?;
            serde_json::from_str(&raw)?
        } else {
            PersistedStore::default()
        };

        // Migrate legacy pre-v0.2 notification logs that lack SHA-256 hash links
        if !persisted.notifications.is_empty()
            && persisted
                .notifications
                .iter()
                .all(|r| r.seq == 0 && r.entry_hash.is_empty())
        {
            backfill_hash_chain(&mut persisted.notifications);
        }

        let initial_chain_valid = verify_notifications_chain(&persisted.notifications).valid;
        let wal_db = Database::create(&wal_path)?;

        // Reconcile if crash happened after redb commit but before state.json rename
        if initial_chain_valid {
            if let Ok(read_txn) = wal_db.begin_read() {
                if let Ok(meta_table) = read_txn.open_table(STATE_META_TABLE) {
                    if let Ok(Some(meta_val)) = meta_table.get(STATE_META_KEY) {
                        if let Ok(redb_store) =
                            serde_json::from_str::<PersistedStore>(meta_val.value())
                        {
                            if redb_store.commit_seq > persisted.commit_seq
                                && verify_notifications_chain(&redb_store.notifications).valid
                            {
                                persisted = redb_store;
                            }
                        }
                    }
                }
            }
        }

        let pre_recovery_len = persisted.notifications.len();

        // Crash / restart recovery: atomic rollback + PendingCommitState::Idle clearing
        if let PendingCommitState::Pending {
            rollback_cells,
            rollback_du_ext,
            rollback_cu_objects,
            rollback_provenance,
            owner_user,
            owner_session_id,
            ..
        } = persisted.pending_commit.clone()
        {
            let changed_leaves = diff_changed_leaves(
                &persisted.running_cells,
                &persisted.running_du_ext,
                &persisted.running_cu_objects,
                &rollback_cells,
                &rollback_du_ext,
                &rollback_cu_objects,
            );
            persisted.running_cells = rollback_cells;
            persisted.running_du_ext = rollback_du_ext;
            persisted.running_cu_objects = rollback_cu_objects;
            persisted.running_provenance = rollback_provenance;
            persisted.pending_commit = PendingCommitState::Idle;

            let now = Utc::now();
            for (prov_key, _) in &changed_leaves {
                persisted
                    .running_provenance
                    .entry(prov_key.clone())
                    .or_insert_with(|| LeafProvenance {
                        owner_principal: "server".to_string(),
                        owner_session_id: 0,
                        writer_origin: WriterOrigin::ServerRollback,
                        tx_id: None,
                        traceparent: None,
                        updated_at: now,
                    });
            }

            append_notification(
                &mut persisted,
                now,
                NotificationPayload::ConfirmedCommit {
                    confirm_event: "cancel".to_string(),
                    username: Some(owner_user),
                    session_id: Some(owner_session_id),
                },
            );
            if !changed_leaves.is_empty() {
                let changed_targets: Vec<String> =
                    changed_leaves.into_iter().map(|(_, p)| p).collect();
                append_notification(
                    &mut persisted,
                    now,
                    NotificationPayload::ConfigChange {
                        changed_by: ChangedBy::Server,
                        datastore: "running".to_string(),
                        targets: changed_targets,
                        writer_origin: WriterOrigin::ServerRollback,
                        tx_id: None,
                        traceparent: None,
                    },
                );
            }
            persisted.commit_seq = persisted.commit_seq.saturating_add(1);
        }

        // Write authoritative redb tables + synchronized JSON mirror atomically on open
        {
            let write_txn = wal_db.begin_write()?;
            {
                let mut meta_table = write_txn.open_table(STATE_META_TABLE)?;
                if initial_chain_valid || meta_table.get(STATE_META_KEY)?.is_none() {
                    let encoded_store = serde_json::to_string(&persisted)?;
                    meta_table.insert(STATE_META_KEY, encoded_store.as_str())?;
                }
                let mut wal_table = write_txn.open_table(AUDIT_WAL_TABLE)?;
                if initial_chain_valid {
                    for rec in &persisted.notifications {
                        if wal_table.get(rec.seq)?.is_none() {
                            let encoded = serde_json::to_string(rec)?;
                            wal_table.insert(rec.seq, encoded.as_str())?;
                        }
                    }
                } else if persisted.notifications.len() > pre_recovery_len {
                    for rec in &persisted.notifications[pre_recovery_len..] {
                        let encoded = serde_json::to_string(rec)?;
                        wal_table.insert(rec.seq, encoded.as_str())?;
                    }
                }
            }
            write_txn.commit()?;
        }
        atomic_write_json(&state_path, &persisted)?;

        let startup_events = Arc::new(persisted.notifications[pre_recovery_len..].to_vec());
        let snapshot = DatastoreSnapshot::from_persisted(persisted);
        let (notif_tx, _) = broadcast::channel(notif_capacity.max(1));
        let engine = Self {
            state_path,
            strict_persist_owner,
            inner: Arc::new(Mutex::new(InnerState {
                snapshot,
                candidate_lock: None,
                running_lock: None,
                operational_overrides: BTreeMap::new(),
            })),
            wal_db: Arc::new(std::sync::Mutex::new(wal_db)),
            notif_tx,
            startup_events,
            fail_next_persist: Arc::new(AtomicU8::new(FailPersistMode::None as u8)),
            metrics: Arc::new(DatastoreMetrics::default()),
            yang: Arc::new(std::sync::RwLock::new(
                crate::yang::YangRegistry::default_embedded(),
            )),
            nacm: Arc::new(crate::nacm::NacmEngine::permissive()),
            southbound: Arc::new(tokio::sync::RwLock::new(Arc::new(
                crate::physics_6g::Physics6gSubscriber::new(),
            ))),
        };

        Ok(engine)
    }

    fn track_err<T>(&self, res: Result<T, NetconfError>) -> Result<T, NetconfError> {
        if let Err(ref e) = res {
            match e.error_app_tag {
                Some("txid-mismatch") => {
                    self.metrics
                        .txid_mismatch_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                Some("lease-priority-conflict") => {
                    self.metrics
                        .lease_conflicts_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
        res
    }

    /// Return a point-in-time snapshot of Prometheus telemetry counters and gauges.
    pub async fn metrics_snapshot(&self) -> DatastoreMetricsSnapshot {
        let guard = self.inner.lock().await;
        let now_ms = Utc::now().timestamp_millis();
        DatastoreMetricsSnapshot {
            commits_total: self.metrics.commits_total.load(Ordering::Relaxed),
            txid_mismatch_total: self.metrics.txid_mismatch_total.load(Ordering::Relaxed),
            lease_conflicts_total: self.metrics.lease_conflicts_total.load(Ordering::Relaxed),
            replay_requests_total: self.metrics.replay_requests_total.load(Ordering::Relaxed),
            active_leases: guard
                .snapshot
                .persisted
                .leases
                .active_leases_at(now_ms)
                .len() as u64,
            notifications_total: guard.snapshot.persisted.notifications.len() as u64,
        }
    }

    /// Render Prometheus exposition metrics (`0.0.4`) for this datastore engine.
    pub async fn render_prometheus_metrics(&self) -> String {
        let snap = self.metrics_snapshot().await;
        format_prometheus_metrics(&snap)
    }

    pub fn nacm(&self) -> &crate::nacm::NacmEngine {
        &self.nacm
    }

    pub fn set_nacm_config(&self, cfg: crate::nacm::NacmConfig) {
        self.nacm.update_config(cfg);
    }

    pub fn load_yang_dir(&self, dir: &Path) -> Result<usize> {
        let mut guard = self
            .yang
            .write()
            .map_err(|_| anyhow::anyhow!("YANG registry lock poisoned"))?;
        guard.load_dir(dir)
    }

    pub fn register_yang_module_str(&self, raw_yang: &str) -> Result<()> {
        let mut guard = self
            .yang
            .write()
            .map_err(|_| anyhow::anyhow!("YANG registry lock poisoned"))?;
        guard.register_yang_str(raw_yang)
    }

    /// Acquire a priority lease on `target` using the current wall-clock time.
    pub async fn acquire_lease(
        &self,
        target: &str,
        owner_principal: &str,
        owner_origin: WriterOrigin,
        priority: u8,
        ttl: std::time::Duration,
    ) -> Result<SubtreeLease, NetconfError> {
        self.acquire_lease_at(
            target,
            owner_principal,
            owner_origin,
            priority,
            ttl,
            Utc::now().timestamp_millis(),
        )
        .await
    }

    /// Acquire a priority lease at an explicit `now_ms` epoch timestamp (deterministic testing).
    pub async fn acquire_lease_at(
        &self,
        target: &str,
        owner_principal: &str,
        owner_origin: WriterOrigin,
        priority: u8,
        ttl: std::time::Duration,
        now_ms: i64,
    ) -> Result<SubtreeLease, NetconfError> {
        let res = async {
            let mut guard = self.inner.lock().await;
            let prev_len = guard.snapshot.persisted.notifications.len();
            let mut staged = guard.snapshot.clone();
            let lease = staged.persisted.leases.acquire_lease(
                target,
                owner_principal,
                owner_origin,
                priority,
                ttl,
                now_ms,
            )?;
            self.commit_staged(&mut guard, staged, prev_len)
                .map_err(|e| NetconfError::operation_failed(e.to_string()))?;
            Ok(lease)
        }
        .await;
        self.track_err(res)
    }

    /// Release an existing priority lease on `target` using the current wall-clock time.
    pub async fn release_lease(
        &self,
        target: &str,
        writer_principal: &str,
        writer_origin: WriterOrigin,
        writer_priority: u8,
    ) -> Result<bool, NetconfError> {
        self.release_lease_at(
            target,
            writer_principal,
            writer_origin,
            writer_priority,
            Utc::now().timestamp_millis(),
        )
        .await
    }

    /// Release an existing priority lease on `target` at an explicit `now_ms` epoch timestamp.
    pub async fn release_lease_at(
        &self,
        target: &str,
        writer_principal: &str,
        writer_origin: WriterOrigin,
        writer_priority: u8,
        now_ms: i64,
    ) -> Result<bool, NetconfError> {
        let res = async {
            let mut guard = self.inner.lock().await;
            let prev_len = guard.snapshot.persisted.notifications.len();
            let mut staged = guard.snapshot.clone();
            let removed = staged.persisted.leases.release_lease(
                target,
                writer_principal,
                writer_origin,
                writer_priority,
                now_ms,
            )?;
            if removed {
                self.commit_staged(&mut guard, staged, prev_len)
                    .map_err(|e| NetconfError::operation_failed(e.to_string()))?;
            }
            Ok(removed)
        }
        .await;
        self.track_err(res)
    }

    /// Check whether an incoming write to `target_path` conflicts with any active higher-priority lease.
    pub async fn check_lease_conflict(
        &self,
        target_path: &str,
        writer_principal: &str,
        writer_origin: WriterOrigin,
        writer_priority: u8,
    ) -> Result<(), NetconfError> {
        let guard = self.inner.lock().await;
        let (kind, id) = extract_kind_and_id_from_target(target_path);
        let res = guard.snapshot.persisted.leases.check_lease_conflict(
            target_path,
            kind,
            id.as_deref(),
            writer_principal,
            writer_origin,
            writer_priority,
            Utc::now().timestamp_millis(),
        );
        self.track_err(res)
    }

    /// Return all non-expired active subtree leases.
    pub async fn active_leases(&self) -> Vec<SubtreeLease> {
        let guard = self.inner.lock().await;
        guard
            .snapshot
            .persisted
            .leases
            .active_leases_at(Utc::now().timestamp_millis())
    }

    /// Persist a generic YANG-validated XML subtree (`o-ran-sync` or any custom loaded `.yang` module)
    /// into `candidate` or `running` with full `redb` ACID durability and causal provenance!
    pub async fn edit_generic_xml_with_identity(
        &self,
        target: &str,
        raw_config_xml: &str,
        identity: &crate::nacm::ClientIdentity,
        session_id: u64,
        meta: WriteMeta,
    ) -> Result<(), NetconfError> {
        let res = self
            .edit_generic_xml_with_identity_inner(target, raw_config_xml, identity, session_id, meta)
            .await;
        if res.is_ok() && target == "running" {
            self.metrics.commits_total.fetch_add(1, Ordering::Relaxed);
        }
        self.track_err(res)
    }

    async fn edit_generic_xml_with_identity_inner(
        &self,
        target: &str,
        raw_config_xml: &str,
        identity: &crate::nacm::ClientIdentity,
        session_id: u64,
        meta: WriteMeta,
    ) -> Result<(), NetconfError> {
        self.validate_xml_payload(raw_config_xml, false)?;
        let elems = crate::yang::parse_xml_forest(raw_config_xml)?;
        if elems.is_empty() {
            return Err(NetconfError::invalid_value("Empty generic config payload"));
        }
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        for el in &elems {
            let path = format!("/{}", el.name);
            self.nacm
                .check_write_path(identity, "*", &path, crate::nacm::AccessOp::Update)?;
        }

        let mut guard = self.inner.lock().await;
        let incoming_priority = meta.priority.unwrap_or(0);

        for el in &elems {
            let ns = el.namespace.clone().unwrap_or_default();
            let key = format!("{ns}:{}", el.name);
            let path = format!("/{}", el.name);
            guard.snapshot.persisted.leases.check_lease_conflict(
                &path,
                None,
                None,
                &identity.username,
                meta.writer_origin,
                incoming_priority,
                now_ms,
            )?;
            let el_if_match = extract_if_match_from_xml_attrs(&el.raw_attrs);
            if let Some(exp) = el_if_match.as_deref().or(meta.if_match.as_deref()) {
                let actual = guard
                    .snapshot
                    .persisted
                    .generic_modules
                    .get(&key)
                    .and_then(|r| r.provenance.tx_id.as_deref());
                if actual != Some(exp) {
                    return Err(NetconfError::txid_mismatch(format!(
                        "If-Match tx-id mismatch on {path}: expected '{exp}', actual '{}'",
                        actual.unwrap_or("<none>")
                    )));
                }
            }
        }

        match target {
            "candidate" => {
                if let Some(holder) = guard.candidate_lock {
                    if holder != session_id {
                        return Err(NetconfError::lock_denied("Candidate datastore is locked"));
                    }
                }
                let prov = LeafProvenance {
                    owner_principal: identity.username.clone(),
                    owner_session_id: session_id,
                    writer_origin: meta.writer_origin,
                    tx_id: meta.tx_id.clone(),
                    traceparent: meta.traceparent.clone(),
                    updated_at: now,
                };
                for el in elems {
                    let ns = el.namespace.clone().unwrap_or_default();
                    let key = format!("{ns}:{}", el.name);
                    let el_if_match = extract_if_match_from_xml_attrs(&el.raw_attrs);
                    if let Some(exp) = el_if_match.or_else(|| meta.if_match.clone()) {
                        guard
                            .snapshot
                            .candidate_if_match
                            .insert(format!("generic:{key}"), exp);
                    } else {
                        guard
                            .snapshot
                            .candidate_if_match
                            .remove(&format!("generic:{key}"));
                    }
                    guard.snapshot.candidate_generic_modules.insert(
                        key,
                        GenericXmlRecord {
                            namespace: ns,
                            root_tag: el.name.clone(),
                            raw_xml: el.to_xml(),
                            provenance: prov.clone(),
                        },
                    );
                }
                Ok(())
            }
            "running" => {
                if let Some(holder) = guard.running_lock {
                    if holder != session_id {
                        return Err(NetconfError::lock_denied("Running datastore is locked"));
                    }
                }
                let prev_len = guard.snapshot.persisted.notifications.len();
                let mut staged = guard.snapshot.clone();
                let effective_tx_id = meta
                    .tx_id
                    .clone()
                    .or_else(|| Some(format!("tx-seq-{}", staged.persisted.commit_seq + 1)));
                let prov = LeafProvenance {
                    owner_principal: identity.username.clone(),
                    owner_session_id: session_id,
                    writer_origin: meta.writer_origin,
                    tx_id: effective_tx_id.clone(),
                    traceparent: meta.traceparent.clone(),
                    updated_at: now,
                };
                let mut targets = Vec::new();
                for el in elems {
                    let ns = el.namespace.clone().unwrap_or_default();
                    let key = format!("{ns}:{}", el.name);
                    let path = format!("/{}", el.name);
                    if let Some(ttl_secs) = meta.lease_ttl_secs {
                        staged.persisted.leases.acquire_lease(
                            &path,
                            &identity.username,
                            meta.writer_origin,
                            incoming_priority,
                            std::time::Duration::from_secs(ttl_secs),
                            now_ms,
                        )?;
                    }
                    let rec = GenericXmlRecord {
                        namespace: ns,
                        root_tag: el.name.clone(),
                        raw_xml: el.to_xml(),
                        provenance: prov.clone(),
                    };
                    targets.push(path);
                    staged.persisted.generic_modules.insert(key.clone(), rec.clone());
                    staged.candidate_generic_modules.insert(key, rec);
                }
                append_notification(
                    &mut staged.persisted,
                    now,
                    NotificationPayload::ConfigChange {
                        changed_by: ChangedBy::Session {
                            username: identity.username.clone(),
                            session_id,
                            source_host: identity.source_host.clone(),
                        },
                        datastore: "running".to_string(),
                        targets,
                        writer_origin: meta.writer_origin,
                        tx_id: effective_tx_id,
                        traceparent: meta.traceparent,
                    },
                );
                self.commit_staged(&mut guard, staged, prev_len)
                    .map_err(|e| NetconfError::operation_failed(e.to_string()))?;
                Ok(())
            }
            other => Err(NetconfError::invalid_value(format!("Unsupported target: {other}"))),
        }
    }

    pub fn yang_content_id(&self) -> String {
        self.yang
            .read()
            .map(|r| r.content_id().to_string())
            .unwrap_or_else(|_| "o1-ylib-default".to_string())
    }

    pub fn render_yang_library_xml(&self) -> String {
        self.yang
            .read()
            .map(|r| r.render_yang_library_xml())
            .unwrap_or_default()
    }

    pub fn render_netconf_monitoring_xml(&self) -> String {
        self.yang
            .read()
            .map(|r| r.render_netconf_monitoring_xml())
            .unwrap_or_default()
    }

    pub fn get_schema(
        &self,
        identifier: &str,
        version: Option<&str>,
        format: Option<&str>,
    ) -> Result<String, NetconfError> {
        let reg = self
            .yang
            .read()
            .map_err(|_| NetconfError::operation_failed("YANG registry lock poisoned"))?;
        reg.get_schema(identifier, version, format)
    }

    pub fn validate_xml_payload(
        &self,
        xml: &str,
        allow_state_nodes: bool,
    ) -> Result<(), NetconfError> {
        let reg = self
            .yang
            .read()
            .map_err(|_| NetconfError::operation_failed("YANG registry lock poisoned"))?;
        reg.validate_xml_payload(xml, allow_state_nodes)
    }

    pub async fn validate_datastore(&self, source: &str) -> Result<(), NetconfError> {
        let xml = self.get_config_xml_with_provenance(source, false).await?;
        self.validate_xml_payload(&xml, false)
    }

    pub async fn set_southbound(&self, sub: Arc<dyn crate::southbound::SouthboundSubscriber>) {
        let mut guard = self.southbound.write().await;
        *guard = sub;
    }

    pub async fn upsert_operational_state(&self, entry: crate::southbound::OperationalStateEntry) {
        let mut guard = self.inner.lock().await;
        guard
            .operational_overrides
            .insert(crate::southbound::op_state_key(entry.kind, &entry.id), entry);
    }

    pub fn subscribe_notifications(&self) -> broadcast::Receiver<NotificationRecord> {
        self.notif_tx.subscribe()
    }

    pub async fn latest_notification_seq(&self) -> u64 {
        let guard = self.inner.lock().await;
        guard
            .snapshot
            .persisted
            .notifications
            .last()
            .map(|r| r.seq)
            .unwrap_or(0)
    }

    pub fn notification_permitted_for(
        &self,
        identity: &crate::nacm::ClientIdentity,
        rec: &NotificationRecord,
    ) -> bool {
        match &rec.payload {
            NotificationPayload::ConfigChange { targets, .. } => {
                let ok = targets.iter().any(|t| self.nacm.check_read_path(identity, t));
                if !ok {
                    self.nacm.record_denied_notification();
                }
                ok
            }
            NotificationPayload::ConfirmedCommit { .. } => {
                let ok = self.nacm.check_read_path(identity, "/");
                if !ok {
                    self.nacm.record_denied_notification();
                }
                ok
            }
        }
    }

    /// Render RFC 8342 / RFC 8526 NMDA `<get-data>` XML across `running`, `candidate`, `intended`, or `operational`.
    pub async fn get_nmda_data_xml(
        &self,
        datastore: &str,
        config_filter: Option<bool>,
        with_origin: bool,
        with_provenance: bool,
    ) -> Result<String, NetconfError> {
        let ds_norm = datastore.rsplit(':').next().unwrap_or(datastore).trim();
        let guard = self.inner.lock().await;
        let snap = &guard.snapshot;
        match ds_norm {
            "running" | "intended" => {
                if config_filter == Some(false) {
                    return Ok(String::new());
                }
                Ok(render_nmda_xml(
                    &snap.persisted.running_cells,
                    &snap.persisted.running_du_ext,
                    &snap.persisted.running_cu_objects,
                    if with_provenance {
                        Some(&snap.persisted.running_provenance)
                    } else {
                        None
                    },
                    None,
                    config_filter,
                    with_origin,
                ))
            }
            "candidate" => {
                if config_filter == Some(false) {
                    return Ok(String::new());
                }
                Ok(render_nmda_xml(
                    &snap.candidate_cells,
                    &snap.candidate_du_ext,
                    &snap.candidate_cu_objects,
                    if with_provenance {
                        Some(&snap.candidate_provenance)
                    } else {
                        None
                    },
                    None,
                    config_filter,
                    with_origin,
                ))
            }
            "operational" => {
                let mut xml = render_nmda_xml(
                    &snap.persisted.running_cells,
                    &snap.persisted.running_du_ext,
                    &snap.persisted.running_cu_objects,
                    if with_provenance {
                        Some(&snap.persisted.running_provenance)
                    } else {
                        None
                    },
                    Some(&guard.operational_overrides),
                    config_filter,
                    with_origin,
                );
                if config_filter != Some(false) {
                    xml.push_str(&render_generic_modules_xml(
                        &snap.persisted.generic_modules,
                        with_provenance,
                    ));
                }
                if config_filter != Some(true) {
                    xml.push_str(&self.render_yang_library_xml());
                    xml.push_str(&self.render_netconf_monitoring_xml());
                    xml.push_str(&self.nacm.render_nacm_xml(true));
                }
                Ok(xml)
            }
            other => Err(NetconfError::invalid_value(format!(
                "Unsupported NMDA datastore: {other}"
            ))),
        }
    }

    /// Arm a one-shot persistence failure injection on the next durable write (for tests).
    pub fn set_fail_next_persist(&self, mode: FailPersistMode) {
        self.fail_next_persist.store(mode as u8, Ordering::Release);
    }

    /// Spawn a background async VES 7.x `notifyMOIChanges` HTTP JSON emitter for every
    /// committed `running` change (including startup crash-recovery rollbacks).
    pub fn spawn_ves_emitter(&self, endpoint_url: &str) -> Result<tokio::task::JoinHandle<()>> {
        let endpoint = crate::ves::VesEndpoint::parse(endpoint_url)?;
        let mut rx = self.notif_tx.subscribe();
        let startup = self.startup_events.clone();
        Ok(tokio::spawn(async move {
            for ev in startup.iter() {
                if let Err(err) = crate::ves::emit_record_if_config_change(&endpoint, ev).await {
                    tracing::warn!(error = %err, "Failed to emit startup VES notifyMOIChanges");
                }
            }
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if let Err(err) =
                            crate::ves::emit_record_if_config_change(&endpoint, &ev).await
                        {
                            tracing::warn!(error = %err, "Failed to emit VES notifyMOIChanges");
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(skipped, "VES emitter lagged behind broadcast stream");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }))
    }

    fn persist_with_wal(&self, persisted: &mut PersistedStore, prev_len: usize) -> Result<()> {
        let mode = FailPersistMode::from_u8(self.fail_next_persist.swap(0, Ordering::AcqRel));
        persisted.commit_seq = persisted.commit_seq.saturating_add(1);

        let tmp = self.state_path.with_extension("json.tmp");
        let data = serde_json::to_vec_pretty(persisted)?;
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&data)?;
            f.sync_all()?;
        }
        if mode == FailPersistMode::FailSnapshot {
            let _ = fs::remove_file(&tmp);
            anyhow::bail!("Injected snapshot persistence failure");
        }

        let db = self
            .wal_db
            .lock()
            .map_err(|_| anyhow::anyhow!("WAL database lock poisoned"))?;
        let state_json = serde_json::to_string(persisted)?;
        let write_txn = db.begin_write()?;
        {
            let mut meta_table = write_txn.open_table(STATE_META_TABLE)?;
            meta_table.insert(STATE_META_KEY, state_json.as_str())?;
            let mut wal_table = write_txn.open_table(AUDIT_WAL_TABLE)?;
            if persisted.notifications.len() > prev_len {
                for rec in &persisted.notifications[prev_len..] {
                    let encoded = serde_json::to_string(rec)?;
                    wal_table.insert(rec.seq, encoded.as_str())?;
                }
            }
        }
        if mode == FailPersistMode::FailRedb {
            drop(write_txn);
            let _ = fs::remove_file(&tmp);
            anyhow::bail!("Injected redb ACID commit failure");
        }
        // AUTHORITATIVE COMMIT POINT: once the single redb ACID transaction commits, the change
        // (state_meta snapshot + audit WAL entries) is durable and will be recovered by `open()`.
        write_txn.commit()?;

        // The JSON file is a synchronized mirror. A mirror failure after the redb commit must not
        // report the change as failed (it is durable); `open()` reconciles via `commit_seq`.
        match fs::rename(&tmp, &self.state_path) {
            Ok(()) => {
                if let Err(err) = sync_parent_dir(&self.state_path) {
                    tracing::warn!(error = %err, "parent dir sync failed after durable redb commit");
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "state.json mirror rename failed after durable redb commit; will reconcile on open");
            }
        }
        Ok(())
    }

    fn commit_staged(
        &self,
        guard: &mut InnerState,
        mut staged: DatastoreSnapshot,
        prev_len: usize,
    ) -> Result<()> {
        self.persist_with_wal(&mut staged.persisted, prev_len)?;
        let new_events = staged.persisted.notifications[prev_len..].to_vec();
        guard.snapshot = staged;
        for ev in new_events {
            let _ = self.notif_tx.send(ev);
        }
        Ok(())
    }

    /// Verify integrity of the SHA-256 hash-chained audit WAL and `redb` ACID store.
    pub async fn verify_audit_chain(&self) -> AuditChainReport {
        let guard = self.inner.lock().await;
        let report = verify_notifications_chain(&guard.snapshot.persisted.notifications);
        if !report.valid {
            return report;
        }
        let Ok(db) = self.wal_db.lock() else {
            return AuditChainReport {
                valid: false,
                entries: guard.snapshot.persisted.notifications.len(),
                head_hash: report.head_hash,
                tampered_seq: Some(1),
                reason: Some("WAL database lock poisoned".to_string()),
            };
        };
        cross_check_redb(&db, &guard.snapshot.persisted.notifications, report)
    }

    pub fn spawn_timeout_watcher(&self) {
        let eng = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_millis(250));
            loop {
                interval.tick().await;
                let _ = eng.check_expired_commit().await;
            }
        });
    }

    async fn check_expired_commit(&self) -> Result<()> {
        let mut guard = self.inner.lock().await;
        let now_ms = Utc::now().timestamp_millis();
        if let PendingCommitState::Pending {
            deadline_ms,
            rollback_cells,
            rollback_du_ext,
            rollback_cu_objects,
            rollback_provenance,
            owner_user,
            owner_session_id,
            ..
        } = guard.snapshot.persisted.pending_commit.clone()
        {
            if now_ms >= deadline_ms {
                let prev_len = guard.snapshot.persisted.notifications.len();
                let mut staged = guard.snapshot.clone();
                apply_rollback_snapshot(
                    &mut staged,
                    rollback_cells,
                    rollback_du_ext,
                    rollback_cu_objects,
                    rollback_provenance,
                    "timeout",
                    &owner_user,
                    owner_session_id,
                    ChangedBy::Server,
                    WriterOrigin::ServerRollback,
                    true,
                );
                self.commit_staged(&mut guard, staged, prev_len)?;
                guard.operational_overrides.clear();
            }
        }
        Ok(())
    }

    /// Allocate a strictly monotonic, crash-persisted NETCONF session ID (RFC 6470 non-zero).
    pub async fn allocate_session_id(&self) -> Result<u64> {
        let mut guard = self.inner.lock().await;
        let prev_len = guard.snapshot.persisted.notifications.len();
        let mut staged = guard.snapshot.clone();
        let sid = staged.persisted.next_session_id.max(1);
        staged.persisted.next_session_id = sid + 1;
        self.commit_staged(&mut guard, staged, prev_len)?;
        Ok(sid)
    }

    /// Release locks and roll back any ephemeral (non-persistent) confirmed commit on session close/drop.
    pub async fn on_session_closed(&self, session_id: u64) -> Result<()> {
        let mut guard = self.inner.lock().await;
        if guard.candidate_lock == Some(session_id) {
            guard.candidate_lock = None;
        }
        if guard.running_lock == Some(session_id) {
            guard.running_lock = None;
        }
        if let PendingCommitState::Pending {
            persist_id: None,
            owner_session_id,
            rollback_cells,
            rollback_du_ext,
            rollback_cu_objects,
            rollback_provenance,
            owner_user,
            ..
        } = guard.snapshot.persisted.pending_commit.clone()
        {
            if owner_session_id == session_id {
                let prev_len = guard.snapshot.persisted.notifications.len();
                let mut staged = guard.snapshot.clone();
                apply_rollback_snapshot(
                    &mut staged,
                    rollback_cells,
                    rollback_du_ext,
                    rollback_cu_objects,
                    rollback_provenance,
                    "cancel",
                    &owner_user,
                    session_id,
                    ChangedBy::Server,
                    WriterOrigin::ServerRollback,
                    true,
                );
                self.commit_staged(&mut guard, staged, prev_len)?;
                guard.operational_overrides.clear();
            }
        }
        Ok(())
    }

    pub async fn get_config_xml(&self, source: &str) -> Result<String, NetconfError> {
        self.get_config_xml_with_provenance(source, false).await
    }

    pub async fn get_config_xml_with_provenance(
        &self,
        source: &str,
        with_provenance: bool,
    ) -> Result<String, NetconfError> {
        let guard = self.inner.lock().await;
        let snap = &guard.snapshot;
        let (du, du_ext, cu, prov, gen_mods) = match source {
            "running" => (
                &snap.persisted.running_cells,
                &snap.persisted.running_du_ext,
                &snap.persisted.running_cu_objects,
                &snap.persisted.running_provenance,
                &snap.persisted.generic_modules,
            ),
            "candidate" => (
                &snap.candidate_cells,
                &snap.candidate_du_ext,
                &snap.candidate_cu_objects,
                &snap.candidate_provenance,
                &snap.candidate_generic_modules,
            ),
            other => return Err(NetconfError::invalid_value(format!("Unsupported datastore: {other}"))),
        };
        let mut out = render_datastore_xml_with_provenance(
            du,
            du_ext,
            cu,
            if with_provenance { Some(prov) } else { None },
        );
        out.push_str(&render_generic_modules_xml(gen_mods, with_provenance));
        Ok(out)
    }

    pub async fn lock(&self, target: &str, session_id: u64) -> Result<(), NetconfError> {
        let mut guard = self.inner.lock().await;
        let slot = match target {
            "candidate" => &mut guard.candidate_lock,
            "running" => &mut guard.running_lock,
            other => return Err(NetconfError::invalid_value(format!("Unsupported lock target: {other}"))),
        };
        if let Some(holder) = *slot {
            if holder != session_id {
                return Err(NetconfError::lock_denied(format!(
                    "Datastore {target} is locked by session {holder}"
                )));
            }
        }
        *slot = Some(session_id);
        Ok(())
    }

    pub async fn unlock(&self, target: &str, session_id: u64) -> Result<(), NetconfError> {
        let mut guard = self.inner.lock().await;
        let slot = match target {
            "candidate" => &mut guard.candidate_lock,
            "running" => &mut guard.running_lock,
            other => return Err(NetconfError::invalid_value(format!("Unsupported unlock target: {other}"))),
        };
        if *slot != Some(session_id) {
            return Err(NetconfError::lock_denied(format!(
                "Session {session_id} does not hold lock on {target}"
            )));
        }
        *slot = None;
        Ok(())
    }

    pub async fn discard_changes(&self, session_id: u64) -> Result<(), NetconfError> {
        let mut guard = self.inner.lock().await;
        if let Some(holder) = guard.candidate_lock {
            if holder != session_id {
                return Err(NetconfError::lock_denied("Candidate datastore is locked"));
            }
        }
        let persisted = guard.snapshot.persisted.clone();
        guard.snapshot = DatastoreSnapshot::from_persisted(persisted);
        Ok(())
    }

    pub async fn edit_config(
        &self,
        target: &str,
        cell_id: &str,
        admin_state: &str,
        username: &str,
        session_id: u64,
        source_host: Option<String>,
    ) -> Result<(), NetconfError> {
        self.edit_config_with_meta(
            target,
            cell_id,
            admin_state,
            username,
            session_id,
            source_host,
            WriteMeta::default(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn edit_config_with_meta(
        &self,
        target: &str,
        cell_id: &str,
        admin_state: &str,
        username: &str,
        session_id: u64,
        source_host: Option<String>,
        meta: WriteMeta,
    ) -> Result<(), NetconfError> {
        let mut edit = ObjectEdit::new(ManagedFunctionKind::NRCellDU, cell_id);
        edit.administrative_state = Some(admin_state.to_string());
        self.edit_objects_with_meta(target, &[edit], username, session_id, source_host, meta)
            .await
    }

    /// Apply one or more O-DU / O-CU managed-object edits to `candidate` or `running`
    /// with per-leaf causal provenance (`owner_principal`, `session_id`, `writer_origin`, `tx_id`, `traceparent`).
    pub async fn edit_objects_with_meta(
        &self,
        target: &str,
        edits: &[ObjectEdit],
        username: &str,
        session_id: u64,
        source_host: Option<String>,
        meta: WriteMeta,
    ) -> Result<(), NetconfError> {
        let ident = crate::nacm::ClientIdentity::ssh(username, source_host.clone());
        self.edit_objects_with_identity(target, edits, &ident, session_id, meta)
            .await
    }

    pub async fn edit_objects_with_identity(
        &self,
        target: &str,
        edits: &[ObjectEdit],
        identity: &crate::nacm::ClientIdentity,
        session_id: u64,
        meta: WriteMeta,
    ) -> Result<(), NetconfError> {
        let res = self
            .edit_objects_with_identity_inner(target, edits, identity, session_id, meta)
            .await;
        if res.is_ok() && target == "running" {
            self.metrics.commits_total.fetch_add(1, Ordering::Relaxed);
        }
        self.track_err(res)
    }

    async fn edit_objects_with_identity_inner(
        &self,
        target: &str,
        edits: &[ObjectEdit],
        identity: &crate::nacm::ClientIdentity,
        session_id: u64,
        meta: WriteMeta,
    ) -> Result<(), NetconfError> {
        if edits.is_empty() {
            return Err(NetconfError::invalid_value("Missing managed object edits in edit-config"));
        }
        for edit in edits {
            validate_object_edit(edit)?;
            check_edit_nacm(&self.nacm, identity, edit)?;
        }
        let username = identity.username.as_str();
        let source_host = identity.source_host.clone();

        let mut guard = self.inner.lock().await;
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let incoming_priority = meta.priority.unwrap_or(0);

        match target {
            "candidate" => {
                if let Some(holder) = guard.candidate_lock {
                    if holder != session_id {
                        return Err(NetconfError::lock_denied("Candidate datastore is locked"));
                    }
                }
                check_edits_lease_conflict(
                    &guard.snapshot.persisted.leases,
                    edits,
                    username,
                    meta.writer_origin,
                    incoming_priority,
                    now_ms,
                )?;
                check_edits_if_match(&guard.snapshot.persisted.running_provenance, edits, &meta)?;
                let prov = LeafProvenance {
                    owner_principal: username.to_string(),
                    owner_session_id: session_id,
                    writer_origin: meta.writer_origin,
                    tx_id: meta.tx_id.clone(),
                    traceparent: meta.traceparent.clone(),
                    updated_at: now,
                };
                if let Some(ttl_secs) = meta.lease_ttl_secs {
                    let prev_len = guard.snapshot.persisted.notifications.len();
                    let mut staged = guard.snapshot.clone();
                    for edit in edits {
                        let obj_path = object_target_path(edit.kind, &edit.id);
                        staged.persisted.leases.acquire_lease(
                            obj_path,
                            username,
                            meta.writer_origin,
                            incoming_priority,
                            std::time::Duration::from_secs(ttl_secs),
                            now_ms,
                        )?;
                    }
                    apply_edits_to_candidate(&mut staged, edits, &prov);
                    record_candidate_preconditions(&mut staged, edits, &meta);
                    self.commit_staged(&mut guard, staged, prev_len)
                        .map_err(|e| NetconfError::operation_failed(e.to_string()))?;
                } else {
                    apply_edits_to_candidate(&mut guard.snapshot, edits, &prov);
                    record_candidate_preconditions(&mut guard.snapshot, edits, &meta);
                }
                Ok(())
            }
            "running" => {
                if let Some(holder) = guard.running_lock {
                    if holder != session_id {
                        return Err(NetconfError::lock_denied("Running datastore is locked"));
                    }
                }
                check_edits_lease_conflict(
                    &guard.snapshot.persisted.leases,
                    edits,
                    username,
                    meta.writer_origin,
                    incoming_priority,
                    now_ms,
                )?;
                check_edits_if_match(&guard.snapshot.persisted.running_provenance, edits, &meta)?;

                let prev_len = guard.snapshot.persisted.notifications.len();
                let mut staged = guard.snapshot.clone();
                if let Some(ttl_secs) = meta.lease_ttl_secs {
                    for edit in edits {
                        let obj_path = object_target_path(edit.kind, &edit.id);
                        staged.persisted.leases.acquire_lease(
                            obj_path,
                            username,
                            meta.writer_origin,
                            incoming_priority,
                            std::time::Duration::from_secs(ttl_secs),
                            now_ms,
                        )?;
                    }
                }
                let effective_tx_id = meta
                    .tx_id
                    .clone()
                    .or_else(|| Some(format!("tx-seq-{}", staged.persisted.commit_seq + 1)));
                let prov = LeafProvenance {
                    owner_principal: username.to_string(),
                    owner_session_id: session_id,
                    writer_origin: meta.writer_origin,
                    tx_id: effective_tx_id.clone(),
                    traceparent: meta.traceparent.clone(),
                    updated_at: now,
                };
                let changed_targets = apply_edits_to_running(&mut staged, edits, &prov);

                // Phase 1 Southbound (`validate`) BEFORE durable `redb` commit!
                let sb = self.southbound.read().await.clone();
                let mut sb_meta = meta.clone();
                sb_meta.tx_id = effective_tx_id.clone();
                let sb_req = build_southbound_request(
                    &staged.persisted,
                    edits,
                    staged.persisted.commit_seq + 1,
                    username,
                    session_id,
                    &sb_meta,
                );
                if !changed_targets.is_empty() {
                    if let Err(reason) = sb.validate(&sb_req).await {
                        sb.abort(&sb_req.tx_id, &reason).await;
                        return Err(NetconfError::operation_failed(reason));
                    }
                }

                if !changed_targets.is_empty() {
                    let changed_by = if session_id == 0 {
                        ChangedBy::Server
                    } else {
                        ChangedBy::Session {
                            username: username.to_string(),
                            session_id,
                            source_host,
                        }
                    };
                    append_notification(
                        &mut staged.persisted,
                        now,
                        NotificationPayload::ConfigChange {
                            changed_by,
                            datastore: "running".to_string(),
                            targets: changed_targets.clone(),
                            writer_origin: meta.writer_origin,
                            tx_id: effective_tx_id,
                            traceparent: meta.traceparent,
                        },
                    );
                }
                if let Err(e) = self.commit_staged(&mut guard, staged, prev_len) {
                    if !changed_targets.is_empty() {
                        sb.abort(&sb_req.tx_id, &e.to_string()).await;
                    }
                    return Err(NetconfError::operation_failed(e.to_string()));
                }

                // Phase 2 Southbound (`apply`) AFTER durable `redb` commit -> updates `<operational>`
                if !changed_targets.is_empty() {
                    match sb.apply(&sb_req).await {
                        Ok(entries) => {
                            for entry in entries {
                                guard.operational_overrides.insert(
                                    crate::southbound::op_state_key(entry.kind, &entry.id),
                                    entry,
                                );
                            }
                        }
                        Err(err_msg) => {
                            let degraded = crate::southbound::build_degraded_operational_entries(
                                &sb_req.changes,
                                &err_msg,
                            );
                            guard.operational_overrides.extend(degraded);
                        }
                    }
                }
                Ok(())
            }
            other => Err(NetconfError::invalid_value(format!("Unsupported target: {other}"))),
        }
    }

    /// Apply a southbound E2 xApp or onboard autonomous controller state sync to `running` with explicit `writer_origin`.
    pub async fn apply_southbound_sync(
        &self,
        edits: &[ObjectEdit],
        actor: &str,
        origin: WriterOrigin,
        meta: WriteMeta,
    ) -> Result<(), NetconfError> {
        let mut sync_meta = meta;
        sync_meta.writer_origin = origin;
        self.edit_objects_with_meta("running", edits, actor, 0, None, sync_meta)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn commit(
        &self,
        confirmed: bool,
        timeout_secs: u64,
        persist: Option<String>,
        persist_id: Option<String>,
        username: &str,
        session_id: u64,
        source_host: Option<String>,
    ) -> Result<(), NetconfError> {
        self.commit_with_meta(
            confirmed,
            timeout_secs,
            persist,
            persist_id,
            username,
            session_id,
            source_host,
            WriteMeta::default(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn commit_with_meta(
        &self,
        confirmed: bool,
        timeout_secs: u64,
        persist: Option<String>,
        persist_id: Option<String>,
        username: &str,
        session_id: u64,
        source_host: Option<String>,
        meta: WriteMeta,
    ) -> Result<(), NetconfError> {
        let res = self
            .commit_with_meta_inner(
                confirmed,
                timeout_secs,
                persist,
                persist_id,
                username,
                session_id,
                source_host,
                meta,
            )
            .await;
        if res.is_ok() {
            self.metrics.commits_total.fetch_add(1, Ordering::Relaxed);
        }
        self.track_err(res)
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_with_meta_inner(
        &self,
        confirmed: bool,
        timeout_secs: u64,
        persist: Option<String>,
        persist_id: Option<String>,
        username: &str,
        session_id: u64,
        source_host: Option<String>,
        meta: WriteMeta,
    ) -> Result<(), NetconfError> {
        let mut guard = self.inner.lock().await;

        // Case 1: Confirming / extending commit carrying <persist-id> (RFC 6241 §8.4.5.1 strict check!)
        if let Some(ref req_pid) = persist_id {
            let prev_len = guard.snapshot.persisted.notifications.len();
            match &guard.snapshot.persisted.pending_commit {
                PendingCommitState::Idle => {
                    return Err(NetconfError::invalid_value(
                        "Confirming commit does not match any pending confirmed commit",
                    ));
                }
                PendingCommitState::Pending {
                    persist_id: active_pid,
                    owner_user,
                    ..
                } => {
                    if active_pid.as_deref() != Some(req_pid.as_str()) {
                        return Err(NetconfError::invalid_value(
                            "Confirming commit persist-id does not match pending confirmed commit",
                        ));
                    }
                    if self.strict_persist_owner && owner_user != username {
                        return Err(NetconfError::access_denied(
                            "Confirming commit persist-id belongs to a different principal",
                        ));
                    }
                }
            }

            let mut staged = guard.snapshot.clone();
            if confirmed {
                if let PendingCommitState::Pending {
                    rollback_cells,
                    rollback_du_ext,
                    rollback_cu_objects,
                    rollback_provenance,
                    owner_user,
                    owner_session_id,
                    ..
                } = staged.persisted.pending_commit.clone()
                {
                    let new_pid = persist.or_else(|| Some(req_pid.clone()));
                    let deadline_ms = Utc::now().timestamp_millis() + (timeout_secs as i64 * 1000);
                    staged.persisted.pending_commit = PendingCommitState::Pending {
                        persist_id: new_pid,
                        owner_user,
                        owner_session_id,
                        deadline_ms,
                        rollback_cells,
                        rollback_du_ext,
                        rollback_cu_objects,
                        rollback_provenance,
                    };
                    append_notification(
                        &mut staged.persisted,
                        Utc::now(),
                        NotificationPayload::ConfirmedCommit {
                            confirm_event: "extend".to_string(),
                            username: Some(username.to_string()),
                            session_id: Some(session_id),
                        },
                    );
                }
            } else {
                let now_ms = Utc::now().timestamp_millis();
                check_commit_preconditions(&guard.snapshot, username, &meta, now_ms)?;
                let (changed_targets, resolved_meta) =
                    promote_candidate_to_running(&mut staged, username, session_id, &meta);
                staged.persisted.pending_commit = PendingCommitState::Idle;

                if !changed_targets.is_empty() {
                    append_notification(
                        &mut staged.persisted,
                        Utc::now(),
                        NotificationPayload::ConfigChange {
                            changed_by: ChangedBy::Session {
                                username: username.to_string(),
                                session_id,
                                source_host,
                            },
                            datastore: "running".to_string(),
                            targets: changed_targets,
                            writer_origin: resolved_meta.writer_origin,
                            tx_id: resolved_meta.tx_id,
                            traceparent: resolved_meta.traceparent,
                        },
                    );
                }
                append_notification(
                    &mut staged.persisted,
                    Utc::now(),
                    NotificationPayload::ConfirmedCommit {
                        confirm_event: "complete".to_string(),
                        username: Some(username.to_string()),
                        session_id: Some(session_id),
                    },
                );
            }

            self.commit_staged(&mut guard, staged, prev_len)
                .map_err(|e| NetconfError::operation_failed(e.to_string()))?;
            return Ok(());
        }

        let now_ms = Utc::now().timestamp_millis();
        check_commit_preconditions(&guard.snapshot, username, &meta, now_ms)?;

        let sb = self.southbound.read().await.clone();
        let sb_changes = diff_southbound_changes(
            &guard.snapshot.persisted.running_cells,
            &guard.snapshot.persisted.running_du_ext,
            &guard.snapshot.persisted.running_cu_objects,
            &guard.snapshot.candidate_cells,
            &guard.snapshot.candidate_du_ext,
            &guard.snapshot.candidate_cu_objects,
        );

        // Case 2: Starting a new confirmed commit (<commit><confirmed/>...</commit>)
        if confirmed {
            let prev_len = guard.snapshot.persisted.notifications.len();
            let mut staged = guard.snapshot.clone();
            let (rollback_cells, rollback_du_ext, rollback_cu_objects, rollback_provenance) =
                match &staged.persisted.pending_commit {
                    PendingCommitState::Idle => (
                        staged.persisted.running_cells.clone(),
                        staged.persisted.running_du_ext.clone(),
                        staged.persisted.running_cu_objects.clone(),
                        staged.persisted.running_provenance.clone(),
                    ),
                    PendingCommitState::Pending {
                        rollback_cells,
                        rollback_du_ext,
                        rollback_cu_objects,
                        rollback_provenance,
                        ..
                    } => (
                        rollback_cells.clone(),
                        rollback_du_ext.clone(),
                        rollback_cu_objects.clone(),
                        rollback_provenance.clone(),
                    ),
                };
            let (changed_targets, resolved_meta) =
                promote_candidate_to_running(&mut staged, username, session_id, &meta);
            let sb_req = build_southbound_request_from_items(
                sb_changes,
                staged.persisted.commit_seq + 1,
                username,
                session_id,
                &resolved_meta,
            );
            if !changed_targets.is_empty() {
                if let Err(reason) = sb.validate(&sb_req).await {
                    sb.abort(&sb_req.tx_id, &reason).await;
                    return Err(NetconfError::operation_failed(reason));
                }
            }
            let deadline_ms = Utc::now().timestamp_millis() + (timeout_secs as i64 * 1000);
            staged.persisted.pending_commit = PendingCommitState::Pending {
                persist_id: persist,
                owner_user: username.to_string(),
                owner_session_id: session_id,
                deadline_ms,
                rollback_cells,
                rollback_du_ext,
                rollback_cu_objects,
                rollback_provenance,
            };

            if !changed_targets.is_empty() {
                append_notification(
                    &mut staged.persisted,
                    Utc::now(),
                    NotificationPayload::ConfigChange {
                        changed_by: ChangedBy::Session {
                            username: username.to_string(),
                            session_id,
                            source_host,
                        },
                        datastore: "running".to_string(),
                        targets: changed_targets.clone(),
                        writer_origin: resolved_meta.writer_origin,
                        tx_id: resolved_meta.tx_id,
                        traceparent: resolved_meta.traceparent,
                    },
                );
            }

            append_notification(
                &mut staged.persisted,
                Utc::now(),
                NotificationPayload::ConfirmedCommit {
                    confirm_event: "start".to_string(),
                    username: Some(username.to_string()),
                    session_id: Some(session_id),
                },
            );

            if let Err(e) = self.commit_staged(&mut guard, staged, prev_len) {
                if !changed_targets.is_empty() {
                    sb.abort(&sb_req.tx_id, &e.to_string()).await;
                }
                return Err(NetconfError::operation_failed(e.to_string()));
            }
            if !changed_targets.is_empty() {
                match sb.apply(&sb_req).await {
                    Ok(entries) => {
                        for entry in entries {
                            guard.operational_overrides.insert(
                                crate::southbound::op_state_key(entry.kind, &entry.id),
                                entry,
                            );
                        }
                    }
                    Err(err_msg) => {
                        let degraded = crate::southbound::build_degraded_operational_entries(
                            &sb_req.changes,
                            &err_msg,
                        );
                        guard.operational_overrides.extend(degraded);
                    }
                }
            }
            return Ok(());
        }

        // Case 3: Plain <commit/> (completes non-persistent confirmed commit if same session, or commits candidate)
        let prev_len = guard.snapshot.persisted.notifications.len();
        let mut staged = guard.snapshot.clone();
        let was_pending = matches!(
            &staged.persisted.pending_commit,
            PendingCommitState::Pending { persist_id: None, owner_session_id, .. } if *owner_session_id == session_id
        );
        let (changed_targets, resolved_meta) =
            promote_candidate_to_running(&mut staged, username, session_id, &meta);
        let sb_req = build_southbound_request_from_items(
            sb_changes,
            staged.persisted.commit_seq + 1,
            username,
            session_id,
            &resolved_meta,
        );
        if !changed_targets.is_empty() {
            if let Err(reason) = sb.validate(&sb_req).await {
                sb.abort(&sb_req.tx_id, &reason).await;
                return Err(NetconfError::operation_failed(reason));
            }
        }
        if was_pending {
            staged.persisted.pending_commit = PendingCommitState::Idle;
        }
        if !changed_targets.is_empty() {
            append_notification(
                &mut staged.persisted,
                Utc::now(),
                NotificationPayload::ConfigChange {
                    changed_by: ChangedBy::Session {
                        username: username.to_string(),
                        session_id,
                        source_host,
                    },
                    datastore: "running".to_string(),
                    targets: changed_targets.clone(),
                    writer_origin: resolved_meta.writer_origin,
                    tx_id: resolved_meta.tx_id,
                    traceparent: resolved_meta.traceparent,
                },
            );
        }
        if was_pending {
            append_notification(
                &mut staged.persisted,
                Utc::now(),
                NotificationPayload::ConfirmedCommit {
                    confirm_event: "complete".to_string(),
                    username: Some(username.to_string()),
                    session_id: Some(session_id),
                },
            );
        }
        if let Err(e) = self.commit_staged(&mut guard, staged, prev_len) {
            if !changed_targets.is_empty() {
                sb.abort(&sb_req.tx_id, &e.to_string()).await;
            }
            return Err(NetconfError::operation_failed(e.to_string()));
        }
        if !changed_targets.is_empty() {
            match sb.apply(&sb_req).await {
                Ok(entries) => {
                    for entry in entries {
                        guard.operational_overrides.insert(
                            crate::southbound::op_state_key(entry.kind, &entry.id),
                            entry,
                        );
                    }
                }
                Err(err_msg) => {
                    let degraded = crate::southbound::build_degraded_operational_entries(
                        &sb_req.changes,
                        &err_msg,
                    );
                    guard.operational_overrides.extend(degraded);
                }
            }
        }
        Ok(())
    }

    pub async fn cancel_commit(
        &self,
        persist_id: Option<String>,
        username: &str,
        session_id: u64,
    ) -> Result<(), NetconfError> {
        let mut guard = self.inner.lock().await;
        let prev_len = guard.snapshot.persisted.notifications.len();
        let (rollback_cells, rollback_du_ext, rollback_cu_objects, rollback_provenance) =
            match &guard.snapshot.persisted.pending_commit {
                PendingCommitState::Idle => {
                    return Err(NetconfError::invalid_value("No confirmed commit is pending"));
                }
                PendingCommitState::Pending {
                    persist_id: active_pid,
                    owner_user,
                    owner_session_id,
                    rollback_cells,
                    rollback_du_ext,
                    rollback_cu_objects,
                    rollback_provenance,
                    ..
                } => {
                    match (&persist_id, active_pid) {
                        (Some(req), Some(act)) if req == act => {}
                        (None, None) if *owner_session_id == session_id => {}
                        _ => {
                            return Err(NetconfError::invalid_value(
                                "cancel-commit persist-id does not match pending confirmed commit",
                            ));
                        }
                    }
                    if self.strict_persist_owner && owner_user != username {
                        return Err(NetconfError::access_denied(
                            "cancel-commit persist-id belongs to a different principal",
                        ));
                    }
                    (
                        rollback_cells.clone(),
                        rollback_du_ext.clone(),
                        rollback_cu_objects.clone(),
                        rollback_provenance.clone(),
                    )
                }
            };

        let mut staged = guard.snapshot.clone();
        apply_rollback_snapshot(
            &mut staged,
            rollback_cells,
            rollback_du_ext,
            rollback_cu_objects,
            rollback_provenance,
            "cancel",
            username,
            session_id,
            ChangedBy::Session {
                username: username.to_string(),
                session_id,
                source_host: None,
            },
            WriterOrigin::O1Client,
            false,
        );
        self.commit_staged(&mut guard, staged, prev_len)
            .map_err(|e| NetconfError::operation_failed(e.to_string()))?;
        guard.operational_overrides.clear();
        Ok(())
    }

    pub async fn replay_and_subscribe(
        &self,
        start_time: Option<DateTime<Utc>>,
    ) -> (Vec<NotificationRecord>, broadcast::Receiver<NotificationRecord>) {
        let (replayed, _, rx) = self.replay_and_subscribe_with_watermark(start_time).await;
        (replayed, rx)
    }

    pub async fn replay_and_subscribe_with_watermark(
        &self,
        start_time: Option<DateTime<Utc>>,
    ) -> (Vec<NotificationRecord>, u64, broadcast::Receiver<NotificationRecord>) {
        if start_time.is_some() {
            self.metrics
                .replay_requests_total
                .fetch_add(1, Ordering::Relaxed);
        }
        let guard = self.inner.lock().await;
        let rx = self.notif_tx.subscribe();
        let replayed: Vec<NotificationRecord> = guard
            .snapshot
            .persisted
            .notifications
            .iter()
            .filter(|n| start_time.map(|st| n.event_time >= st).unwrap_or(false))
            .cloned()
            .collect();
        let watermark = replayed
            .last()
            .map(|r| r.seq)
            .unwrap_or_else(|| guard.snapshot.persisted.notifications.last().map(|r| r.seq).unwrap_or(0));
        (replayed, watermark, rx)
    }

    /// Fetch all durable `NotificationRecord`s with `seq > after_seq` in order (used for lag recovery).
    pub async fn notifications_after_seq(&self, after_seq: u64) -> Vec<NotificationRecord> {
        let guard = self.inner.lock().await;
        guard
            .snapshot
            .persisted
            .notifications
            .iter()
            .filter(|r| r.seq > after_seq)
            .cloned()
            .collect()
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn compute_entry_hash(
    seq: u64,
    prev_hash: &str,
    event_time: &DateTime<Utc>,
    payload: &NotificationPayload,
) -> String {
    let payload_json = serde_json::to_string(payload).unwrap_or_default();
    let ts = event_time.to_rfc3339_opts(SecondsFormat::Nanos, true);
    let mut hasher = Sha256::new();
    hasher.update(seq.to_le_bytes());
    hasher.update(b"|");
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(ts.as_bytes());
    hasher.update(b"|");
    hasher.update(payload_json.as_bytes());
    bytes_to_hex(&hasher.finalize())
}

fn append_notification(
    persisted: &mut PersistedStore,
    event_time: DateTime<Utc>,
    payload: NotificationPayload,
) -> NotificationRecord {
    let seq = persisted.notifications.len() as u64 + 1;
    let prev_hash = persisted
        .notifications
        .last()
        .map(|r| r.entry_hash.clone())
        .unwrap_or_else(|| GENESIS_HASH.to_string());
    let entry_hash = compute_entry_hash(seq, &prev_hash, &event_time, &payload);
    let rec = NotificationRecord {
        seq,
        prev_hash,
        entry_hash,
        event_time,
        payload,
    };
    persisted.notifications.push(rec.clone());
    rec
}

fn backfill_hash_chain(records: &mut [NotificationRecord]) {
    let mut prev = GENESIS_HASH.to_string();
    for (idx, rec) in records.iter_mut().enumerate() {
        let seq = (idx as u64) + 1;
        rec.seq = seq;
        rec.prev_hash = prev.clone();
        rec.entry_hash = compute_entry_hash(seq, &prev, &rec.event_time, &rec.payload);
        prev = rec.entry_hash.clone();
    }
}

pub fn verify_notifications_chain(records: &[NotificationRecord]) -> AuditChainReport {
    let mut expected_prev = GENESIS_HASH.to_string();
    for (idx, rec) in records.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if rec.seq != expected_seq {
            return AuditChainReport {
                valid: false,
                entries: records.len(),
                head_hash: expected_prev,
                tampered_seq: Some(expected_seq),
                reason: Some(format!(
                    "Sequence mismatch at index {idx}: expected seq {expected_seq}, found {}",
                    rec.seq
                )),
            };
        }
        if rec.prev_hash != expected_prev {
            return AuditChainReport {
                valid: false,
                entries: records.len(),
                head_hash: expected_prev,
                tampered_seq: Some(rec.seq),
                reason: Some(format!(
                    "Previous hash link broken at seq {}",
                    rec.seq
                )),
            };
        }
        let expected_hash = compute_entry_hash(
            rec.seq,
            &rec.prev_hash,
            &rec.event_time,
            &rec.payload,
        );
        if rec.entry_hash != expected_hash {
            return AuditChainReport {
                valid: false,
                entries: records.len(),
                head_hash: expected_prev,
                tampered_seq: Some(rec.seq),
                reason: Some(format!("SHA-256 digest mismatch at seq {}", rec.seq)),
            };
        }
        expected_prev = rec.entry_hash.clone();
    }
    AuditChainReport {
        valid: true,
        entries: records.len(),
        head_hash: expected_prev,
        tampered_seq: None,
        reason: None,
    }
}

fn cross_check_redb(
    db: &Database,
    records: &[NotificationRecord],
    json_report: AuditChainReport,
) -> AuditChainReport {
    let Ok(read_txn) = db.begin_read() else {
        return AuditChainReport {
            valid: false,
            entries: records.len(),
            head_hash: json_report.head_hash,
            tampered_seq: Some(1),
            reason: Some("Failed to open redb read transaction".to_string()),
        };
    };
    let Ok(table) = read_txn.open_table(AUDIT_WAL_TABLE) else {
        return AuditChainReport {
            valid: false,
            entries: records.len(),
            head_hash: json_report.head_hash,
            tampered_seq: Some(1),
            reason: Some("Missing audit_wal table in redb".to_string()),
        };
    };
    for rec in records {
        match table.get(rec.seq) {
            Ok(Some(val)) => {
                if let Ok(wal_rec) = serde_json::from_str::<NotificationRecord>(val.value()) {
                    if wal_rec.entry_hash != rec.entry_hash {
                        return AuditChainReport {
                            valid: false,
                            entries: records.len(),
                            head_hash: json_report.head_hash,
                            tampered_seq: Some(rec.seq),
                            reason: Some(format!(
                                "redb WAL entry_hash mismatch at seq {}",
                                rec.seq
                            )),
                        };
                    }
                } else {
                    return AuditChainReport {
                        valid: false,
                        entries: records.len(),
                        head_hash: json_report.head_hash,
                        tampered_seq: Some(rec.seq),
                        reason: Some(format!("Corrupt JSON in redb WAL at seq {}", rec.seq)),
                    };
                }
            }
            _ => {
                return AuditChainReport {
                    valid: false,
                    entries: records.len(),
                    head_hash: json_report.head_hash,
                    tampered_seq: Some(rec.seq),
                    reason: Some(format!("Missing seq {} in redb WAL", rec.seq)),
                };
            }
        }
    }
    json_report
}

/// Offline / CLI verification helper reading `state_path` (and sidecar `.redb` if unlocked).
pub fn verify_audit_chain_file(state_path: &Path) -> Result<AuditChainReport> {
    if !state_path.exists() {
        return Ok(AuditChainReport {
            valid: true,
            entries: 0,
            head_hash: GENESIS_HASH.to_string(),
            tampered_seq: None,
            reason: None,
        });
    }
    let raw = fs::read_to_string(state_path)?;
    let persisted: PersistedStore = serde_json::from_str(&raw)?;
    let report = verify_notifications_chain(&persisted.notifications);
    if !report.valid {
        return Ok(report);
    }
    let wal_path = state_path.with_extension("redb");
    if wal_path.exists() {
        if let Ok(db) = Database::open(&wal_path) {
            return Ok(cross_check_redb(&db, &persisted.notifications, report));
        }
    }
    Ok(report)
}

fn object_target_path(kind: ManagedFunctionKind, id: &str) -> String {
    format!("{}/{}[id='{id}']", kind.module_prefix(), kind.xml_tag())
}

fn leaf_target_path(kind: ManagedFunctionKind, id: &str, attr: &str) -> String {
    format!(
        "{}/{}[id='{id}']/attributes/{attr}",
        kind.module_prefix(),
        kind.xml_tag()
    )
}

fn cu_object_key(kind: ManagedFunctionKind, id: &str) -> String {
    format!("{}:{id}", kind.xml_tag())
}

fn leaf_prov_key(kind: ManagedFunctionKind, id: &str, attr: &str) -> String {
    if kind == ManagedFunctionKind::NRCellDU && attr == "administrativeState" {
        id.to_string()
    } else {
        format!("{}:{id}:{attr}", kind.xml_tag())
    }
}

fn parse_kind_xml_tag(tag: &str) -> Option<ManagedFunctionKind> {
    match tag {
        "GNBCUCPFunction" => Some(ManagedFunctionKind::GNBCUCPFunction),
        "GNBCUUPFunction" => Some(ManagedFunctionKind::GNBCUUPFunction),
        "NRCellCU" => Some(ManagedFunctionKind::NRCellCU),
        "NRCellDU" => Some(ManagedFunctionKind::NRCellDU),
        "NTNFunction" => Some(ManagedFunctionKind::NTNFunction),
        "ISACFunction" => Some(ManagedFunctionKind::ISACFunction),
        _ => None,
    }
}

fn leaf_target_info_from_prov_key(leaf_key: &str) -> (String, Option<ManagedFunctionKind>, Option<String>) {
    if let Some((tag, rest)) = leaf_key.split_once(':') {
        if let Some((id, attr)) = rest.rsplit_once(':') {
            if let Some(kind) = parse_kind_xml_tag(tag) {
                return (leaf_target_path(kind, id, attr), Some(kind), Some(id.to_string()));
            }
        }
    }
    (
        leaf_target_path(ManagedFunctionKind::NRCellDU, leaf_key, "administrativeState"),
        Some(ManagedFunctionKind::NRCellDU),
        Some(leaf_key.to_string()),
    )
}

fn extract_kind_and_id_from_target(target: &str) -> (Option<ManagedFunctionKind>, Option<String>) {
    let norm = target.trim().replace('"', "'");
    let kinds = [
        ManagedFunctionKind::GNBCUCPFunction,
        ManagedFunctionKind::GNBCUUPFunction,
        ManagedFunctionKind::NRCellCU,
        ManagedFunctionKind::NRCellDU,
        ManagedFunctionKind::NTNFunction,
        ManagedFunctionKind::ISACFunction,
    ];
    for kind in kinds {
        let tag = kind.xml_tag();
        let pred_prefix = format!("{tag}[id='");
        if let Some(pos) = norm.find(&pred_prefix) {
            let after = &norm[pos + pred_prefix.len()..];
            if let Some(end) = after.find('\'') {
                return (Some(kind), Some(after[..end].to_string()));
            }
        }
        let slash_prefix = format!("{tag}/");
        if let Some(pos) = norm.find(&slash_prefix) {
            let after = &norm[pos + slash_prefix.len()..];
            let id = after.split('/').next().unwrap_or("").trim();
            if !id.is_empty() {
                return (Some(kind), Some(id.to_string()));
            }
        }
    }
    if !norm.is_empty() && !norm.contains('/') && !norm.contains('[') {
        return (None, Some(norm));
    }
    (None, None)
}

fn lease_covers_target(
    lease_target: &str,
    edit_target_path: &str,
    edit_kind: Option<ManagedFunctionKind>,
    edit_id: Option<&str>,
) -> bool {
    let lt = lease_target.trim().replace('"', "'");
    let ep = edit_target_path.trim().replace('"', "'");
    if lt == "/" {
        return true;
    }
    if ep == lt || ep.starts_with(&format!("{lt}/")) {
        return true;
    }
    let lt_no_dbl = lt.strip_prefix("//").unwrap_or(&lt);
    if !lt.contains('/') && !lt.contains('[') {
        if let Some(eid) = edit_id {
            if lt == eid {
                return true;
            }
        }
    }
    if let (Some(k), Some(eid)) = (edit_kind, edit_id) {
        let tag = k.xml_tag();
        let pred = format!("{tag}[id='{eid}']");
        let slash = format!("{tag}/{eid}");
        if lt_no_dbl == pred || lt_no_dbl == slash {
            return true;
        }
        if lt_no_dbl.starts_with(&format!("{pred}/")) && ep.contains(&pred) {
            let suffix = &lt_no_dbl[pred.len()..];
            if let Some(pos) = ep.find(&pred) {
                let ep_from_obj = &ep[pos + pred.len()..];
                if ep_from_obj == suffix || ep_from_obj.starts_with(&format!("{suffix}/")) {
                    return true;
                }
            }
        }
    }
    if lt.starts_with('/') && !lt.starts_with("//") {
        let lt_stripped: Vec<&str> = lt
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| s.split(':').next_back().unwrap_or(s))
            .collect();
        let ep_stripped: Vec<&str> = ep
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| s.split(':').next_back().unwrap_or(s))
            .collect();
        if !lt_stripped.is_empty() && ep_stripped.starts_with(&lt_stripped) {
            return true;
        }
    }
    false
}

fn leases_overlap(
    a_target: &str,
    b_target: &str,
    b_kind: Option<ManagedFunctionKind>,
    b_id: Option<&str>,
) -> bool {
    let (a_kind, a_id) = extract_kind_and_id_from_target(a_target);
    lease_covers_target(a_target, b_target, b_kind, b_id)
        || lease_covers_target(b_target, a_target, a_kind, a_id.as_deref())
}

fn extract_if_match_from_xml_attrs(raw_attrs: &[(String, String)]) -> Option<String> {
    raw_attrs
        .iter()
        .find(|(k, _)| {
            let local = k.rsplit(':').next().unwrap_or(k);
            matches!(local, "if-match" | "etag")
        })
        .map(|(_, v)| v.clone())
}

fn edit_targeted_leaves(edit: &ObjectEdit) -> Vec<&'static str> {
    let mut leaves = Vec::new();
    if edit.administrative_state.is_some() {
        leaves.push("administrativeState");
    }
    if edit.rrm_policy_id.is_some() {
        leaves.push("rrmPolicyId");
    }
    if edit.orbit_type.is_some() {
        leaves.push("orbitType");
    }
    if edit.altitude_km.is_some() {
        leaves.push("altitudeKm");
    }
    if edit.min_elevation_deg.is_some() {
        leaves.push("minElevationDeg");
    }
    if edit.beam_footprint_mode.is_some() {
        leaves.push("beamFootprintMode");
    }
    if edit.sensing_mode.is_some() {
        leaves.push("sensingMode");
    }
    if edit.bandwidth_mhz.is_some() {
        leaves.push("bandwidthMhz");
    }
    if edit.carrier_freq_ghz.is_some() {
        leaves.push("carrierFreqGhz");
    }
    if edit.sensing_prb_budget_pct.is_some() {
        leaves.push("sensingPrbBudgetPct");
    }
    leaves
}

fn check_edits_lease_conflict(
    leases: &LeaseTable,
    edits: &[ObjectEdit],
    writer_principal: &str,
    writer_origin: WriterOrigin,
    writer_priority: u8,
    now_ms: i64,
) -> Result<(), NetconfError> {
    for edit in edits {
        for leaf in edit_targeted_leaves(edit) {
            let path = leaf_target_path(edit.kind, &edit.id, leaf);
            leases.check_lease_conflict(
                &path,
                Some(edit.kind),
                Some(&edit.id),
                writer_principal,
                writer_origin,
                writer_priority,
                now_ms,
            )?;
        }
    }
    Ok(())
}

fn check_edits_if_match(
    running_provenance: &BTreeMap<String, LeafProvenance>,
    edits: &[ObjectEdit],
    meta: &WriteMeta,
) -> Result<(), NetconfError> {
    for edit in edits {
        for leaf in edit_targeted_leaves(edit) {
            let expected = edit
                .leaf_if_match
                .get(leaf)
                .or(edit.if_match.as_ref())
                .or(meta.if_match.as_ref());
            if let Some(exp) = expected {
                let key = leaf_prov_key(edit.kind, &edit.id, leaf);
                let actual = running_provenance.get(&key).and_then(|p| p.tx_id.as_deref());
                if actual != Some(exp.as_str()) {
                    return Err(NetconfError::txid_mismatch(format!(
                        "If-Match tx-id mismatch on {}: expected '{}', actual '{}'",
                        leaf_target_path(edit.kind, &edit.id, leaf),
                        exp,
                        actual.unwrap_or("<none>")
                    )));
                }
            }
        }
    }
    Ok(())
}

fn record_candidate_preconditions(
    snap: &mut DatastoreSnapshot,
    edits: &[ObjectEdit],
    meta: &WriteMeta,
) {
    for edit in edits {
        for leaf in edit_targeted_leaves(edit) {
            let key = leaf_prov_key(edit.kind, &edit.id, leaf);
            let expected = edit
                .leaf_if_match
                .get(leaf)
                .or(edit.if_match.as_ref())
                .or(meta.if_match.as_ref());
            if let Some(exp) = expected {
                snap.candidate_if_match.insert(key.clone(), exp.clone());
            } else {
                snap.candidate_if_match.remove(&key);
            }
            if let Some(prio) = meta.priority {
                snap.candidate_priority.insert(key, prio);
            } else {
                snap.candidate_priority.remove(&key);
            }
        }
    }
}

fn check_commit_preconditions(
    snap: &DatastoreSnapshot,
    username: &str,
    commit_meta: &WriteMeta,
    now_ms: i64,
) -> Result<(), NetconfError> {
    let changed_leaves = diff_changed_leaves(
        &snap.persisted.running_cells,
        &snap.persisted.running_du_ext,
        &snap.persisted.running_cu_objects,
        &snap.candidate_cells,
        &snap.candidate_du_ext,
        &snap.candidate_cu_objects,
    );

    let mut leaf_keys: std::collections::BTreeSet<String> =
        changed_leaves.into_iter().map(|(k, _)| k).collect();
    for k in &snap.candidate_dirty {
        leaf_keys.insert(k.clone());
    }
    for k in snap.candidate_if_match.keys() {
        if !k.starts_with("generic:") {
            leaf_keys.insert(k.clone());
        }
    }

    for leaf_key in &leaf_keys {
        let (target_path, kind, id) = leaf_target_info_from_prov_key(leaf_key);
        let cand_prov = snap.candidate_provenance.get(leaf_key);
        let eff_origin = if commit_meta.writer_origin != WriterOrigin::O1Client {
            commit_meta.writer_origin
        } else {
            cand_prov
                .map(|p| p.writer_origin)
                .unwrap_or(WriterOrigin::O1Client)
        };
        let eff_priority = commit_meta
            .priority
            .or_else(|| snap.candidate_priority.get(leaf_key).copied())
            .unwrap_or(0);
        snap.persisted.leases.check_lease_conflict(
            &target_path,
            kind,
            id.as_deref(),
            username,
            eff_origin,
            eff_priority,
            now_ms,
        )?;

        let expected = commit_meta
            .if_match
            .as_ref()
            .or_else(|| snap.candidate_if_match.get(leaf_key));
        if let Some(exp) = expected {
            let actual = snap
                .persisted
                .running_provenance
                .get(leaf_key)
                .and_then(|p| p.tx_id.as_deref());
            if actual != Some(exp.as_str()) {
                return Err(NetconfError::txid_mismatch(format!(
                    "If-Match tx-id mismatch on {target_path}: expected '{exp}', actual '{}'",
                    actual.unwrap_or("<none>")
                )));
            }
        }
    }

    let mut generic_changed = false;
    for (gkey, cand_rec) in &snap.candidate_generic_modules {
        let run_rec = snap.persisted.generic_modules.get(gkey);
        let changed = run_rec != Some(cand_rec);
        let cand_key = format!("generic:{gkey}");
        if changed || snap.candidate_if_match.contains_key(&cand_key) {
            generic_changed = true;
            let path = format!("/{}", cand_rec.root_tag);
            let eff_origin = if commit_meta.writer_origin != WriterOrigin::O1Client {
                commit_meta.writer_origin
            } else {
                cand_rec.provenance.writer_origin
            };
            snap.persisted.leases.check_lease_conflict(
                &path,
                None,
                None,
                username,
                eff_origin,
                commit_meta.priority.unwrap_or(0),
                now_ms,
            )?;
            let expected = commit_meta
                .if_match
                .as_ref()
                .or_else(|| snap.candidate_if_match.get(&cand_key));
            if let Some(exp) = expected {
                let actual = run_rec.and_then(|r| r.provenance.tx_id.as_deref());
                if actual != Some(exp.as_str()) {
                    return Err(NetconfError::txid_mismatch(format!(
                        "If-Match tx-id mismatch on {path}: expected '{exp}', actual '{}'",
                        actual.unwrap_or("<none>")
                    )));
                }
            }
        }
    }

    if leaf_keys.is_empty() && !generic_changed {
        if let Some(ref exp) = commit_meta.if_match {
            let any_match = snap
                .persisted
                .running_provenance
                .values()
                .any(|p| p.tx_id.as_deref() == Some(exp.as_str()))
                || snap
                    .persisted
                    .generic_modules
                    .values()
                    .any(|r| r.provenance.tx_id.as_deref() == Some(exp.as_str()));
            if !any_match {
                return Err(NetconfError::txid_mismatch(format!(
                    "If-Match tx-id mismatch on commit: expected '{exp}', no matching running tx-id found"
                )));
            }
        }
    }

    Ok(())
}

fn has_any_edit_leaf(edit: &ObjectEdit) -> bool {
    edit.administrative_state.is_some()
        || edit.rrm_policy_id.is_some()
        || edit.orbit_type.is_some()
        || edit.altitude_km.is_some()
        || edit.min_elevation_deg.is_some()
        || edit.beam_footprint_mode.is_some()
        || edit.sensing_mode.is_some()
        || edit.bandwidth_mhz.is_some()
        || edit.carrier_freq_ghz.is_some()
        || edit.sensing_prb_budget_pct.is_some()
}

fn validate_object_edit(edit: &ObjectEdit) -> Result<(), NetconfError> {
    if edit.id.trim().is_empty() {
        return Err(NetconfError::invalid_value("Missing managed function id"));
    }
    if !has_any_edit_leaf(edit) {
        return Err(NetconfError::invalid_value(
            "Missing configuration attributes in edit-config",
        ));
    }
    if let Some(ref admin_state) = edit.administrative_state {
        if !matches!(admin_state.as_str(), "LOCKED" | "UNLOCKED" | "SHUTTINGDOWN") {
            return Err(NetconfError::invalid_value(format!(
                "Invalid administrativeState: {admin_state}"
            )));
        }
    }
    if let Some(ref policy_id) = edit.rrm_policy_id {
        if policy_id.trim().is_empty() {
            return Err(NetconfError::invalid_value("rrmPolicyId must not be empty"));
        }
    }
    if let Some(ref orbit) = edit.orbit_type {
        if !matches!(orbit.as_str(), "LEO" | "MEO" | "GEO") {
            return Err(NetconfError::invalid_value(format!(
                "Invalid orbitType: {orbit}"
            )));
        }
    }
    if let Some(ref fp) = edit.beam_footprint_mode {
        if !matches!(fp.as_str(), "EARTH_FIXED" | "QUASI_EARTH_FIXED" | "MOVING") {
            return Err(NetconfError::invalid_value(format!(
                "Invalid beamFootprintMode: {fp}"
            )));
        }
    }
    if let Some(ref sm) = edit.sensing_mode {
        if !matches!(sm.as_str(), "DISABLED" | "MONOSTATIC" | "BISTATIC") {
            return Err(NetconfError::invalid_value(format!(
                "Invalid sensingMode: {sm}"
            )));
        }
    }
    if let Some(pct) = edit.sensing_prb_budget_pct {
        if pct > 100 {
            return Err(NetconfError::invalid_value(format!(
                "Invalid sensingPrbBudgetPct: {pct} (must be 0..=100)"
            )));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_rollback_snapshot(
    staged: &mut DatastoreSnapshot,
    rollback_cells: BTreeMap<String, String>,
    rollback_du_ext: BTreeMap<String, ManagedAttributes>,
    rollback_cu_objects: BTreeMap<String, CuObjectRecord>,
    rollback_provenance: BTreeMap<String, LeafProvenance>,
    confirm_event: &str,
    owner_user: &str,
    owner_session_id: u64,
    changed_by: ChangedBy,
    writer_origin: WriterOrigin,
    record_server_provenance: bool,
) {
    let changed_leaves = diff_changed_leaves(
        &staged.persisted.running_cells,
        &staged.persisted.running_du_ext,
        &staged.persisted.running_cu_objects,
        &rollback_cells,
        &rollback_du_ext,
        &rollback_cu_objects,
    );
    let now = Utc::now();
    staged.persisted.running_cells = rollback_cells.clone();
    staged.persisted.running_du_ext = rollback_du_ext.clone();
    staged.persisted.running_cu_objects = rollback_cu_objects.clone();
    staged.persisted.running_provenance = rollback_provenance;
    if record_server_provenance {
        for (prov_key, _) in &changed_leaves {
            staged
                .persisted
                .running_provenance
                .entry(prov_key.clone())
                .or_insert_with(|| LeafProvenance {
                    owner_principal: "server".to_string(),
                    owner_session_id: 0,
                    writer_origin,
                    tx_id: None,
                    traceparent: None,
                    updated_at: now,
                });
        }
    }
    staged.candidate_cells = rollback_cells;
    staged.candidate_du_ext = rollback_du_ext;
    staged.candidate_cu_objects = rollback_cu_objects;
    staged.candidate_provenance = staged.persisted.running_provenance.clone();
    staged.candidate_dirty.clear();
    staged.candidate_if_match.clear();
    staged.candidate_priority.clear();
    staged.persisted.pending_commit = PendingCommitState::Idle;

    append_notification(
        &mut staged.persisted,
        now,
        NotificationPayload::ConfirmedCommit {
            confirm_event: confirm_event.to_string(),
            username: Some(owner_user.to_string()),
            session_id: Some(owner_session_id),
        },
    );
    if !changed_leaves.is_empty() {
        let changed_targets: Vec<String> = changed_leaves.into_iter().map(|(_, p)| p).collect();
        append_notification(
            &mut staged.persisted,
            now,
            NotificationPayload::ConfigChange {
                changed_by,
                datastore: "running".to_string(),
                targets: changed_targets,
                writer_origin,
                tx_id: None,
                traceparent: None,
            },
        );
    }
}

fn apply_ext_fields_candidate(
    kind: ManagedFunctionKind,
    id: &str,
    attrs: &mut ManagedAttributes,
    edit: &ObjectEdit,
    prov: &LeafProvenance,
    cand_prov: &mut BTreeMap<String, LeafProvenance>,
    cand_dirty: &mut std::collections::BTreeSet<String>,
) {
    macro_rules! set_opt {
        ($field:ident, $leaf:expr) => {
            if let Some(ref v) = edit.$field {
                attrs.$field = Some(v.clone());
                let k = leaf_prov_key(kind, id, $leaf);
                cand_prov.insert(k.clone(), prov.clone());
                cand_dirty.insert(k);
            }
        };
    }
    set_opt!(administrative_state, "administrativeState");
    set_opt!(rrm_policy_id, "rrmPolicyId");
    set_opt!(orbit_type, "orbitType");
    set_opt!(altitude_km, "altitudeKm");
    set_opt!(min_elevation_deg, "minElevationDeg");
    set_opt!(beam_footprint_mode, "beamFootprintMode");
    set_opt!(sensing_mode, "sensingMode");
    set_opt!(bandwidth_mhz, "bandwidthMhz");
    set_opt!(carrier_freq_ghz, "carrierFreqGhz");
    set_opt!(sensing_prb_budget_pct, "sensingPrbBudgetPct");
}

fn apply_ext_fields_running(
    kind: ManagedFunctionKind,
    id: &str,
    run_attrs: &mut ManagedAttributes,
    cand_attrs: &mut ManagedAttributes,
    edit: &ObjectEdit,
    prov: &LeafProvenance,
    run_prov: &mut BTreeMap<String, LeafProvenance>,
    cand_prov: &mut BTreeMap<String, LeafProvenance>,
    cand_dirty: &mut std::collections::BTreeSet<String>,
    changed_targets: &mut Vec<String>,
) {
    macro_rules! set_run {
        ($field:ident, $leaf:expr) => {
            if let Some(ref v) = edit.$field {
                if run_attrs.$field.as_ref() != Some(v) {
                    changed_targets.push(leaf_target_path(kind, id, $leaf));
                }
                run_attrs.$field = Some(v.clone());
                cand_attrs.$field = Some(v.clone());
                let k = leaf_prov_key(kind, id, $leaf);
                run_prov.insert(k.clone(), prov.clone());
                cand_prov.insert(k.clone(), prov.clone());
                cand_dirty.remove(&k);
            }
        };
    }
    set_run!(administrative_state, "administrativeState");
    set_run!(rrm_policy_id, "rrmPolicyId");
    set_run!(orbit_type, "orbitType");
    set_run!(altitude_km, "altitudeKm");
    set_run!(min_elevation_deg, "minElevationDeg");
    set_run!(beam_footprint_mode, "beamFootprintMode");
    set_run!(sensing_mode, "sensingMode");
    set_run!(bandwidth_mhz, "bandwidthMhz");
    set_run!(carrier_freq_ghz, "carrierFreqGhz");
    set_run!(sensing_prb_budget_pct, "sensingPrbBudgetPct");
}

fn apply_edits_to_candidate(
    snap: &mut DatastoreSnapshot,
    edits: &[ObjectEdit],
    prov: &LeafProvenance,
) {
    for edit in edits {
        match edit.kind {
            ManagedFunctionKind::NRCellDU => {
                if let Some(ref st) = edit.administrative_state {
                    snap.candidate_cells.insert(edit.id.clone(), st.clone());
                    let k = leaf_prov_key(edit.kind, &edit.id, "administrativeState");
                    snap.candidate_provenance.insert(k.clone(), prov.clone());
                    snap.candidate_dirty.insert(k);
                }
                if edit.rrm_policy_id.is_some() {
                    let ext = snap.candidate_du_ext.entry(edit.id.clone()).or_default();
                    let mut du_only = edit.clone();
                    du_only.administrative_state = None;
                    apply_ext_fields_candidate(
                        edit.kind,
                        &edit.id,
                        ext,
                        &du_only,
                        prov,
                        &mut snap.candidate_provenance,
                        &mut snap.candidate_dirty,
                    );
                }
            }
            kind => {
                let obj_key = cu_object_key(kind, &edit.id);
                let rec = snap
                    .candidate_cu_objects
                    .entry(obj_key)
                    .or_insert_with(|| CuObjectRecord {
                        kind,
                        id: edit.id.clone(),
                        attrs: ManagedAttributes::default(),
                    });
                apply_ext_fields_candidate(
                    kind,
                    &edit.id,
                    &mut rec.attrs,
                    edit,
                    prov,
                    &mut snap.candidate_provenance,
                    &mut snap.candidate_dirty,
                );
            }
        }
    }
}

fn apply_edits_to_running(
    snap: &mut DatastoreSnapshot,
    edits: &[ObjectEdit],
    prov: &LeafProvenance,
) -> Vec<String> {
    let mut changed_targets = Vec::new();
    for edit in edits {
        match edit.kind {
            ManagedFunctionKind::NRCellDU => {
                if let Some(ref st) = edit.administrative_state {
                    let prev = snap.persisted.running_cells.get(&edit.id).cloned();
                    snap.persisted.running_cells.insert(edit.id.clone(), st.clone());
                    snap.candidate_cells.insert(edit.id.clone(), st.clone());
                    let k = leaf_prov_key(edit.kind, &edit.id, "administrativeState");
                    snap.persisted.running_provenance.insert(k.clone(), prov.clone());
                    snap.candidate_provenance.insert(k.clone(), prov.clone());
                    snap.candidate_dirty.remove(&k);
                    if prev.as_deref() != Some(st.as_str()) {
                        changed_targets.push(leaf_target_path(edit.kind, &edit.id, "administrativeState"));
                    }
                }
                if edit.rrm_policy_id.is_some() {
                    let run_ext = snap.persisted.running_du_ext.entry(edit.id.clone()).or_default();
                    let cand_ext = snap.candidate_du_ext.entry(edit.id.clone()).or_default();
                    let mut du_only = edit.clone();
                    du_only.administrative_state = None;
                    apply_ext_fields_running(
                        edit.kind,
                        &edit.id,
                        run_ext,
                        cand_ext,
                        &du_only,
                        prov,
                        &mut snap.persisted.running_provenance,
                        &mut snap.candidate_provenance,
                        &mut snap.candidate_dirty,
                        &mut changed_targets,
                    );
                }
            }
            kind => {
                let obj_key = cu_object_key(kind, &edit.id);
                let run_rec = snap
                    .persisted
                    .running_cu_objects
                    .entry(obj_key.clone())
                    .or_insert_with(|| CuObjectRecord {
                        kind,
                        id: edit.id.clone(),
                        attrs: ManagedAttributes::default(),
                    });
                let cand_rec = snap
                    .candidate_cu_objects
                    .entry(obj_key)
                    .or_insert_with(|| CuObjectRecord {
                        kind,
                        id: edit.id.clone(),
                        attrs: ManagedAttributes::default(),
                    });
                apply_ext_fields_running(
                    kind,
                    &edit.id,
                    &mut run_rec.attrs,
                    &mut cand_rec.attrs,
                    edit,
                    prov,
                    &mut snap.persisted.running_provenance,
                    &mut snap.candidate_provenance,
                    &mut snap.candidate_dirty,
                    &mut changed_targets,
                );
            }
        }
    }
    changed_targets
}

fn push_attr_leaves(
    out: &mut BTreeMap<String, (String, Option<String>)>,
    kind: ManagedFunctionKind,
    id: &str,
    attrs: &ManagedAttributes,
) {
    macro_rules! push_str_leaf {
        ($field:ident, $leaf:expr) => {
            if let Some(ref v) = attrs.$field {
                out.insert(
                    leaf_prov_key(kind, id, $leaf),
                    (leaf_target_path(kind, id, $leaf), Some(v.to_string())),
                );
            }
        };
    }
    push_str_leaf!(administrative_state, "administrativeState");
    push_str_leaf!(rrm_policy_id, "rrmPolicyId");
    push_str_leaf!(orbit_type, "orbitType");
    push_str_leaf!(altitude_km, "altitudeKm");
    push_str_leaf!(min_elevation_deg, "minElevationDeg");
    push_str_leaf!(beam_footprint_mode, "beamFootprintMode");
    push_str_leaf!(sensing_mode, "sensingMode");
    push_str_leaf!(bandwidth_mhz, "bandwidthMhz");
    push_str_leaf!(carrier_freq_ghz, "carrierFreqGhz");
    push_str_leaf!(sensing_prb_budget_pct, "sensingPrbBudgetPct");
}

fn collect_leaf_snapshot(
    du_cells: &BTreeMap<String, String>,
    du_ext: &BTreeMap<String, ManagedAttributes>,
    cu_objects: &BTreeMap<String, CuObjectRecord>,
) -> BTreeMap<String, (String, Option<String>)> {
    let mut out = BTreeMap::new();
    for (id, val) in du_cells {
        out.insert(
            leaf_prov_key(ManagedFunctionKind::NRCellDU, id, "administrativeState"),
            (
                leaf_target_path(ManagedFunctionKind::NRCellDU, id, "administrativeState"),
                Some(val.clone()),
            ),
        );
    }
    for (id, ext) in du_ext {
        push_attr_leaves(&mut out, ManagedFunctionKind::NRCellDU, id, ext);
    }
    for rec in cu_objects.values() {
        push_attr_leaves(&mut out, rec.kind, &rec.id, &rec.attrs);
    }
    out
}

fn diff_changed_leaves(
    before_du: &BTreeMap<String, String>,
    before_du_ext: &BTreeMap<String, ManagedAttributes>,
    before_cu: &BTreeMap<String, CuObjectRecord>,
    after_du: &BTreeMap<String, String>,
    after_du_ext: &BTreeMap<String, ManagedAttributes>,
    after_cu: &BTreeMap<String, CuObjectRecord>,
) -> Vec<(String, String)> {
    let b = collect_leaf_snapshot(before_du, before_du_ext, before_cu);
    let a = collect_leaf_snapshot(after_du, after_du_ext, after_cu);
    let mut keys: std::collections::BTreeSet<&str> = b.keys().map(|s| s.as_str()).collect();
    keys.extend(a.keys().map(|s| s.as_str()));

    let mut changed = Vec::new();
    for k in keys {
        let bv = b.get(k).and_then(|(_, v)| v.as_deref());
        let av = a.get(k).and_then(|(_, v)| v.as_deref());
        if bv != av {
            let path = a
                .get(k)
                .or_else(|| b.get(k))
                .map(|(p, _)| p.clone())
                .unwrap_or_default();
            changed.push((k.to_string(), path));
        }
    }
    changed
}

fn promote_candidate_to_running(
    snap: &mut DatastoreSnapshot,
    username: &str,
    session_id: u64,
    commit_meta: &WriteMeta,
) -> (Vec<String>, WriteMeta) {
    let changed_leaves = diff_changed_leaves(
        &snap.persisted.running_cells,
        &snap.persisted.running_du_ext,
        &snap.persisted.running_cu_objects,
        &snap.candidate_cells,
        &snap.candidate_du_ext,
        &snap.candidate_cu_objects,
    );
    let now = Utc::now();
    let mut resolved_tx = commit_meta.tx_id.clone();
    let mut resolved_tp = commit_meta.traceparent.clone();
    let mut resolved_origin = commit_meta.writer_origin;

    let before_snap = collect_leaf_snapshot(
        &snap.persisted.running_cells,
        &snap.persisted.running_du_ext,
        &snap.persisted.running_cu_objects,
    );
    let after_snap = collect_leaf_snapshot(
        &snap.candidate_cells,
        &snap.candidate_du_ext,
        &snap.candidate_cu_objects,
    );

    let next_commit_seq = snap.persisted.commit_seq + 1;
    for (leaf_key, (_, new_val)) in &after_snap {
        let old_val = before_snap.get(leaf_key).and_then(|(_, v)| v.as_ref());
        let value_changed = old_val != new_val.as_ref();
        let dirty = snap.candidate_dirty.contains(leaf_key);
        if value_changed || dirty {
            let cand_prov = snap.candidate_provenance.get(leaf_key);
            let tx_id = commit_meta
                .tx_id
                .clone()
                .or_else(|| cand_prov.and_then(|p| p.tx_id.clone()))
                .or_else(|| Some(format!("tx-seq-{next_commit_seq}")));
            let traceparent = commit_meta
                .traceparent
                .clone()
                .or_else(|| cand_prov.and_then(|p| p.traceparent.clone()));
            let origin = if commit_meta.writer_origin != WriterOrigin::O1Client {
                commit_meta.writer_origin
            } else {
                cand_prov.map(|p| p.writer_origin).unwrap_or(WriterOrigin::O1Client)
            };
            if resolved_tx.is_none() {
                resolved_tx = tx_id.clone();
            }
            if resolved_tp.is_none() {
                resolved_tp = traceparent.clone();
            }
            if resolved_origin == WriterOrigin::O1Client && origin != WriterOrigin::O1Client {
                resolved_origin = origin;
            }
            let prov = LeafProvenance {
                owner_principal: username.to_string(),
                owner_session_id: session_id,
                writer_origin: origin,
                tx_id,
                traceparent,
                updated_at: now,
            };
            snap
                .persisted
                .running_provenance
                .insert(leaf_key.clone(), prov.clone());
            snap.candidate_provenance.insert(leaf_key.clone(), prov);
        }
    }

    snap.persisted.running_cells = snap.candidate_cells.clone();
    snap.persisted.running_du_ext = snap.candidate_du_ext.clone();
    snap.persisted.running_cu_objects = snap.candidate_cu_objects.clone();
    snap.persisted.generic_modules = snap.candidate_generic_modules.clone();
    snap.candidate_dirty.clear();
    snap.candidate_if_match.clear();
    snap.candidate_priority.clear();
    let changed_targets: Vec<String> = changed_leaves.into_iter().map(|(_, p)| p).collect();
    (
        changed_targets,
        WriteMeta {
            tx_id: resolved_tx,
            traceparent: resolved_tp,
            writer_origin: resolved_origin,
            ..Default::default()
        },
    )
}

pub fn render_cells_xml(cells: &BTreeMap<String, String>) -> String {
    render_datastore_xml_with_provenance(cells, &BTreeMap::new(), &BTreeMap::new(), None)
}

fn format_prov_attrs(
    provenance: Option<&BTreeMap<String, LeafProvenance>>,
    leaf_key: &str,
) -> String {
    provenance
        .and_then(|map| map.get(leaf_key))
        .map(|p| {
            let mut attrs = format!(
                " xmlns:o1p=\"{PROVENANCE_NS}\" o1p:owner=\"{}\" o1p:session-id=\"{}\" o1p:writer-origin=\"{}\" o1p:updated-at=\"{}\"",
                xml_escape(&p.owner_principal),
                p.owner_session_id,
                p.writer_origin.as_str(),
                p.updated_at.to_rfc3339_opts(SecondsFormat::Millis, true),
            );
            if let Some(ref tx) = p.tx_id {
                attrs.push_str(&format!(" o1p:tx-id=\"{}\"", xml_escape(tx)));
            }
            if let Some(ref tp) = p.traceparent {
                attrs.push_str(&format!(" o1p:traceparent=\"{}\"", xml_escape(tp)));
            }
            attrs
        })
        .unwrap_or_default()
}

fn render_managed_attrs_xml(
    kind: ManagedFunctionKind,
    id: &str,
    attrs: &ManagedAttributes,
    provenance: Option<&BTreeMap<String, LeafProvenance>>,
    intended_attr: &str,
) -> String {
    let mut xml = String::new();
    macro_rules! emit_str {
        ($field:ident, $leaf:expr) => {
            if let Some(ref val) = attrs.$field {
                let a = format_prov_attrs(provenance, &leaf_prov_key(kind, id, $leaf));
                xml.push_str(&format!(
                    "<{tag}{intended_attr}{a}>{}</{tag}>",
                    xml_escape(&val.to_string()),
                    tag = $leaf,
                ));
            }
        };
    }
    emit_str!(administrative_state, "administrativeState");
    emit_str!(rrm_policy_id, "rrmPolicyId");
    emit_str!(orbit_type, "orbitType");
    emit_str!(altitude_km, "altitudeKm");
    emit_str!(min_elevation_deg, "minElevationDeg");
    emit_str!(beam_footprint_mode, "beamFootprintMode");
    emit_str!(sensing_mode, "sensingMode");
    emit_str!(bandwidth_mhz, "bandwidthMhz");
    emit_str!(carrier_freq_ghz, "carrierFreqGhz");
    emit_str!(sensing_prb_budget_pct, "sensingPrbBudgetPct");
    xml
}

fn render_generic_modules_xml(
    mods: &BTreeMap<String, GenericXmlRecord>,
    with_provenance: bool,
) -> String {
    let mut out = String::new();
    for rec in mods.values() {
        if with_provenance {
            let mut prov_map = BTreeMap::new();
            prov_map.insert("root".to_string(), rec.provenance.clone());
            let pattrs = format_prov_attrs(Some(&prov_map), "root");
            if let Some(gt) = rec.raw_xml.find('>') {
                if rec.raw_xml[..gt].ends_with('/') {
                    let prefix = &rec.raw_xml[..gt - 1];
                    out.push_str(&format!("{prefix}{pattrs}/>"));
                } else {
                    let prefix = &rec.raw_xml[..gt];
                    let rest = &rec.raw_xml[gt..];
                    out.push_str(&format!("{prefix}{pattrs}{rest}"));
                }
            } else {
                out.push_str(&rec.raw_xml);
            }
        } else {
            out.push_str(&rec.raw_xml);
        }
    }
    out
}

pub fn render_datastore_xml_with_provenance(
    du_cells: &BTreeMap<String, String>,
    du_ext: &BTreeMap<String, ManagedAttributes>,
    cu_objects: &BTreeMap<String, CuObjectRecord>,
    provenance: Option<&BTreeMap<String, LeafProvenance>>,
) -> String {
    render_nmda_xml(du_cells, du_ext, cu_objects, provenance, None, None, false)
}

fn check_edit_nacm(
    nacm: &crate::nacm::NacmEngine,
    identity: &crate::nacm::ClientIdentity,
    edit: &ObjectEdit,
) -> Result<(), NetconfError> {
    let module_name = edit.kind.yang_module_name();
    macro_rules! chk {
        ($field:ident, $leaf:expr) => {
            if edit.$field.is_some() {
                let p = leaf_target_path(edit.kind, &edit.id, $leaf);
                nacm.check_write_path(identity, module_name, &p, crate::nacm::AccessOp::Update)?;
            }
        };
    }
    chk!(administrative_state, "administrativeState");
    chk!(rrm_policy_id, "rrmPolicyId");
    chk!(orbit_type, "orbitType");
    chk!(altitude_km, "altitudeKm");
    chk!(min_elevation_deg, "minElevationDeg");
    chk!(beam_footprint_mode, "beamFootprintMode");
    chk!(sensing_mode, "sensingMode");
    chk!(bandwidth_mhz, "bandwidthMhz");
    chk!(carrier_freq_ghz, "carrierFreqGhz");
    chk!(sensing_prb_budget_pct, "sensingPrbBudgetPct");
    Ok(())
}

fn change_item_from_attrs(
    kind: ManagedFunctionKind,
    id: &str,
    attrs: &ManagedAttributes,
) -> crate::southbound::SouthboundChangeItem {
    crate::southbound::SouthboundChangeItem {
        kind,
        id: id.to_string(),
        target_path: format!("{}/{}[id='{id}']", kind.module_prefix(), kind.xml_tag()),
        administrative_state: attrs.administrative_state.clone(),
        rrm_policy_id: attrs.rrm_policy_id.clone(),
        orbit_type: attrs.orbit_type.clone(),
        altitude_km: attrs.altitude_km,
        min_elevation_deg: attrs.min_elevation_deg,
        beam_footprint_mode: attrs.beam_footprint_mode.clone(),
        sensing_mode: attrs.sensing_mode.clone(),
        bandwidth_mhz: attrs.bandwidth_mhz,
        carrier_freq_ghz: attrs.carrier_freq_ghz,
        sensing_prb_budget_pct: attrs.sensing_prb_budget_pct,
    }
}

fn build_southbound_request(
    persisted: &PersistedStore,
    edits: &[ObjectEdit],
    commit_seq: u64,
    username: &str,
    session_id: u64,
    meta: &WriteMeta,
) -> crate::southbound::SouthboundTxRequest {
    let changes = edits
        .iter()
        .map(|e| match e.kind {
            ManagedFunctionKind::NRCellDU => {
                let mut merged = persisted
                    .running_du_ext
                    .get(&e.id)
                    .cloned()
                    .unwrap_or_default();
                merged.administrative_state = persisted
                    .running_cells
                    .get(&e.id)
                    .cloned()
                    .or_else(|| e.administrative_state.clone());
                change_item_from_attrs(e.kind, &e.id, &merged)
            }
            kind => {
                let merged = persisted
                    .running_cu_objects
                    .get(&cu_object_key(kind, &e.id))
                    .map(|r| r.attrs.clone())
                    .unwrap_or_default();
                change_item_from_attrs(kind, &e.id, &merged)
            }
        })
        .collect();
    build_southbound_request_from_items(changes, commit_seq, username, session_id, meta)
}

fn build_southbound_request_from_items(
    changes: Vec<crate::southbound::SouthboundChangeItem>,
    commit_seq: u64,
    username: &str,
    session_id: u64,
    meta: &WriteMeta,
) -> crate::southbound::SouthboundTxRequest {
    let tx_id = meta
        .tx_id
        .clone()
        .unwrap_or_else(|| format!("sb-seq-{commit_seq}"));
    crate::southbound::SouthboundTxRequest {
        tx_id,
        commit_seq,
        writer_principal: username.to_string(),
        session_id,
        writer_origin: meta.writer_origin.as_str().to_string(),
        changes,
    }
}

fn diff_southbound_changes(
    before_du: &BTreeMap<String, String>,
    before_du_ext: &BTreeMap<String, ManagedAttributes>,
    before_cu: &BTreeMap<String, CuObjectRecord>,
    after_du: &BTreeMap<String, String>,
    after_du_ext: &BTreeMap<String, ManagedAttributes>,
    after_cu: &BTreeMap<String, CuObjectRecord>,
) -> Vec<crate::southbound::SouthboundChangeItem> {
    let mut items = Vec::new();
    for (id, st) in after_du {
        let du_changed = before_du.get(id) != Some(st)
            || before_du_ext.get(id) != after_du_ext.get(id);
        if du_changed {
            let mut merged = after_du_ext.get(id).cloned().unwrap_or_default();
            merged.administrative_state = Some(st.clone());
            items.push(change_item_from_attrs(
                ManagedFunctionKind::NRCellDU,
                id,
                &merged,
            ));
        }
    }
    for (k, rec) in after_cu {
        if before_cu.get(k) != Some(rec) {
            items.push(change_item_from_attrs(rec.kind, &rec.id, &rec.attrs));
        }
    }
    items
}

fn render_nmda_xml(
    du_cells: &BTreeMap<String, String>,
    du_ext: &BTreeMap<String, ManagedAttributes>,
    cu_objects: &BTreeMap<String, CuObjectRecord>,
    provenance: Option<&BTreeMap<String, LeafProvenance>>,
    op_overrides: Option<&BTreeMap<String, crate::southbound::OperationalStateEntry>>,
    config_filter: Option<bool>,
    with_origin: bool,
) -> String {
    let include_config = config_filter != Some(false);
    let include_state = op_overrides.is_some() && config_filter != Some(true);
    let or_ns = if with_origin {
        format!(" xmlns:or=\"{}\"", crate::yang::ORIGIN_NS)
    } else {
        String::new()
    };
    let intended_attr = if with_origin {
        " or:origin=\"or:intended\""
    } else {
        ""
    };

    let mut du_inner = String::new();
    for (id, state) in du_cells {
        let mut attrs_xml = String::new();
        if include_config {
            let admin_attrs = format_prov_attrs(
                provenance,
                &leaf_prov_key(ManagedFunctionKind::NRCellDU, id, "administrativeState"),
            );
            attrs_xml.push_str(&format!(
                "<administrativeState{intended_attr}{admin_attrs}>{}</administrativeState>",
                xml_escape(state)
            ));
            if let Some(ext) = du_ext.get(id) {
                let mut ext_no_admin = ext.clone();
                ext_no_admin.administrative_state = None;
                attrs_xml.push_str(&render_managed_attrs_xml(
                    ManagedFunctionKind::NRCellDU,
                    id,
                    &ext_no_admin,
                    provenance,
                    intended_attr,
                ));
            }
        }

        let mut slice_xml = String::new();
        if include_state {
            let op_entry = op_overrides
                .and_then(|m| {
                    m.get(&crate::southbound::op_state_key(
                        ManagedFunctionKind::NRCellDU,
                        id,
                    ))
                })
                .cloned()
                .unwrap_or_else(|| {
                    crate::southbound::OperationalStateEntry::default_from_admin(
                        ManagedFunctionKind::NRCellDU,
                        id,
                        state,
                    )
                });
            attrs_xml.push_str(&op_entry.render_operational_attrs_xml(with_origin));
            slice_xml = op_entry.render_slice_pm_xml(with_origin);
        }

        du_inner.push_str(&format!(
            "<NRCellDU><id>{}</id><attributes>{attrs_xml}</attributes>{slice_xml}</NRCellDU>",
            xml_escape(id)
        ));
    }

    let mut xml = format!("<managed-element xmlns=\"{DEMO_NS}\"{or_ns}>{du_inner}</managed-element>");

    // Render O-CU, 6G NTN, and 6G ISAC records in their author-namespaced containers
    let default_6g_sb = crate::physics_6g::Physics6gSubscriber::new();
    for target_ns in [OCU_NRM_NS, NTN_6G_NS, ISAC_6G_NS] {
        let mut ns_inner = String::new();
        for rec in cu_objects
            .values()
            .filter(|r| r.kind.xml_namespace() == target_ns)
        {
            let tag = rec.kind.xml_tag();
            let mut attrs_xml = if include_config {
                render_managed_attrs_xml(rec.kind, &rec.id, &rec.attrs, provenance, intended_attr)
            } else {
                String::new()
            };
            let mut slice_xml = String::new();
            if include_state {
                let admin_default = rec
                    .attrs
                    .administrative_state
                    .as_deref()
                    .unwrap_or("LOCKED");
                let op_entry = op_overrides
                    .and_then(|m| m.get(&crate::southbound::op_state_key(rec.kind, &rec.id)))
                    .cloned()
                    .unwrap_or_else(|| {
                        if matches!(
                            rec.kind,
                            ManagedFunctionKind::NTNFunction | ManagedFunctionKind::ISACFunction
                        ) {
                            let ch = change_item_from_attrs(rec.kind, &rec.id, &rec.attrs);
                            default_6g_sb.build_6g_operational_entry(&ch)
                        } else {
                            crate::southbound::OperationalStateEntry::default_from_admin(
                                rec.kind,
                                &rec.id,
                                admin_default,
                            )
                        }
                    });
                attrs_xml.push_str(&op_entry.render_operational_attrs_xml(with_origin));
                slice_xml = op_entry.render_slice_pm_xml(with_origin);
            }
            ns_inner.push_str(&format!(
                "<{tag}><id>{}</id><attributes>{attrs_xml}</attributes>{slice_xml}</{tag}>",
                xml_escape(&rec.id)
            ));
        }
        if !ns_inner.is_empty() {
            xml.push_str(&format!(
                "<ManagedElement xmlns=\"{target_ns}\"{or_ns}>{ns_inner}</ManagedElement>"
            ));
        }
    }

    xml
}

fn sync_parent_dir(target: &Path) -> Result<()> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            let dir = File::open(parent)?;
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn atomic_write_json<T: Serialize>(target: &Path, value: &T) -> Result<()> {
    let tmp = target.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(value)?;
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, target)?;
    sync_parent_dir(target)?;
    Ok(())
}

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn rejects_unissued_and_rolled_back_persist_ids() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("state.json");

        let eng = DatastoreEngine::open(&state_file, false).unwrap();
        let sid1 = eng.allocate_session_id().await.unwrap();

        // 1. Unissued persist-id on <commit> MUST fail with invalid-value (fixes Clixon T2/T3b/T5 bug)
        let err = eng
            .commit(false, 300, None, Some("never-issued".into()), "smo", sid1, None)
            .await
            .unwrap_err();
        assert_eq!(err.error_tag, "invalid-value");

        // 2. Start persistent confirmed commit, then simulate server restart
        eng.edit_config("candidate", "cell-1", "UNLOCKED", "smo", sid1, None)
            .await
            .unwrap();
        eng.commit(true, 300, Some("tok-1".into()), None, "smo", sid1, None)
            .await
            .unwrap();
        assert!(eng.get_config_xml("running").await.unwrap().contains("UNLOCKED"));

        drop(eng);

        // Re-open (simulating crash/restart): rolls back to LOCKED and clears tok-1 atomically
        let eng2 = DatastoreEngine::open(&state_file, false).unwrap();
        let sid2 = eng2.allocate_session_id().await.unwrap();
        assert!(sid2 > sid1);
        assert!(eng2.get_config_xml("running").await.unwrap().contains("LOCKED"));

        // 3. Stale persist-id after restart rollback MUST fail with invalid-value (fixes netopeer2 T3a/T3c bug!)
        let err2 = eng2
            .commit(false, 300, None, Some("tok-1".into()), "smo", sid2, None)
            .await
            .unwrap_err();
        assert_eq!(err2.error_tag, "invalid-value");

        // 4. Replay shows rollback attributed to <server/>, NOT session-id 0
        let (events, _rx) = eng2
            .replay_and_subscribe(Some(DateTime::from_timestamp(0, 0).unwrap()))
            .await;
        let last_cc = events
            .iter()
            .filter_map(|e| match &e.payload {
                NotificationPayload::ConfigChange { changed_by, .. } => Some(changed_by),
                _ => None,
            })
            .next_back()
            .unwrap();
        assert_eq!(*last_cc, ChangedBy::Server);
    }

    #[tokio::test]
    async fn strict_persist_owner_rejects_cross_principal_t6() {
        let dir = tempdir().unwrap();

        // 1. With strict_persist_owner = true (--strict-persist-owner), ops2 cannot hijack smo's persist-id
        let strict_path = dir.path().join("strict_state.json");
        let eng = DatastoreEngine::open(&strict_path, true).unwrap();
        let sid_smo = eng.allocate_session_id().await.unwrap();
        let sid_ops2 = eng.allocate_session_id().await.unwrap();

        eng.edit_config("candidate", "cell-1", "UNLOCKED", "smo", sid_smo, None)
            .await
            .unwrap();
        eng.commit(
            true,
            300,
            Some("smo-t6-tok".into()),
            None,
            "smo",
            sid_smo,
            None,
        )
        .await
        .unwrap();
        assert!(eng
            .get_config_xml("running")
            .await
            .unwrap()
            .contains("UNLOCKED"));

        // ops2 attempts <cancel-commit> with smo's persist-id -> rejected with access-denied
        let cancel_err = eng
            .cancel_commit(Some("smo-t6-tok".into()), "ops2", sid_ops2)
            .await
            .unwrap_err();
        assert_eq!(cancel_err.error_tag, "access-denied");
        assert!(eng
            .get_config_xml("running")
            .await
            .unwrap()
            .contains("UNLOCKED"));

        // ops2 attempts confirming <commit> with smo's persist-id -> rejected with access-denied
        let confirm_err = eng
            .commit(
                false,
                300,
                None,
                Some("smo-t6-tok".into()),
                "ops2",
                sid_ops2,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(confirm_err.error_tag, "access-denied");

        // ops2 attempts extending <commit><confirmed/> with smo's persist-id -> rejected with access-denied
        let extend_err = eng
            .commit(
                true,
                600,
                None,
                Some("smo-t6-tok".into()),
                "ops2",
                sid_ops2,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(extend_err.error_tag, "access-denied");

        // Original principal (smo) on a new session CAN confirm cleanly
        let sid_smo_2 = eng.allocate_session_id().await.unwrap();
        eng.commit(
            false,
            300,
            None,
            Some("smo-t6-tok".into()),
            "smo",
            sid_smo_2,
            None,
        )
        .await
        .unwrap();
        assert!(eng
            .get_config_xml("running")
            .await
            .unwrap()
            .contains("UNLOCKED"));

        // Also verify smo can cancel its own pending commit while ops2 cannot
        eng.edit_config("candidate", "cell-1", "LOCKED", "smo", sid_smo_2, None)
            .await
            .unwrap();
        eng.commit(
            true,
            300,
            Some("smo-t6-tok-2".into()),
            None,
            "smo",
            sid_smo_2,
            None,
        )
        .await
        .unwrap();
        assert!(eng
            .get_config_xml("running")
            .await
            .unwrap()
            .contains("LOCKED"));
        let cancel_err_2 = eng
            .cancel_commit(Some("smo-t6-tok-2".into()), "ops2", sid_ops2)
            .await
            .unwrap_err();
        assert_eq!(cancel_err_2.error_tag, "access-denied");
        eng.cancel_commit(Some("smo-t6-tok-2".into()), "smo", sid_smo_2)
            .await
            .unwrap();
        assert!(eng
            .get_config_xml("running")
            .await
            .unwrap()
            .contains("UNLOCKED"));

        // 2. Contrast with strict_persist_owner = false (RFC 6241 bearer-token baseline): ops2 can cancel
        let bearer_path = dir.path().join("bearer_state.json");
        let eng_bearer = DatastoreEngine::open(&bearer_path, false).unwrap();
        let b_smo = eng_bearer.allocate_session_id().await.unwrap();
        let b_ops2 = eng_bearer.allocate_session_id().await.unwrap();
        eng_bearer
            .edit_config("candidate", "cell-1", "UNLOCKED", "smo", b_smo, None)
            .await
            .unwrap();
        eng_bearer
            .commit(
                true,
                300,
                Some("bearer-tok".into()),
                None,
                "smo",
                b_smo,
                None,
            )
            .await
            .unwrap();
        eng_bearer
            .cancel_commit(Some("bearer-tok".into()), "ops2", b_ops2)
            .await
            .unwrap();
        assert!(eng_bearer
            .get_config_xml("running")
            .await
            .unwrap()
            .contains("LOCKED"));
    }

    #[tokio::test]
    async fn leaf_provenance_persists_rolls_back_and_migrates_legacy_json() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("legacy_state.json");

        // 1. Legacy JSON without running_provenance/rollback_provenance/tx_id loads cleanly
        let legacy_json = r#"{
          "next_session_id": 5,
          "running_cells": { "cell-1": "UNLOCKED" },
          "pending_commit": "Idle",
          "notifications": []
        }"#;
        std::fs::write(&state_file, legacy_json).unwrap();

        let eng = DatastoreEngine::open(&state_file, true).unwrap();
        let sid_smo = eng.allocate_session_id().await.unwrap();
        assert_eq!(sid_smo, 5);
        assert!(eng
            .get_config_xml_with_provenance("running", false)
            .await
            .unwrap()
            .contains("<administrativeState>UNLOCKED</administrativeState>"));

        // 2. Write with tx_id + traceparent on candidate -> confirmed commit -> provenance updated
        eng.edit_config_with_meta(
            "candidate",
            "cell-1",
            "LOCKED",
            "smo",
            sid_smo,
            None,
            WriteMeta {
                tx_id: Some("tx-edit-100".into()),
                traceparent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        eng.commit_with_meta(
            true,
            300,
            Some("prov-tok".into()),
            None,
            "smo",
            sid_smo,
            None,
            WriteMeta::default(),
        )
        .await
        .unwrap();

        let with_prov = eng
            .get_config_xml_with_provenance("running", true)
            .await
            .unwrap();
        assert!(with_prov.contains(&format!("xmlns:o1p=\"{PROVENANCE_NS}\"")));
        assert!(with_prov.contains("o1p:owner=\"smo\""));
        assert!(with_prov.contains("o1p:session-id=\"5\""));
        assert!(with_prov.contains("o1p:tx-id=\"tx-edit-100\""));
        assert!(with_prov.contains("o1p:traceparent=\"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\""));
        assert!(with_prov.contains("o1p:updated-at="));

        // 3. Cancel commit restores running_cells AND running_provenance back to pre-commit state
        eng.cancel_commit(Some("prov-tok".into()), "smo", sid_smo)
            .await
            .unwrap();
        let after_cancel = eng
            .get_config_xml_with_provenance("running", true)
            .await
            .unwrap();
        assert!(after_cancel.contains("<administrativeState>UNLOCKED</administrativeState>"));
        assert!(!after_cancel.contains("o1p:tx-id=\"tx-edit-100\""));
    }

    #[tokio::test]
    async fn sha256_hash_chain_wal_verifies_and_detects_exact_tampered_seq() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("wal_state.json");
        let eng = DatastoreEngine::open(&state_file, false).unwrap();
        let sid = eng.allocate_session_id().await.unwrap();

        // Empty chain verifies cleanly at genesis
        let empty_report = eng.verify_audit_chain().await;
        assert!(empty_report.valid);
        assert_eq!(empty_report.entries, 0);
        assert_eq!(empty_report.head_hash, GENESIS_HASH);

        // Emit 3 records (1: running edit, 2: confirmed commit ConfigChange, 3: ConfirmedCommit start)
        eng.edit_config("running", "cell-1", "UNLOCKED", "smo", sid, None)
            .await
            .unwrap();
        eng.edit_config("candidate", "cell-1", "LOCKED", "smo", sid, None)
            .await
            .unwrap();
        eng.commit(true, 300, Some("wal-tok".into()), None, "smo", sid, None)
            .await
            .unwrap();

        let ok_report = eng.verify_audit_chain().await;
        assert!(ok_report.valid);
        assert_eq!(ok_report.entries, 3);
        assert_eq!(ok_report.tampered_seq, None);
        assert_ne!(ok_report.head_hash, GENESIS_HASH);

        drop(eng);

        // Offline file check passes too (and checks sidecar .redb)
        assert!(verify_audit_chain_file(&state_file).unwrap().valid);

        // Tamper with record seq=2 payload inside state.json without updating hashes
        let raw = std::fs::read_to_string(&state_file).unwrap();
        let mut store: PersistedStore = serde_json::from_str(&raw).unwrap();
        assert_eq!(store.notifications.len(), 3);
        assert_eq!(store.notifications[0].prev_hash, GENESIS_HASH);
        assert_eq!(store.notifications[1].prev_hash, store.notifications[0].entry_hash);
        if let NotificationPayload::ConfigChange { ref mut changed_by, .. } =
            store.notifications[1].payload
        {
            *changed_by = ChangedBy::Session {
                username: "attacker".to_string(),
                session_id: 999,
                source_host: None,
            };
        } else {
            panic!("expected ConfigChange at seq 2");
        }
        std::fs::write(&state_file, serde_json::to_vec_pretty(&store).unwrap()).unwrap();

        // Both offline verification and re-opened engine detect exact tampered seq=2
        let tampered_offline = verify_audit_chain_file(&state_file).unwrap();
        assert!(!tampered_offline.valid);
        assert_eq!(tampered_offline.tampered_seq, Some(2));

        let eng_reopened = DatastoreEngine::open(&state_file, false).unwrap();
        let tampered_live = eng_reopened.verify_audit_chain().await;
        assert!(!tampered_live.valid);
        assert_eq!(tampered_live.tampered_seq, Some(2));
    }

    #[tokio::test]
    async fn ocu_per_leaf_provenance_southbound_and_pod_restart_rollback() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("ocu_state.json");
        let eng = DatastoreEngine::open(&state_file, true).unwrap();
        let sid_smo = eng.allocate_session_id().await.unwrap();

        // 1. Default running XML has only NRCellDU for 100% o1demo.py compatibility
        let initial_xml = eng.get_config_xml("running").await.unwrap();
        assert!(!initial_xml.contains("NRCellCU"));

        // 2. O1 client confirms GNBCUCPFunction, GNBCUUPFunction, NRCellCU + NRCellDU
        eng.edit_objects_with_meta(
            "candidate",
            &[
                ObjectEdit {
                    kind: ManagedFunctionKind::GNBCUCPFunction,
                    id: "cucp-1".into(),
                    administrative_state: Some("UNLOCKED".into()),
                    rrm_policy_id: Some("rrm-base-v1".into()),
                    ..Default::default()
                },
                ObjectEdit {
                    kind: ManagedFunctionKind::GNBCUUPFunction,
                    id: "cuup-1".into(),
                    administrative_state: Some("UNLOCKED".into()),
                    rrm_policy_id: Some("rrm-up-v1".into()),
                    ..Default::default()
                },
                ObjectEdit {
                    kind: ManagedFunctionKind::NRCellCU,
                    id: "cu-cell-1".into(),
                    administrative_state: Some("UNLOCKED".into()),
                    rrm_policy_id: Some("rrm-energy-v1".into()),
                    ..Default::default()
                },
                ObjectEdit {
                    kind: ManagedFunctionKind::NRCellDU,
                    id: "cell-1".into(),
                    administrative_state: Some("UNLOCKED".into()),
                    rrm_policy_id: Some("rrm-du-v1".into()),
                    ..Default::default()
                },
            ],
            "smo",
            sid_smo,
            None,
            WriteMeta {
                tx_id: Some("tx-cu-init".into()),
                traceparent: Some("00-33333333333333333333333333333333-4444444444444444-01".into()),
                writer_origin: WriterOrigin::O1Client,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        eng.commit(false, 300, None, None, "smo", sid_smo, None)
            .await
            .unwrap();

        let xml_prov = eng
            .get_config_xml_with_provenance("running", true)
            .await
            .unwrap();
        assert!(xml_prov.contains("<GNBCUCPFunction><id>cucp-1</id>"));
        assert!(xml_prov.contains("<GNBCUUPFunction><id>cuup-1</id>"));
        assert!(xml_prov.contains("rrm-energy-v1"));
        assert!(xml_prov.contains("o1p:writer-origin=\"o1-client\""));

        // 3. Southbound RAN controller updates ONLY rrmPolicyId on NRCellCU while E2 xApp updates SHUTTINGDOWN
        eng.apply_southbound_sync(
            &[ObjectEdit {
                kind: ManagedFunctionKind::NRCellCU,
                id: "cu-cell-1".into(),
                rrm_policy_id: Some("rrm-son-v9".into()),
                ..Default::default()
            }],
            "son-ctrl",
            WriterOrigin::RanController,
            WriteMeta {
                tx_id: Some("tx-son-9".into()),
                traceparent: None,
                writer_origin: WriterOrigin::RanController,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        eng.apply_southbound_sync(
            &[ObjectEdit {
                kind: ManagedFunctionKind::NRCellCU,
                id: "cu-cell-1".into(),
                administrative_state: Some("SHUTTINGDOWN".into()),
                ..Default::default()
            }],
            "ric-xapp-es",
            WriterOrigin::E2Xapp,
            WriteMeta::default(),
        )
        .await
        .unwrap();

        let mixed_prov = eng
            .get_config_xml_with_provenance("running", true)
            .await
            .unwrap();
        assert!(mixed_prov.contains("o1p:owner=\"son-ctrl\""));
        assert!(mixed_prov.contains("o1p:writer-origin=\"ran-controller\""));
        assert!(mixed_prov.contains("o1p:owner=\"ric-xapp-es\""));
        assert!(mixed_prov.contains("o1p:writer-origin=\"e2-xapp\""));
        // GNBCUCPFunction still retains smo's o1-client ownership
        assert!(mixed_prov.contains("o1p:owner=\"smo\""));

        // 4. Concurrent O-CU + O-DU confirmed commit followed by pod crash/restart (T3a/T3c)
        eng.edit_objects_with_meta(
            "candidate",
            &[
                ObjectEdit {
                    kind: ManagedFunctionKind::NRCellCU,
                    id: "cu-cell-1".into(),
                    administrative_state: Some("LOCKED".into()),
                    ..Default::default()
                },
                ObjectEdit {
                    kind: ManagedFunctionKind::NRCellDU,
                    id: "cell-1".into(),
                    administrative_state: Some("LOCKED".into()),
                    ..Default::default()
                },
            ],
            "smo",
            sid_smo,
            None,
            WriteMeta::default(),
        )
        .await
        .unwrap();
        eng.commit(
            true,
            300,
            Some("pod-crash-tok".into()),
            None,
            "smo",
            sid_smo,
            None,
        )
        .await
        .unwrap();
        assert!(eng
            .get_config_xml("running")
            .await
            .unwrap()
            .contains("<administrativeState>LOCKED</administrativeState>"));

        drop(eng);

        // Pod restart rolls back BOTH NRCellCU (to SHUTTINGDOWN) and NRCellDU (to UNLOCKED)
        let eng2 = DatastoreEngine::open(&state_file, true).unwrap();
        let sid2 = eng2.allocate_session_id().await.unwrap();
        let after_restart = eng2
            .get_config_xml_with_provenance("running", true)
            .await
            .unwrap();
        assert!(after_restart.contains("<NRCellCU><id>cu-cell-1</id>"));
        assert!(after_restart.contains("SHUTTINGDOWN"));
        assert!(after_restart.contains("UNLOCKED"));

        // Stale persist-id rejected with invalid-value (T3a/T3c)
        let err = eng2
            .commit(false, 300, None, Some("pod-crash-tok".into()), "smo", sid2, None)
            .await
            .unwrap_err();
        assert_eq!(err.error_tag, "invalid-value");

        // Replay shows <changed-by><server/></changed-by> + <writer-origin>server-rollback</writer-origin>
        let (events, _) = eng2
            .replay_and_subscribe(Some(DateTime::from_timestamp(0, 0).unwrap()))
            .await;
        let last_xml = events.last().unwrap().to_notification_xml();
        assert!(last_xml.contains("<changed-by><server/></changed-by>"));
        assert!(last_xml.contains("<writer-origin>server-rollback</writer-origin>"));
        assert!(eng2.verify_audit_chain().await.valid);
    }

    #[tokio::test]
    async fn persistence_boundary_rejects_snapshot_and_redb_failures_without_notifying_or_mutating() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("state.json");
        let eng = DatastoreEngine::open(&state_file, false).unwrap();
        let sid = eng.allocate_session_id().await.unwrap();
        let (_, mut live_rx) = eng.replay_and_subscribe(None).await;

        // 1. Inject FailSnapshot on direct running edit -> operation-failed, zero live notif, state stays LOCKED
        eng.set_fail_next_persist(FailPersistMode::FailSnapshot);
        let err1 = eng
            .edit_config("running", "cell-1", "UNLOCKED", "smo", sid, None)
            .await
            .unwrap_err();
        assert_eq!(err1.error_tag, "operation-failed");
        assert!(live_rx.try_recv().is_err());
        assert!(eng.get_config_xml("running").await.unwrap().contains("LOCKED"));

        // 2. Inject FailRedb on candidate + commit -> operation-failed, zero live notif, state stays LOCKED
        eng.edit_config("candidate", "cell-1", "UNLOCKED", "smo", sid, None)
            .await
            .unwrap();
        eng.set_fail_next_persist(FailPersistMode::FailRedb);
        let err2 = eng
            .commit(false, 300, None, None, "smo", sid, None)
            .await
            .unwrap_err();
        assert_eq!(err2.error_tag, "operation-failed");
        assert!(live_rx.try_recv().is_err());
        assert!(eng.get_config_xml("running").await.unwrap().contains("LOCKED"));

        // Reopen from disk and confirm zero phantom records were persisted
        drop(eng);
        let eng_reopen = DatastoreEngine::open(&state_file, false).unwrap();
        assert!(eng_reopen.get_config_xml("running").await.unwrap().contains("LOCKED"));
        let (replayed_zero, mut live_rx2) = eng_reopen
            .replay_and_subscribe(Some(DateTime::from_timestamp(0, 0).unwrap()))
            .await;
        assert!(replayed_zero.is_empty());

        // 3. Normal success path produces exactly one logical ConfigChange record
        let sid2 = eng_reopen.allocate_session_id().await.unwrap();
        eng_reopen
            .edit_config("running", "cell-1", "UNLOCKED", "smo", sid2, None)
            .await
            .unwrap();
        let live_ev = live_rx2.try_recv().expect("exactly one live ConfigChange expected");
        assert!(live_rx2.try_recv().is_err());
        assert_eq!(live_ev.seq, 1);

        // 4. Simulate crash after authoritative redb commit where state.json lags behind redb commit_seq
        let stale_json = PersistedStore::default(); // commit_seq == 0, cell-1 == LOCKED
        fs::write(&state_file, serde_json::to_vec_pretty(&stale_json).unwrap()).unwrap();
        drop(eng_reopen);

        let eng_reconciled = DatastoreEngine::open(&state_file, false).unwrap();
        assert!(eng_reconciled
            .get_config_xml("running")
            .await
            .unwrap()
            .contains("UNLOCKED"));
        assert!(eng_reconciled.verify_audit_chain().await.valid);
    }

    #[tokio::test]
    async fn three_boundary_multi_cell_concurrent_writer_isolates_cell1_from_cell2() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("state.json");
        let eng = DatastoreEngine::open(&state_file, false).unwrap();
        let sid_smo = eng.allocate_session_id().await.unwrap();
        let sid_ops2 = eng.allocate_session_id().await.unwrap();

        // SMO commits cell-1 = UNLOCKED (simulating lost reply before reconnect)
        eng.edit_config_with_meta(
            "candidate",
            "cell-1",
            "UNLOCKED",
            "smo",
            sid_smo,
            Some("127.0.0.1".into()),
            WriteMeta {
                tx_id: Some("tx-smo-cell1".into()),
                traceparent: None,
                writer_origin: WriterOrigin::O1Client,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        eng.commit(
            true,
            300,
            Some("cell1-tok".into()),
            None,
            "smo",
            sid_smo,
            Some("127.0.0.1".into()),
        )
        .await
        .unwrap();

        // Before SMO reconnects, competing writer ops2 modifies unrelated cell-2 = UNLOCKED on running
        eng.edit_config_with_meta(
            "running",
            "cell-2",
            "UNLOCKED",
            "ops2",
            sid_ops2,
            Some("127.0.0.1".into()),
            WriteMeta {
                tx_id: Some("tx-ops2-cell2".into()),
                traceparent: None,
                writer_origin: WriterOrigin::O1Client,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // Both per-leaf provenance and target-specific RFC 6470 replay isolate cell-1 (smo) from cell-2 (ops2)
        let prov_xml = eng.get_config_xml_with_provenance("running", true).await.unwrap();
        assert!(prov_xml.contains(&format!(
            "<NRCellDU><id>cell-1</id><attributes><administrativeState xmlns:o1p=\"{PROVENANCE_NS}\" o1p:owner=\"smo\""
        )));
        assert!(prov_xml.contains(&format!(
            "<NRCellDU><id>cell-2</id><attributes><administrativeState xmlns:o1p=\"{PROVENANCE_NS}\" o1p:owner=\"ops2\""
        )));

        let (events, _) = eng
            .replay_and_subscribe(Some(DateTime::from_timestamp(0, 0).unwrap()))
            .await;
        let cell1_events: Vec<&NotificationRecord> = events
            .iter()
            .filter(|r| match &r.payload {
                NotificationPayload::ConfigChange { targets, .. } => {
                    targets.iter().any(|t| t.contains("NRCellDU[id='cell-1']"))
                }
                _ => false,
            })
            .collect();
        assert_eq!(cell1_events.len(), 1);
        assert!(cell1_events[0]
            .to_notification_xml()
            .contains(&format!("<username>smo</username><session-id>{sid_smo}</session-id>")));
    }

    #[tokio::test]
    async fn if_match_matching_succeeds_and_advances_tx_id() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("if_match_ok.json");
        let eng = DatastoreEngine::open(&state_file, false).unwrap();
        let sid = eng.allocate_session_id().await.unwrap();

        // 1. Seed initial tx_id = "tx-1"
        eng.edit_config_with_meta(
            "running",
            "cell-1",
            "UNLOCKED",
            "rapp-mro",
            sid,
            None,
            WriteMeta {
                tx_id: Some("tx-1".into()),
                writer_origin: WriterOrigin::SmoRapp,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // 2. Direct running edit with matching if-match="tx-1" succeeds and advances tx_id to "tx-2"
        eng.edit_config_with_meta(
            "running",
            "cell-1",
            "SHUTTINGDOWN",
            "rapp-energy",
            sid,
            None,
            WriteMeta {
                tx_id: Some("tx-2".into()),
                if_match: Some("tx-1".into()),
                writer_origin: WriterOrigin::SmoRapp,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let prov1 = eng.get_config_xml_with_provenance("running", true).await.unwrap();
        assert!(prov1.contains("o1p:tx-id=\"tx-2\""));
        assert!(prov1.contains("<administrativeState"));
        assert!(prov1.contains("SHUTTINGDOWN"));

        // 3. Candidate + commit with matching if-match="tx-2" and no explicit tx_id auto-advances tx_id
        eng.edit_config_with_meta(
            "candidate",
            "cell-1",
            "LOCKED",
            "rapp-energy",
            sid,
            None,
            WriteMeta {
                if_match: Some("tx-2".into()),
                writer_origin: WriterOrigin::SmoRapp,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        eng.commit_with_meta(
            false,
            300,
            None,
            None,
            "rapp-energy",
            sid,
            None,
            WriteMeta {
                if_match: Some("tx-2".into()),
                writer_origin: WriterOrigin::SmoRapp,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let prov2 = eng.get_config_xml_with_provenance("running", true).await.unwrap();
        assert!(!prov2.contains("o1p:tx-id=\"tx-2\""));
        assert!(prov2.contains("o1p:tx-id=\"tx-seq-"));
        assert!(prov2.contains("LOCKED"));
    }

    #[tokio::test]
    async fn if_match_stale_race_rejects_txid_mismatch_and_leaves_datastore_untouched() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("if_match_race.json");
        let eng = DatastoreEngine::open(&state_file, false).unwrap();
        let sid_mro = eng.allocate_session_id().await.unwrap();
        let sid_energy = eng.allocate_session_id().await.unwrap();
        let (_, mut live_rx) = eng.replay_and_subscribe(None).await;

        // Baseline commit by bootstrap: cell-1 = LOCKED, tx-id = "tx-base"
        eng.edit_config_with_meta(
            "running",
            "cell-1",
            "LOCKED",
            "bootstrap",
            sid_mro,
            None,
            WriteMeta {
                tx_id: Some("tx-base".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let seq_after_base = eng.latest_notification_seq().await;
        while live_rx.try_recv().is_ok() {}

        // rapp-energy stages candidate with stale precondition if-match="tx-base"
        eng.edit_config_with_meta(
            "candidate",
            "cell-1",
            "SHUTTINGDOWN",
            "rapp-energy",
            sid_energy,
            None,
            WriteMeta {
                tx_id: Some("tx-energy-1".into()),
                if_match: Some("tx-base".into()),
                writer_origin: WriterOrigin::SmoRapp,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // Competing writer rapp-mro commits directly to running first, advancing tx_id to "tx-mro-1"
        eng.edit_config_with_meta(
            "running",
            "cell-1",
            "UNLOCKED",
            "rapp-mro",
            sid_mro,
            None,
            WriteMeta {
                tx_id: Some("tx-mro-1".into()),
                if_match: Some("tx-base".into()),
                writer_origin: WriterOrigin::SmoRapp,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let _mro_notif = live_rx.try_recv().expect("rapp-mro commit should notify");
        let seq_after_mro = eng.latest_notification_seq().await;
        assert!(seq_after_mro > seq_after_base);

        // rapp-energy's commit MUST reject with txid-mismatch and zero state mutation / zero notification
        let commit_err = eng
            .commit_with_meta(
                false,
                300,
                None,
                None,
                "rapp-energy",
                sid_energy,
                None,
                WriteMeta::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(commit_err.error_type, "application");
        assert_eq!(commit_err.error_tag, "operation-failed");
        assert_eq!(commit_err.error_app_tag, Some("txid-mismatch"));
        assert!(commit_err.message.contains("tx-base"));
        assert!(commit_err.message.contains("tx-mro-1"));
        assert!(live_rx.try_recv().is_err());
        assert_eq!(eng.latest_notification_seq().await, seq_after_mro);

        // Direct running edit with stale if-match also rejects atomically (including multi-leaf edit)
        let mut multi_edit = ObjectEdit::new(ManagedFunctionKind::NRCellDU, "cell-1");
        multi_edit.administrative_state = Some("LOCKED".into());
        multi_edit.rrm_policy_id = Some("rrm-stale".into());
        multi_edit
            .leaf_if_match
            .insert("administrativeState".into(), "tx-base".into());
        let direct_err = eng
            .edit_objects_with_meta(
                "running",
                &[multi_edit],
                "rapp-energy",
                sid_energy,
                None,
                WriteMeta {
                    tx_id: Some("tx-energy-2".into()),
                    writer_origin: WriterOrigin::SmoRapp,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(direct_err.error_app_tag, Some("txid-mismatch"));
        assert!(live_rx.try_recv().is_err());
        assert_eq!(eng.latest_notification_seq().await, seq_after_mro);

        // Running datastore still holds rapp-mro's UNLOCKED + tx-mro-1, without rrm-stale
        let running_prov = eng.get_config_xml_with_provenance("running", true).await.unwrap();
        assert!(running_prov.contains("UNLOCKED"));
        assert!(running_prov.contains("o1p:owner=\"rapp-mro\""));
        assert!(running_prov.contains("o1p:tx-id=\"tx-mro-1\""));
        assert!(!running_prov.contains("rrm-stale"));
    }

    #[tokio::test]
    async fn priority_lease_blocks_lower_allows_override_and_expires_or_releases() {
        // 1. Deterministic LeaseTable unit check with Duration / epoch ms
        let mut table = LeaseTable::default();
        let t0 = 1_700_000_000_000i64;
        table
            .acquire_lease(
                "/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']",
                "sat-obc",
                WriterOrigin::SatObcAutonomy,
                80,
                std::time::Duration::from_secs(30),
                t0,
            )
            .unwrap();
        let leaf_path = "/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']/attributes/administrativeState";
        // Lower-priority different origin blocked before expiry
        let err = table
            .check_lease_conflict(
                leaf_path,
                Some(ManagedFunctionKind::NRCellDU),
                Some("cell-1"),
                "rapp-energy",
                WriterOrigin::SmoRapp,
                40,
                t0 + 10_000,
            )
            .unwrap_err();
        assert_eq!(err.error_app_tag, Some("lease-priority-conflict"));
        // Same holder allowed even at priority 0
        table
            .check_lease_conflict(
                leaf_path,
                Some(ManagedFunctionKind::NRCellDU),
                Some("cell-1"),
                "sat-obc",
                WriterOrigin::SatObcAutonomy,
                0,
                t0 + 10_000,
            )
            .unwrap();
        // Equal or higher priority allowed
        table
            .check_lease_conflict(
                leaf_path,
                Some(ManagedFunctionKind::NRCellDU),
                Some("cell-1"),
                "e2-xapp",
                WriterOrigin::E2Xapp,
                80,
                t0 + 10_000,
            )
            .unwrap();
        // After deterministic TTL expiry (t0 + 30s), lower priority succeeds
        table
            .check_lease_conflict(
                leaf_path,
                Some(ManagedFunctionKind::NRCellDU),
                Some("cell-1"),
                "rapp-energy",
                WriterOrigin::SmoRapp,
                1,
                t0 + 30_000,
            )
            .unwrap();

        // 2. DatastoreEngine end-to-end lease conflict, override, release, and expiry
        let dir = tempdir().unwrap();
        let eng = DatastoreEngine::open(dir.path().join("lease_state.json"), false).unwrap();
        let sid1 = eng.allocate_session_id().await.unwrap();
        let sid2 = eng.allocate_session_id().await.unwrap();
        let (_, mut live_rx) = eng.replay_and_subscribe(None).await;

        eng.acquire_lease(
            "cell-1",
            "sat-obc",
            WriterOrigin::SatObcAutonomy,
            90,
            std::time::Duration::from_secs(120),
        )
        .await
        .unwrap();
        assert_eq!(eng.active_leases().await.len(), 1);
        assert!(live_rx.try_recv().is_err());

        // Lower-priority rApp blocked on both running and candidate edits
        let block_run = eng
            .edit_config_with_meta(
                "running",
                "cell-1",
                "UNLOCKED",
                "rapp-energy",
                sid1,
                None,
                WriteMeta {
                    writer_origin: WriterOrigin::SmoRapp,
                    priority: Some(25),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(block_run.error_app_tag, Some("lease-priority-conflict"));
        assert!(live_rx.try_recv().is_err());
        assert!(eng.get_config_xml("running").await.unwrap().contains("LOCKED"));

        let block_cand = eng
            .edit_config_with_meta(
                "candidate",
                "cell-1",
                "UNLOCKED",
                "rapp-energy",
                sid1,
                None,
                WriteMeta {
                    writer_origin: WriterOrigin::SmoRapp,
                    priority: Some(25),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(block_cand.error_app_tag, Some("lease-priority-conflict"));

        // Higher-priority override succeeds (priority 95 >= 90)
        eng.edit_config_with_meta(
            "running",
            "cell-1",
            "UNLOCKED",
            "platform-ops",
            sid2,
            None,
            WriteMeta {
                tx_id: Some("tx-override".into()),
                writer_origin: WriterOrigin::PlatformController,
                priority: Some(95),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(eng.get_config_xml("running").await.unwrap().contains("UNLOCKED"));

        // Lower-priority cannot release someone else's lease, owner CAN release
        let rel_err = eng
            .release_lease("cell-1", "rapp-energy", WriterOrigin::SmoRapp, 10)
            .await
            .unwrap_err();
        assert_eq!(rel_err.error_app_tag, Some("lease-priority-conflict"));
        assert!(eng
            .release_lease("cell-1", "sat-obc", WriterOrigin::SatObcAutonomy, 0)
            .await
            .unwrap());
        assert!(eng.active_leases().await.is_empty());

        // After release, lower-priority rApp succeeds
        eng.edit_config_with_meta(
            "running",
            "cell-1",
            "SHUTTINGDOWN",
            "rapp-energy",
            sid1,
            None,
            WriteMeta {
                writer_origin: WriterOrigin::SmoRapp,
                priority: Some(25),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(eng
            .get_config_xml("running")
            .await
            .unwrap()
            .contains("SHUTTINGDOWN"));

        // Expired lease (acquired in the past) also allows lower-priority writes
        let past_ms = Utc::now().timestamp_millis() - 5_000;
        eng.acquire_lease_at(
            "cell-1",
            "sat-obc",
            WriterOrigin::SatObcAutonomy,
            100,
            std::time::Duration::from_secs(1),
            past_ms,
        )
        .await
        .unwrap();
        eng.edit_config_with_meta(
            "running",
            "cell-1",
            "LOCKED",
            "rapp-energy",
            sid1,
            None,
            WriteMeta {
                writer_origin: WriterOrigin::SmoRapp,
                priority: Some(5),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(eng.get_config_xml("running").await.unwrap().contains("LOCKED"));
    }
}
