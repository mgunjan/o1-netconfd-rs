//! RFC 8341 Network Configuration Access Control Model (NACM) with
//! X.509 / SPIFFE SVID workload identity mapping (ETSI GR ZSM 020 / O-RAN WG11, `#6`).

use crate::datastore::{xml_escape, NetconfError};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

pub const NACM_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-acm";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TransportKind {
    #[default]
    Ssh,
    MutualTls,
    CallHomeTls,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientIdentity {
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spiffe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_cn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_host: Option<String>,
    #[serde(default)]
    pub transport: TransportKind,
}

impl ClientIdentity {
    pub fn ssh(username: impl Into<String>, source_host: Option<String>) -> Self {
        Self {
            username: username.into(),
            spiffe_id: None,
            cert_cn: None,
            source_host,
            transport: TransportKind::Ssh,
        }
    }

    pub fn mtls(
        username: impl Into<String>,
        spiffe_id: Option<String>,
        cert_cn: Option<String>,
        source_host: Option<String>,
        call_home: bool,
    ) -> Self {
        Self {
            username: username.into(),
            spiffe_id,
            cert_cn,
            source_host,
            transport: if call_home {
                TransportKind::CallHomeTls
            } else {
                TransportKind::MutualTls
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Permit,
    Deny,
}

impl RuleAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AccessOp {
    Create,
    Read,
    Update,
    Delete,
    Exec,
    #[serde(alias = "*")]
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NacmGroup {
    pub name: String,
    /// Match entries: exact `username`, exact `spiffe://...` URI, or prefix glob `spiffe://ran.o1/ns/smo/*`.
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NacmRule {
    pub name: String,
    #[serde(default = "default_star")]
    pub module_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default = "default_all_ops")]
    pub access_operations: Vec<AccessOp>,
    pub action: RuleAction,
}

fn default_star() -> String {
    "*".to_string()
}

fn default_all_ops() -> Vec<AccessOp> {
    vec![AccessOp::All]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NacmRuleList {
    pub name: String,
    /// Group names (`"*"` matches all authenticated clients).
    pub groups: Vec<String>,
    pub rules: Vec<NacmRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NacmConfig {
    #[serde(default)]
    pub enable_nacm: bool,
    #[serde(default = "default_permit")]
    pub read_default: RuleAction,
    #[serde(default = "default_deny")]
    pub write_default: RuleAction,
    #[serde(default = "default_permit")]
    pub exec_default: RuleAction,
    #[serde(default)]
    pub groups: Vec<NacmGroup>,
    #[serde(default)]
    pub rule_lists: Vec<NacmRuleList>,
}

fn default_permit() -> RuleAction {
    RuleAction::Permit
}

fn default_deny() -> RuleAction {
    RuleAction::Deny
}

impl Default for NacmConfig {
    fn default() -> Self {
        Self {
            enable_nacm: false,
            read_default: RuleAction::Permit,
            write_default: RuleAction::Deny,
            exec_default: RuleAction::Permit,
            groups: Vec::new(),
            rule_lists: Vec::new(),
        }
    }
}

pub struct NacmEngine {
    cfg: RwLock<NacmConfig>,
    denied_operations: AtomicU64,
    denied_data_writes: AtomicU64,
    denied_notifications: AtomicU64,
}

impl Default for NacmEngine {
    fn default() -> Self {
        Self::permissive()
    }
}

impl NacmEngine {
    pub fn permissive() -> Self {
        Self::from_config(NacmConfig::default())
    }

    pub fn from_config(cfg: NacmConfig) -> Self {
        Self {
            cfg: RwLock::new(cfg),
            denied_operations: AtomicU64::new(0),
            denied_data_writes: AtomicU64::new(0),
            denied_notifications: AtomicU64::new(0),
        }
    }

    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let raw = fs::read_to_string(path)?;
        let cfg: NacmConfig = serde_json::from_str(&raw)?;
        Ok(Self::from_config(cfg))
    }

    pub fn update_config(&self, cfg: NacmConfig) {
        if let Ok(mut guard) = self.cfg.write() {
            *guard = cfg;
        }
    }

    pub fn counters(&self) -> (u64, u64, u64) {
        (
            self.denied_operations.load(Ordering::Relaxed),
            self.denied_data_writes.load(Ordering::Relaxed),
            self.denied_notifications.load(Ordering::Relaxed),
        )
    }

    pub fn record_denied_notification(&self) {
        self.denied_notifications.fetch_add(1, Ordering::Relaxed);
    }

    pub fn resolve_groups(&self, id: &ClientIdentity) -> Vec<String> {
        let Ok(cfg) = self.cfg.read() else {
            return Vec::new();
        };
        let mut matched = Vec::new();
        for g in &cfg.groups {
            let hit = g.members.iter().any(|pat| {
                member_pattern_matches(pat, &id.username)
                    || id
                        .spiffe_id
                        .as_deref()
                        .map(|sp| member_pattern_matches(pat, sp))
                        .unwrap_or(false)
                    || id
                        .cert_cn
                        .as_deref()
                        .map(|cn| member_pattern_matches(pat, cn))
                        .unwrap_or(false)
            });
            if hit {
                matched.push(g.name.clone());
            }
        }
        matched
    }

    /// Check RFC 8341 §3.4.3 protocol operation (`exec`) authorization.
    pub fn check_rpc(&self, id: &ClientIdentity, rpc_name: &str) -> Result<(), NetconfError> {
        // RFC 8341 §3.4.3: <close-session> is always permitted
        if rpc_name == "close-session" {
            return Ok(());
        }
        let Ok(cfg) = self.cfg.read() else {
            return Ok(());
        };
        if !cfg.enable_nacm {
            return Ok(());
        }
        let user_groups = self.resolve_groups(id);
        for rl in &cfg.rule_lists {
            if !rule_list_applies(rl, &user_groups) {
                continue;
            }
            for rule in &rl.rules {
                if !ops_match(&rule.access_operations, AccessOp::Exec) {
                    continue;
                }
                if let Some(ref rname) = rule.rpc_name {
                    if rname == "*" || rname == rpc_name {
                        return match rule.action {
                            RuleAction::Permit => Ok(()),
                            RuleAction::Deny => {
                                self.denied_operations.fetch_add(1, Ordering::Relaxed);
                                Err(NetconfError::access_denied(format!(
                                    "NACM rule '{}' denied RPC <{rpc_name}> for principal '{}'",
                                    rule.name, id.username
                                )))
                            }
                        };
                    }
                }
            }
        }
        match cfg.exec_default {
            RuleAction::Permit => Ok(()),
            RuleAction::Deny => {
                self.denied_operations.fetch_add(1, Ordering::Relaxed);
                Err(NetconfError::access_denied(format!(
                    "NACM exec-default denied RPC <{rpc_name}> for principal '{}'",
                    id.username
                )))
            }
        }
    }

    /// Check RFC 8341 §3.4.5 data-node write (`create` / `update` / `delete`) authorization.
    pub fn check_write_path(
        &self,
        id: &ClientIdentity,
        module_name: &str,
        target_path: &str,
        op: AccessOp,
    ) -> Result<(), NetconfError> {
        let Ok(cfg) = self.cfg.read() else {
            return Ok(());
        };
        if !cfg.enable_nacm {
            return Ok(());
        }
        let user_groups = self.resolve_groups(id);
        for rl in &cfg.rule_lists {
            if !rule_list_applies(rl, &user_groups) {
                continue;
            }
            for rule in &rl.rules {
                if rule.rpc_name.is_some() && rule.path.is_none() {
                    continue;
                }
                if rule.module_name != "*" && rule.module_name != module_name {
                    continue;
                }
                if !ops_match(&rule.access_operations, op) {
                    continue;
                }
                if path_rule_matches(rule.path.as_deref(), target_path) {
                    return match rule.action {
                        RuleAction::Permit => Ok(()),
                        RuleAction::Deny => {
                            self.denied_data_writes.fetch_add(1, Ordering::Relaxed);
                            Err(NetconfError::access_denied(format!(
                                "NACM rule '{}' denied write to '{}' for principal '{}'",
                                rule.name, target_path, id.username
                            )))
                        }
                    };
                }
            }
        }
        match cfg.write_default {
            RuleAction::Permit => Ok(()),
            RuleAction::Deny => {
                self.denied_data_writes.fetch_add(1, Ordering::Relaxed);
                Err(NetconfError::access_denied(format!(
                    "NACM write-default denied write to '{}' for principal '{}'",
                    target_path, id.username
                )))
            }
        }
    }

    /// Check RFC 8341 §3.4.4 data-node / notification `read` authorization.
    pub fn check_read_path(&self, id: &ClientIdentity, target_path: &str) -> bool {
        let Ok(cfg) = self.cfg.read() else {
            return true;
        };
        if !cfg.enable_nacm {
            return true;
        }
        let user_groups = self.resolve_groups(id);
        for rl in &cfg.rule_lists {
            if !rule_list_applies(rl, &user_groups) {
                continue;
            }
            for rule in &rl.rules {
                if rule.rpc_name.is_some() && rule.path.is_none() {
                    continue;
                }
                if !ops_match(&rule.access_operations, AccessOp::Read) {
                    continue;
                }
                if path_rule_matches(rule.path.as_deref(), target_path) {
                    return rule.action == RuleAction::Permit;
                }
            }
        }
        cfg.read_default == RuleAction::Permit
    }

    pub fn render_nacm_xml(&self, include_operational: bool) -> String {
        let Ok(cfg) = self.cfg.read() else {
            return String::new();
        };
        let (d_ops, d_writes, d_notifs) = self.counters();
        let op_counters = if include_operational {
            format!(
                "<denied-operations>{d_ops}</denied-operations>\
                 <denied-data-writes>{d_writes}</denied-data-writes>\
                 <denied-notifications>{d_notifs}</denied-notifications>"
            )
        } else {
            String::new()
        };
        format!(
            "<nacm xmlns=\"{NACM_NS}\">\
               <enable-nacm>{}</enable-nacm>\
               <read-default>{}</read-default>\
               <write-default>{}</write-default>\
               <exec-default>{}</exec-default>\
               {op_counters}\
             </nacm>",
            cfg.enable_nacm,
            xml_escape(cfg.read_default.as_str()),
            xml_escape(cfg.write_default.as_str()),
            xml_escape(cfg.exec_default.as_str()),
        )
    }
}

fn member_pattern_matches(pattern: &str, candidate: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        candidate.starts_with(prefix)
    } else {
        pattern == candidate
    }
}

fn rule_list_applies(rl: &NacmRuleList, user_groups: &[String]) -> bool {
    rl.groups
        .iter()
        .any(|g| g == "*" || user_groups.iter().any(|ug| ug == g))
}

fn ops_match(rule_ops: &[AccessOp], needed: AccessOp) -> bool {
    rule_ops.iter().any(|&o| o == AccessOp::All || o == needed)
}

fn normalize_nacm_path(p: &str) -> String {
    p.split('/')
        .filter(|seg| !seg.is_empty())
        .map(|seg| {
            if let Some((_pref, rest)) = seg.split_once(':') {
                rest
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn path_rule_matches(rule_path: Option<&str>, target_path: &str) -> bool {
    let Some(rp) = rule_path else {
        return true;
    };
    if rp == "/" || rp == "*" {
        return true;
    }
    let norm_rule = normalize_nacm_path(rp);
    let norm_target = normalize_nacm_path(target_path);
    if norm_target == norm_rule || norm_target.starts_with(&format!("{norm_rule}/")) {
        return true;
    }
    // Also match unpredicated rule path like `managed-element/NRCellDU/attributes/administrativeState`
    // against predicated target `managed-element/NRCellDU[id='cell-1']/attributes/administrativeState`
    if !norm_rule.contains('[') {
        let stripped_target = strip_brackets(&norm_target);
        if stripped_target == norm_rule || stripped_target.starts_with(&format!("{norm_rule}/")) {
            return true;
        }
    }
    false
}

fn strip_brackets(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    for ch in s.chars() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spiffe_svid_maps_to_path_level_nacm_rules_and_counters() {
        let cfg = NacmConfig {
            enable_nacm: true,
            read_default: RuleAction::Permit,
            write_default: RuleAction::Deny,
            exec_default: RuleAction::Permit,
            groups: vec![
                NacmGroup {
                    name: "smo-energy-rapps".to_string(),
                    members: vec!["spiffe://ran.o1/ns/smo/sa/*".to_string()],
                },
                NacmGroup {
                    name: "ric-readonly".to_string(),
                    members: vec!["spiffe://ran.o1/ns/ric/sa/xapp-mon".to_string()],
                },
            ],
            rule_lists: vec![
                NacmRuleList {
                    name: "smo-cell1-only".to_string(),
                    groups: vec!["smo-energy-rapps".to_string()],
                    rules: vec![
                        NacmRule {
                            name: "allow-cell1-admin".to_string(),
                            module_name: "*".to_string(),
                            rpc_name: None,
                            path: Some(
                                "/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']/attributes/administrativeState"
                                    .to_string(),
                            ),
                            access_operations: vec![AccessOp::Update, AccessOp::Create],
                            action: RuleAction::Permit,
                        },
                        NacmRule {
                            name: "deny-cuup-gpu".to_string(),
                            module_name: "_3gpp-nr-nrm-nrcellcu".to_string(),
                            rpc_name: None,
                            path: Some("/ManagedElement/GNBCUUPFunction".to_string()),
                            access_operations: vec![AccessOp::All],
                            action: RuleAction::Deny,
                        },
                    ],
                },
                NacmRuleList {
                    name: "block-kill-sub".to_string(),
                    groups: vec!["ric-readonly".to_string()],
                    rules: vec![NacmRule {
                        name: "no-delete-sub".to_string(),
                        module_name: "*".to_string(),
                        rpc_name: Some("delete-subscription".to_string()),
                        path: None,
                        access_operations: vec![AccessOp::Exec],
                        action: RuleAction::Deny,
                    }],
                },
            ],
        };

        let nacm = NacmEngine::from_config(cfg);
        let smo_rapp = ClientIdentity::mtls(
            "rapp-energy",
            Some("spiffe://ran.o1/ns/smo/sa/rapp-energy".to_string()),
            Some("rapp-energy".to_string()),
            None,
            false,
        );
        let ric_mon = ClientIdentity::mtls(
            "xapp-mon",
            Some("spiffe://ran.o1/ns/ric/sa/xapp-mon".to_string()),
            None,
            None,
            false,
        );

        // SMO rApp permitted on cell-1, denied on cell-2 and GNBCUUPFunction
        assert!(nacm
            .check_write_path(
                &smo_rapp,
                "demo-nrcelldu",
                "/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']/attributes/administrativeState",
                AccessOp::Update
            )
            .is_ok());
        assert!(nacm
            .check_write_path(
                &smo_rapp,
                "demo-nrcelldu",
                "/demo-nrcelldu:managed-element/NRCellDU[id='cell-2']/attributes/administrativeState",
                AccessOp::Update
            )
            .is_err());
        assert!(nacm
            .check_write_path(
                &smo_rapp,
                "_3gpp-nr-nrm-nrcellcu",
                "/_3gpp-nr-nrm-nrcellcu:ManagedElement/GNBCUUPFunction[id='cuup-1']/attributes/gpuAcceleratorProfile",
                AccessOp::Update
            )
            .is_err());

        // RIC monitor denied delete-subscription RPC
        assert!(nacm.check_rpc(&ric_mon, "delete-subscription").is_err());
        assert_eq!(nacm.counters(), (1, 2, 0));
    }
}
