//! Ergonomic embeddable Rust SDK (`O1ServerBuilder`) and multi-node O1 Fleet Simulator
//! (`spawn_o1_fleet` for multi-cell SMO / rApp / RIC scale testing).
//!
//! # Quickstart: Embed an O1 / NETCONF Server in 12 Lines
//! ```no_run
//! use o1_netconfd_rs::sdk::O1ServerBuilder;
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     let server = O1ServerBuilder::new("/tmp/my-o1/state.json")
//!         .strict_persist_owner(true)
//!         .with_ssh_user("smo", "smopass")
//!         .ssh_listen("127.0.0.1:8831")
//!         .build()?;
//!     server.serve().await
//! }
//! ```

use crate::datastore::{DatastoreEngine, ManagedFunctionKind, ObjectEdit, WriteMeta, WriterOrigin};
use crate::nacm::NacmConfig;
use crate::physics_6g::{OrbitalPassState, Physics6gSubscriber};
use crate::southbound::{SouthboundSubscriber, UnixSocketSouthboundBus};
use crate::ssh::{build_server_config_pub, NetconfSshServer};
use crate::tls;
use anyhow::Result;
use russh::server::Server as _;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub struct O1ServerBuilder {
    state_file: PathBuf,
    strict_persist_owner: bool,
    ssh_listen: Option<String>,
    users: HashMap<String, String>,
    yang_dirs: Vec<PathBuf>,
    inline_yang_modules: Vec<String>,
    nacm_config: Option<NacmConfig>,
    southbound: Option<Arc<dyn SouthboundSubscriber>>,
    southbound_sock: Option<PathBuf>,
    ves_endpoint: Option<String>,
    tls_listen: Option<String>,
    call_home: Option<String>,
    tls_pem: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
}

impl O1ServerBuilder {
    pub fn new(state_file: impl AsRef<Path>) -> Self {
        Self {
            state_file: state_file.as_ref().to_path_buf(),
            strict_persist_owner: false,
            ssh_listen: None,
            users: HashMap::new(),
            yang_dirs: Vec::new(),
            inline_yang_modules: Vec::new(),
            nacm_config: None,
            southbound: None,
            southbound_sock: None,
            ves_endpoint: None,
            tls_listen: None,
            call_home: None,
            tls_pem: None,
        }
    }

    pub fn strict_persist_owner(mut self, enabled: bool) -> Self {
        self.strict_persist_owner = enabled;
        self
    }

    pub fn ssh_listen(mut self, addr: impl Into<String>) -> Self {
        self.ssh_listen = Some(addr.into());
        self
    }

    pub fn with_ssh_user(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.users.insert(username.into(), password.into());
        self
    }

    pub fn with_ssh_users(mut self, users: HashMap<String, String>) -> Self {
        self.users.extend(users);
        self
    }

    pub fn with_yang_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.yang_dirs.push(dir.as_ref().to_path_buf());
        self
    }

    pub fn with_yang_module(mut self, yang_src: impl Into<String>) -> Self {
        self.inline_yang_modules.push(yang_src.into());
        self
    }

    pub fn with_nacm(mut self, cfg: NacmConfig) -> Self {
        self.nacm_config = Some(cfg);
        self
    }

    pub fn with_subscriber(mut self, sub: Arc<dyn SouthboundSubscriber>) -> Self {
        self.southbound = Some(sub);
        self
    }

    pub fn with_southbound_unix_socket(mut self, sock: impl AsRef<Path>) -> Self {
        self.southbound_sock = Some(sock.as_ref().to_path_buf());
        self
    }

    pub fn with_ves_endpoint(mut self, url: impl Into<String>) -> Self {
        self.ves_endpoint = Some(url.into());
        self
    }

    pub fn with_mtls_pem(
        mut self,
        listen_addr: impl Into<String>,
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        client_ca_pem: Vec<u8>,
    ) -> Self {
        self.tls_listen = Some(listen_addr.into());
        self.tls_pem = Some((cert_pem, key_pem, client_ca_pem));
        self
    }

    pub fn with_call_home_pem(
        mut self,
        controller_addr: impl Into<String>,
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        client_ca_pem: Vec<u8>,
    ) -> Self {
        self.call_home = Some(controller_addr.into());
        self.tls_pem = Some((cert_pem, key_pem, client_ca_pem));
        self
    }

    pub fn build(mut self) -> Result<O1Server> {
        if self.users.is_empty() {
            self.users.insert("smo".to_string(), "smopass".to_string());
        }
        let engine = DatastoreEngine::open(&self.state_file, self.strict_persist_owner)?;
        for d in &self.yang_dirs {
            engine.load_yang_dir(d)?;
        }
        for y in &self.inline_yang_modules {
            engine.register_yang_module_str(y)?;
        }
        if let Some(cfg) = self.nacm_config {
            engine.set_nacm_config(cfg);
        }
        Ok(O1Server {
            engine,
            ssh_listen: self.ssh_listen,
            users: self.users,
            southbound: self.southbound,
            southbound_sock: self.southbound_sock,
            ves_endpoint: self.ves_endpoint,
            tls_listen: self.tls_listen,
            call_home: self.call_home,
            tls_pem: self.tls_pem,
        })
    }
}

pub struct O1Server {
    engine: DatastoreEngine,
    ssh_listen: Option<String>,
    users: HashMap<String, String>,
    southbound: Option<Arc<dyn SouthboundSubscriber>>,
    southbound_sock: Option<PathBuf>,
    ves_endpoint: Option<String>,
    tls_listen: Option<String>,
    call_home: Option<String>,
    tls_pem: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
}

impl O1Server {
    pub fn engine(&self) -> &DatastoreEngine {
        &self.engine
    }

    pub async fn init_runtime_hooks(&self) -> Result<()> {
        if let Some(ref sub) = self.southbound {
            self.engine.set_southbound(sub.clone()).await;
        } else if let Some(ref sock) = self.southbound_sock {
            self.engine
                .set_southbound(Arc::new(UnixSocketSouthboundBus::new(sock)))
                .await;
        }
        self.engine.spawn_timeout_watcher();
        if let Some(ref ves) = self.ves_endpoint {
            self.engine.spawn_ves_emitter(ves)?;
        }
        if let Some((ref cert, ref key, ref ca)) = self.tls_pem {
            let acceptor = tls::build_mtls_acceptor_from_pem(cert, key, ca)?;
            if let Some(ref tls_addr) = self.tls_listen {
                let addr = tls_addr.clone();
                let acc = acceptor.clone();
                let eng = self.engine.clone();
                tokio::spawn(async move {
                    let _ = tls::run_tls_server(&addr, acc, eng).await;
                });
            }
            if let Some(ref ch_addr) = self.call_home {
                let addr = ch_addr.clone();
                let acc = acceptor;
                let eng = self.engine.clone();
                tokio::spawn(async move {
                    let _ = tls::run_call_home_once(&addr, acc, eng).await;
                });
            }
        }
        Ok(())
    }

    pub async fn serve(self) -> Result<()> {
        self.init_runtime_hooks().await?;
        let listen = self
            .ssh_listen
            .unwrap_or_else(|| "127.0.0.1:8831".to_string());
        crate::ssh::run_ssh_server(&listen, self.engine, self.users).await
    }
}

// ============================================================================
// Multi-Node O1 Fleet Simulator (`--fleet <N>`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FleetNodeArchetype {
    RanOdu,
    RanOcu,
    Ntn6gLeo,
    Isac6gSector,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetNodeDescriptor {
    pub node_index: usize,
    pub node_id: String,
    pub archetype: FleetNodeArchetype,
    pub ssh_addr: SocketAddr,
    pub state_file: PathBuf,
}

pub struct RunningFleet {
    pub nodes: Vec<FleetNodeDescriptor>,
    engines: Vec<DatastoreEngine>,
    radios: Vec<Arc<Physics6gSubscriber>>,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningFleet {
    pub fn engines(&self) -> &[DatastoreEngine] {
        &self.engines
    }

    pub fn radios(&self) -> &[Arc<Physics6gSubscriber>] {
        &self.radios
    }

    pub fn shutdown(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

impl Drop for RunningFleet {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Spawn `count` isolated O1 NETCONF-over-SSH servers in a single async Rust process
/// across O-DU (`NRCellDU`), O-CU (`NRCellCU`), 6G LEO NTN (`NTNFunction`), and 6G ISAC (`ISACFunction`) archetypes.
pub async fn spawn_o1_fleet(
    state_root: &Path,
    bind_host: &str,
    base_port: u16,
    count: usize,
    mut users: HashMap<String, String>,
) -> Result<RunningFleet> {
    std::fs::create_dir_all(state_root)?;
    users.entry("smo".to_string()).or_insert_with(|| "smopass".to_string());
    users.entry("ops2".to_string()).or_insert_with(|| "ops2pass".to_string());
    let users_arc = Arc::new(users);
    let ssh_cfg = Arc::new(build_server_config_pub()?);

    let mut nodes = Vec::with_capacity(count);
    let mut engines = Vec::with_capacity(count);
    let mut radios = Vec::with_capacity(count);
    let mut tasks = Vec::with_capacity(count);

    for idx in 0..count {
        let archetype = match idx % 4 {
            0 => FleetNodeArchetype::RanOdu,
            1 => FleetNodeArchetype::RanOcu,
            2 => FleetNodeArchetype::Ntn6gLeo,
            _ => FleetNodeArchetype::Isac6gSector,
        };
        let node_id = match archetype {
            FleetNodeArchetype::RanOdu => format!("ran-odu-{idx:03}"),
            FleetNodeArchetype::RanOcu => format!("ran-ocu-{idx:03}"),
            FleetNodeArchetype::Ntn6gLeo => format!("ntn-leo-{idx:03}"),
            FleetNodeArchetype::Isac6gSector => format!("isac-6g-{idx:03}"),
        };
        let state_file = state_root.join(&node_id).join("state.json");
        let engine = DatastoreEngine::open(&state_file, true)?;
        let radio = Arc::new(Physics6gSubscriber::new());
        if archetype == FleetNodeArchetype::Ntn6gLeo {
            radio.set_orbital_pass_state(
                &format!("ntn-leo-{}", idx + 1),
                OrbitalPassState {
                    pass_angle_deg: -10.0 + ((idx % 5) as f64 * 4.0),
                    in_eclipse: false,
                    battery_soc_pct: 94,
                },
            );
        }
        engine.set_southbound(radio.clone()).await;
        seed_archetype_baseline(&engine, idx, archetype).await?;
        engine.spawn_timeout_watcher();

        let target_port = if base_port == 0 {
            0
        } else {
            base_port.saturating_add(idx as u16)
        };
        let listener = TcpListener::bind(format!("{bind_host}:{target_port}")).await?;
        let ssh_addr = listener.local_addr()?;

        let mut srv = NetconfSshServer {
            engine: engine.clone(),
            users: users_arc.clone(),
        };
        let cfg_clone = ssh_cfg.clone();
        let jh = tokio::spawn(async move {
            let _ = srv.run_on_socket(cfg_clone, &listener).await;
        });

        nodes.push(FleetNodeDescriptor {
            node_index: idx,
            node_id,
            archetype,
            ssh_addr,
            state_file,
        });
        engines.push(engine);
        radios.push(radio);
        tasks.push(jh);
    }

    Ok(RunningFleet {
        nodes,
        engines,
        radios,
        tasks,
    })
}

async fn seed_archetype_baseline(
    engine: &DatastoreEngine,
    idx: usize,
    archetype: FleetNodeArchetype,
) -> Result<()> {
    let mut base_edit = ObjectEdit::new(ManagedFunctionKind::NRCellDU, format!("cell-{}", idx + 1));
    base_edit.administrative_state = Some("UNLOCKED".to_string());
    base_edit.rrm_policy_id = Some("rrm-default".to_string());

    let mut edits = vec![base_edit];
    match archetype {
        FleetNodeArchetype::RanOdu => {}
        FleetNodeArchetype::RanOcu => {
            let mut cu =
                ObjectEdit::new(ManagedFunctionKind::NRCellCU, format!("cu-cell-{}", idx + 1));
            cu.administrative_state = Some("UNLOCKED".to_string());
            cu.rrm_policy_id = Some("rrm-cu-default".to_string());
            edits.push(cu);
        }
        FleetNodeArchetype::Ntn6gLeo => {
            let mut ntn =
                ObjectEdit::new(ManagedFunctionKind::NTNFunction, format!("ntn-leo-{}", idx + 1));
            ntn.administrative_state = Some("UNLOCKED".to_string());
            ntn.orbit_type = Some("LEO".to_string());
            ntn.altitude_km = Some(550);
            ntn.min_elevation_deg = Some(10);
            ntn.beam_footprint_mode = Some("EARTH_FIXED".to_string());
            edits.push(ntn);
        }
        FleetNodeArchetype::Isac6gSector => {
            let mut isac =
                ObjectEdit::new(ManagedFunctionKind::ISACFunction, format!("isac-sec-{}", idx + 1));
            isac.administrative_state = Some("UNLOCKED".to_string());
            isac.sensing_mode = Some("MONOSTATIC".to_string());
            isac.bandwidth_mhz = Some(400);
            isac.carrier_freq_ghz = Some(28);
            isac.sensing_prb_budget_pct = Some(25);
            edits.push(isac);
        }
    }

    engine
        .edit_objects_with_meta(
            "running",
            &edits,
            "bootstrap",
            0,
            None,
            WriteMeta {
                tx_id: Some(format!("boot-{idx}")),
                traceparent: None,
                writer_origin: WriterOrigin::O1Client,
                ..Default::default()
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!(e.message))?;
    Ok(())
}
