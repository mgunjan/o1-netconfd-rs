//! `o1-netconfd-rs`: Memory-safe, crash-consistent Rust NETCONF server for O-RAN O1 / M-Plane.

use anyhow::Result;
use clap::Parser;
use o1_netconfd_rs::dashboard::{spawn_fleet_dashboard, DashboardState};
use o1_netconfd_rs::datastore::{self, DatastoreEngine, PersistedStore};
use o1_netconfd_rs::nacm::NacmConfig;
use o1_netconfd_rs::sdk::spawn_o1_fleet;
use o1_netconfd_rs::southbound::UnixSocketSouthboundBus;
use o1_netconfd_rs::{ssh, tls};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(
    name = "o1-netconfd-rs",
    about = "Memory-safe Rust O-RAN O1 / M-Plane NETCONF server with RFC 6470/5277/7952 provenance, YANG 1.1, YANG-Push, mTLS/Call-Home/NACM, and NMDA southbound bus"
)]
struct Cli {
    /// Listen address for NETCONF over SSH (RFC 6242)
    #[arg(long, default_value = "127.0.0.1:8831")]
    listen: String,

    /// Path to atomic JSON/WAL datastore file
    #[arg(long, default_value = "/tmp/o1-netconfd-rs/state.json")]
    state_file: PathBuf,

    /// Authorized SSH user credentials in `user:password` format (repeatable)
    #[arg(long = "user", default_values_t = vec!["smo:smopass".to_string(), "ops2:ops2pass".to_string()])]
    users: Vec<String>,

    /// Enforce principal ownership on confirming/cancelling commits (mitigates T6 bearer-token hijack)
    #[arg(long, default_value_t = false)]
    strict_persist_owner: bool,

    /// Out-of-band oracle helper: print running XML from `state_file` and exit
    #[arg(long, default_value_t = false)]
    dump_running: bool,

    /// Verify tamper-evident SHA-256 hash-chained WAL integrity and exit
    #[arg(long, default_value_t = false)]
    verify_audit_chain: bool,

    /// Optional 3GPP TS 28.532 notifyMOIChanges VES 7.x HTTP endpoint URL (e.g. http://127.0.0.1:30417/eventListener/v7)
    #[arg(long)]
    ves_endpoint: Option<String>,

    /// Optional directory containing additional YANG 1.1 (`.yang`) modules (#4)
    #[arg(long)]
    yang_dir: Option<PathBuf>,

    /// Optional RFC 8341 NACM ruleset JSON file mapping SSH / SPIFFE identities to path rules (#6)
    #[arg(long)]
    nacm_file: Option<PathBuf>,

    /// Optional Mutual TLS 1.3 listen address for RFC 7589 NETCONF over TLS (e.g. 127.0.0.1:6513) (#6)
    #[arg(long)]
    tls_listen: Option<String>,

    /// Optional outbound RFC 8071 NETCONF Call Home controller address (e.g. 127.0.0.1:4335) (#6)
    #[arg(long)]
    call_home: Option<String>,

    /// Server X.509 PEM certificate for RFC 7589 mTLS / RFC 8071 Call Home
    #[arg(long)]
    tls_cert: Option<PathBuf>,

    /// Server PKCS#8 PEM private key for RFC 7589 mTLS / RFC 8071 Call Home
    #[arg(long)]
    tls_key: Option<PathBuf>,

    /// Trusted Client CA PEM bundle for verifying X.509 / SPIFFE SVID client certs
    #[arg(long)]
    tls_client_ca: Option<PathBuf>,

    /// Optional Unix-domain socket path for two-phase (`validate -> apply -> abort`) southbound radio/simulator bus (`OCUDU` / `nextgsim`, #7)
    #[arg(long)]
    southbound_sock: Option<PathBuf>,

    /// Multi-node O1 Fleet Simulator mode: spawn N isolated O1 nodes (O-DU + O-CU) in one process
    #[arg(long)]
    fleet: Option<usize>,

    /// Optional JSON output path for `--fleet` node manifest
    #[arg(long)]
    fleet_manifest: Option<PathBuf>,

    /// Optional HTTP Wire-NETCONF Fleet Inspector address for `--fleet` (e.g. 127.0.0.1:8090) (#20)
    #[arg(long, visible_alias = "dashboard-listen")]
    dashboard: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();

    if cli.dump_running {
        if cli.state_file.exists() {
            let store: PersistedStore = serde_json::from_str(&fs::read_to_string(&cli.state_file)?)?;
            println!("{}", datastore::render_cells_xml(&store.running_cells));
        } else {
            println!("<managed-element xmlns=\"urn:demo:o1:nrcelldu\"><NRCellDU><id>cell-1</id><attributes><administrativeState>LOCKED</administrativeState></attributes></NRCellDU></managed-element>");
        }
        return Ok(());
    }

    if cli.verify_audit_chain {
        let report = datastore::verify_audit_chain_file(&cli.state_file)?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        if !report.valid {
            anyhow::bail!(
                "Audit chain verification failed at seq {:?}: {}",
                report.tampered_seq,
                report.reason.as_deref().unwrap_or("unknown error")
            );
        }
        return Ok(());
    }

    let mut user_map = HashMap::new();
    for entry in &cli.users {
        if let Some((u, p)) = entry.split_once(':') {
            user_map.insert(u.to_string(), p.to_string());
        }
    }

    if cli.fleet.is_some() || cli.dashboard.is_some() {
        let fleet_count = cli.fleet.unwrap_or(18);
        let (host, port_str) = cli
            .listen
            .rsplit_once(':')
            .unwrap_or(("127.0.0.1", "18830"));
        let base_port: u16 = port_str.parse().unwrap_or(18830);
        let root_dir = cli
            .state_file
            .parent()
            .unwrap_or_else(|| std::path::Path::new("/tmp/o1-fleet"));
        let fleet = spawn_o1_fleet(root_dir, host, base_port, fleet_count, user_map.clone()).await?;
        if let Some(ref mf) = cli.fleet_manifest {
            fs::write(mf, serde_json::to_vec_pretty(&fleet.nodes)?)?;
        }
        if let Some(ref dash_addr) = cli.dashboard {
            let dash_state = DashboardState::new(
                fleet.nodes.clone(),
                fleet.engines().to_vec(),
                fleet.radios().to_vec(),
                &user_map,
            );
            let (bound_dash, _jh) = spawn_fleet_dashboard(dash_addr, dash_state).await?;
            println!("O1 Fleet Wire Inspector -> http://{bound_dash}");
            tracing::info!(url = %format!("http://{bound_dash}"), "O1 Fleet Wire Inspector live");
        }
        tracing::info!(
            nodes = fleet.nodes.len(),
            first = ?fleet.nodes.first().map(|n| n.ssh_addr),
            "O1 Fleet Simulator running"
        );
        tokio::signal::ctrl_c().await?;
        return Ok(());
    }

    let engine = DatastoreEngine::open(&cli.state_file, cli.strict_persist_owner)?;
    if let Some(ref ydir) = cli.yang_dir {
        let count = engine.load_yang_dir(ydir)?;
        tracing::info!(dir = %ydir.display(), count, "Loaded additional YANG 1.1 modules");
    }
    if let Some(ref nfile) = cli.nacm_file {
        let cfg: NacmConfig = serde_json::from_str(&fs::read_to_string(nfile)?)?;
        engine.set_nacm_config(cfg);
        tracing::info!(file = %nfile.display(), "Loaded RFC 8341 NACM ruleset");
    }
    if let Some(ref sb_sock) = cli.southbound_sock {
        engine
            .set_southbound(Arc::new(UnixSocketSouthboundBus::new(sb_sock)))
            .await;
        tracing::info!(sock = %sb_sock.display(), "Connected Unix-socket two-phase southbound radio bus");
    }

    engine.spawn_timeout_watcher();
    if let Some(ref ves_url) = cli.ves_endpoint {
        engine.spawn_ves_emitter(ves_url)?;
        tracing::info!(endpoint = %ves_url, "VES notifyMOIChanges emitter enabled");
    }

    if cli.tls_listen.is_some() || cli.call_home.is_some() {
        let cert_p = cli
            .tls_cert
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--tls-cert is required for --tls-listen / --call-home"))?;
        let key_p = cli
            .tls_key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--tls-key is required for --tls-listen / --call-home"))?;
        let ca_p = cli
            .tls_client_ca
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--tls-client-ca is required for --tls-listen / --call-home"))?;
        let acceptor = tls::build_mtls_acceptor_from_files(cert_p, key_p, ca_p)?;

        if let Some(ref tls_addr) = cli.tls_listen {
            let addr = tls_addr.clone();
            let acc = acceptor.clone();
            let eng = engine.clone();
            tracing::info!(tls_listen = %addr, "Starting RFC 7589 NETCONF over mTLS 1.3 listener");
            tokio::spawn(async move {
                if let Err(err) = tls::run_tls_server(&addr, acc, eng).await {
                    tracing::error!(error = %err, "mTLS listener exited");
                }
            });
        }

        if let Some(ref ch_addr) = cli.call_home {
            let addr = ch_addr.clone();
            let acc = acceptor;
            let eng = engine.clone();
            tracing::info!(call_home = %addr, "Initiating RFC 8071 outbound NETCONF Call Home over mTLS 1.3");
            tokio::spawn(async move {
                if let Err(err) = tls::run_call_home_once(&addr, acc, eng).await {
                    tracing::error!(error = %err, "Call Home session exited");
                }
            });
        }
    }

    tracing::info!(listen = %cli.listen, state = %cli.state_file.display(), "Starting o1-netconfd-rs");
    ssh::run_ssh_server(&cli.listen, engine, user_map).await
}
