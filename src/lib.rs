//! `o1-netconfd-rs` — Memory-safe, crash-consistent Rust O-RAN O1 / M-Plane & 6G (NTN / ISAC)
//! NETCONF server and multi-node fleet simulator with built-in causal write provenance
//! (`RFC 6470`/`5277`/`7952`), YANG 1.1 validation (`RFC 8525`/`6022`), YANG-Push (`RFC 8639`/`8641`),
//! Mutual TLS 1.3 + Call Home + SPIFFE NACM (`RFC 7589`/`8071`/`8341`), and a two-phase NMDA
//! `<operational>` southbound radio & 6G orbital/OFDM physics bus.

pub mod dashboard;
pub mod datastore;
pub mod fault_proxy;
pub mod framing;
pub mod nacm;
pub mod physics_6g;
pub mod rpc;
pub mod sdk;
pub mod southbound;
pub mod ssh;
pub mod tls;
pub mod ves;
pub mod yang;
pub mod yang_push;

pub use physics_6g::{
    advance_leo_orbital_step, IsacWaveformTelemetry, LeoPassTelemetry, OrbitalPassState,
    Physics6gSubscriber,
};
pub use sdk::{spawn_o1_fleet, FleetNodeArchetype, O1Server, O1ServerBuilder, RunningFleet};
