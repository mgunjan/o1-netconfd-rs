# o1-netconfd-rs

**Embeddable, single-binary Rust O-RAN O1 / M-Plane & 6G (NTN / ISAC) NETCONF, YANG-Push, NMDA & VES reference server** — built to evaluate post-reconnect write attribution, confirmed-commit recovery, session-bound notification replay, and two-phase southbound admission control across terrestrial RAN (`O-DU` / `O-CU`) and 6G research workloads (`NTN` orbital passes & `ISAC` comm-sensing slices).

---

## Comparison Across Tested Open-Source Stacks

| Capability | `netopeer2` + `sysrepo` (C) | `Clixon` (C) | **`o1-netconfd-rs` (Rust Reference)** |
| :--- | :--- | :--- | :--- |
| **External C libraries required** | 4 (`libyang`, `sysrepo`, `libssh`, `libnetconf2`) | 2 (`cligen`, `clixon`) | **0** (`cargo add o1-netconfd-rs`) |
| **Persistence & southbound IPC** | `sysrepo` datastore + plugins | XML datastore + C plugins | **ACID `redb` store + Unix-socket JSON bus** |
| **RFC 6241 Confirmed Commit across Restart** | Accepts stale `persist-id` (`T3a`/`T3c`) | Accepts unissued `persist-id` (`T2`/`T5`) | **Algebraic state machine (`7/7` exact in `T1–T6`)** |
| **Causal Write Provenance (`Q2`)** | Optional RFC 6470 (`session-id=0` on server rollback) | None | **RFC 6470 `<server/>` + RFC 5277 replay + per-leaf RFC 7952 `o1p:*` + SHA-256 WAL** |
| **RFC 8639 / 8641 YANG-Push + 3GPP VES 7.x** | Plugin required | No | **Built in (`on-change`, `periodic`, `notifyMOIChanges`)** |
| **RFC 7589 mTLS 1.3 + RFC 8071 Call Home + NACM** | External TLS wrapper | Partial | **Built in (`rustls` TLS 1.3 + Call Home + `spiffe://` NACM)** |
| **Built-in 6G NTN & ISAC Simulation Engine** | None | None | **Executable Keplerian LEO/MEO/GEO pass, Ka-band Doppler, eclipse autonomy & OFDM ISAC PRB engine (`src/physics_6g.rs`)** |

---

## Quickstart

### 1. Embed in Rust (`O1ServerBuilder`)

```rust
use o1_netconfd_rs::O1ServerBuilder;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    O1ServerBuilder::new("/tmp/o1-state/state.json")
        .strict_persist_owner(true)
        .with_ssh_user("smo", "smopass")
        .ssh_listen("127.0.0.1:8831")
        .build()?
        .serve()
        .await
}
```

### 2. Connect External C++ / Python Radio Stacks via Unix-Socket Sidecar

```bash
python3 examples/ocudu_southbound_agent.py /tmp/ocudu_radio.sock
cargo run --release -- --listen 127.0.0.1:8831 --southbound-sock /tmp/ocudu_radio.sock
```

### 3. Multi-Node O1 + 6G Fleet Simulator & Loopback SSH2 Wire Inspector

```bash
cargo run --release -- --fleet 12 --dashboard 127.0.0.1:8090 --listen 127.0.0.1:18900
```

Spawns isolated `O-DU`, `O-CU`, `6G LEO NTN`, and `6G ISAC` SSH2 NETCONF servers in a single async Rust process. Every scenario button in `--dashboard` opens real loopback SSH2 NETCONF client connections (`russh::client`) to each node's TCP port and evaluates plain `<get-config>` read-back (`M1`/`S1`) against `<create-subscription>` replay + NMDA `<get-data>` (`M4b`/`Q3`) over the wire.

---

## Executable 6G NTN & ISAC Physics (`src/physics_6g.rs`)

Unlike static mockup schemas, `mgunjan-6g-ntn` and `mgunjan-6g-isac` are backed by closed-form models and two-phase (`validate -> apply -> abort`) admission control in `Physics6gSubscriber`:

- **6G NTN (`urn:mgunjan:o1-netconfd-rs:6g-ntn`):**
  - Computes spherical-Earth circular Keplerian slant range $d(\theta)$, horizon elevation $\text{el}(\theta)$, `AOS_CONNECTED` vs `LOS_BLACKOUT` visibility against `minElevationDeg`, two-way propagation RTT, and 20 GHz Ka-band radial-velocity Doppler shift.
  - Enforces physical altitude bounds per orbit regime (`LEO` `160..=2000 km`, `MEO` `2001..=35000 km`, `GEO` `35001..=36500 km`) during Phase-1 `validate()` before `redb` commit.
  - Simulates Earth-umbra eclipse power shedding (`advance_leo_orbital_step`): when `in_eclipse && batterySocPct <= 35`, onboard spacecraft autonomy (`writer-origin="sat-obc"`) locks the payload in `<running>`, creating genuine multi-writer contention against ground SMO sessions during `LOS_BLACKOUT` windows.
- **6G ISAC (`urn:mgunjan:o1-netconfd-rs:6g-isac`):**
  - Computes monostatic/bistatic OFDM radar range resolution $\Delta R = \frac{c}{2 \alpha B \cos(\beta/2)}$, coherent-CPI velocity resolution $\Delta v = \frac{c}{2 f_c T_{\text{cpi}}}$, and remaining eMBB downlink throughput $R_{\text{DL}} = R_{\text{peak}}(1 - \alpha)$.
  - Enforces comm-sensing SLA admission control in Phase-1 `validate()` (rejecting `sensingPrbBudgetPct > 50%` before `redb` commit so communication slices are never starved).

---

## Namespace Hygiene & Prototype Scope

1. **Author-Namespaced Extensions & Schemas (`urn:mgunjan:o1-netconfd-rs:*`):**
   - Standard `urn:ietf:params:*` URNs are advertised **only** for published IETF RFCs (`RFC 6241`, `6022`, `6470`, `5277`, `8341`, `8525`, `8526`, `8639`, `8641`).
   - All custom capabilities (`urn:mgunjan:o1-netconfd-rs:capability:with-provenance:1.0`, `urn:mgunjan:o1-netconfd-rs:capability:txid:1.0`), RFC 7952 provenance annotations (`urn:mgunjan:o1-netconfd-rs:provenance:1.0`), and O-DU/O-CU/6G research models (`mgunjan-nrcelldu`, `mgunjan-nrcellcu`, `mgunjan-6g-ntn`, `mgunjan-6g-isac`, `mgunjan-sync-example`, plus benchmark fixture `urn:demo:o1:nrcelldu`) live in author-owned namespaces so they are never confused with normative 3GPP SA5, O-RAN, or IANA-registered IETF modules.
2. **Subset YANG 1.1 Validation (`src/yang.rs`):**
   - Validates module namespaces, `container`/`list`/`leaf` hierarchy, mandatory `key` leaves, primitive/enumeration types, and `config false` state-write rejection on self-contained `.yang` files. Full `TS 28.541` `import` / `grouping` / `augment` / `must` / `leafref` compilation is outside current prototype scope.
3. **Process-Restart Persistence Boundary:**
   - Mutations commit `state.json.tmp` (`fsync`) and a single ACID `redb` transaction (`state_meta` + SHA-256 `audit_wal`) **before** swapping in-memory `running` state or emitting live `RFC 6470` / `YANG-Push` / `VES` notifications. Tests verify server-process restarts (`SIGKILL`), injected snapshot/`redb` failures, and L4 TCP drops on a healthy filesystem.

## Build & Verify

```bash
cargo test --locked
cargo test --features yang-rs --locked
cargo run --example fleet_o1_multi_cell
cargo build --release --locked
```

## License

Apache-2.0
