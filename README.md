# o1-netconfd-rs

**Embeddable, single-binary Rust O-RAN O1 / M-Plane / 6G NETCONF, YANG-Push, NMDA & VES server + multi-node fleet simulator** — built for **Terrestrial O-RAN**, **GPU AI-RAN (`O-CU`/`O-DU`)**, **6G Regenerative NTN (LEO/MEO/GEO)**, and **6G ISAC (Integrated Sensing & Communications)**.

Replace 4 C libraries (`libyang` + `sysrepo` + `libnetconf2` + `netopeer2`) and fragile POSIX `/dev/shm` shared-memory locks with **one memory-safe Rust crate (`o1-netconfd-rs`)** or a **<5 MB sidecar binary** featuring ACID `redb` crash recovery and built-in **AI-agent causal write provenance**.

![o1-netconfd-rs Single-Process 6G Fleet Simulator & Mission-Control Visualizer](docs/fig_6g_fleet_visualizer.jpg)

---

## Why Adopt `o1-netconfd-rs`?

| Capability | `netopeer2` + `sysrepo` (C) | `Clixon` (C) | **`o1-netconfd-rs` (Rust)** |
| :--- | :--- | :--- | :--- |
| **External C libraries required** | 4 (`libyang`, `sysrepo`, `libssh`, `libnetconf2`) | 2 (`cligen`, `clixon`) | **0** (`cargo add o1-netconfd-rs`) |
| **POSIX `/dev/shm` IPC collision in K8s GPU pods** | Yes (`/dev/shm/sr_*` locks) | No | **Zero `/dev/shm`** (ACID `redb` + Unix socket) |
| **RAM per simulated O1 node** | ~80–150 MB | ~25–40 MB | **< 2 MB** (`--fleet 200` runs in one process) |
| **RFC 6241 Confirmed Commit across Restart** | Accepts stale `persist-id` (`T3a`/`T3c`) | Accepts unissued `persist-id` (`T2`/`T5`) | **Algebraic state machine (`7/7` exact)** |
| **Causal Write Provenance (`Q2` for AI Agents)** | Optional RFC 6470 only | None | **Per-leaf RFC 7952 `o1p:*` + `tx-id` + W3C `traceparent` + SHA-256 WAL** |
| **RFC 8639 / 8641 YANG-Push + 3GPP VES 7.x** | Plugin required | No | **Built in (`on-change`, `periodic`, `notifyMOIChanges`)** |
| **O-RAN WG11 mTLS 1.3 + Call Home + SPIFFE NACM** | External TLS wrapper | Partial | **Built in (`rustls` TLS 1.3 + `RFC 8071` + `spiffe://` NACM)** |
| **Built-in 3GPP / O-RAN / 6G YANG 1.1 Profiles** | Bring your own | Bring your own | **O-DU, GPU O-CU, O-RAN M-Plane, 6G NTN, 6G ISAC + Custom `.yang`** |

---

## 30-Second Quickstart

### 1. Embed in Your Rust Application (12 Lines)

```toml
[dependencies]
o1-netconfd-rs = "0.5"
tokio = { version = "1", features = ["full"] }
```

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

Bring your own `.yang` files at runtime with `.with_yang_dir("./yang")` or `.with_yang_module(yang_str)` — `o1-netconfd-rs` automatically validates YANG 1.1 enums/types/keys, persists arbitrary XML subtrees in `redb`, and stamps per-writer `o1p:*` provenance!

### 2. Spin Up a 36-to-100 Node 6G Fleet + Live Mission-Control Visualizer on One Laptop

```bash
cargo run --release -- --fleet 36 --dashboard 127.0.0.1:8090 --listen 127.0.0.1:18900
```

Open **`http://127.0.0.1:8090`** to launch the interactive **6G Fleet Mission-Control Visualizer**:
- Live 3-layer topology across **Regenerative LEO NTN (`NTNFunction`)**, **GPU AI-RAN (`NRCellCU`/`NRCellDU`)**, and **6G ISAC Radar/Comm (`ISACFunction`)** in a single `<25 MB` Rust process (`>99%` RAM reduction vs. `netopeer2/sysrepo` containers).
- One-click stage injectors for **Paired `H1` vs. `H2` Multi-Writer Contention**, **LEO Orbital Eclipse (`sat-obc`) & `AOS` Call-Home Replay**, **`T4` Southbound Radio Failure (`Q3` NMDA)**, and **Pod-Crash Confirmed-Commit Rollback (`T3a`/`T3c`)**, plus a live per-node YANG 1.1 `<operational>` + SHA-256 WAL inspector.

### 3. Connect C++ / Python RAN Stacks (`OCUDU`, `srsRAN`, `OAI`, `Sionna`) via Unix-Socket Sidecar

```bash
# Terminal 1: Start Python / C++ southbound radio subscriber (validate -> apply -> abort)
python3 examples/ocudu_southbound_agent.py /tmp/ocudu_radio.sock

# Terminal 2: Start O1 NETCONF + mTLS + VES sidecar
cargo run --release -- \
  --listen 127.0.0.1:8831 \
  --southbound-sock /tmp/ocudu_radio.sock \
  --ves-endpoint http://127.0.0.1:30417/eventListener/v7
```

See [`deploy/k8s-airan-ntn-isac-sidecar.yaml`](deploy/k8s-airan-ntn-isac-sidecar.yaml) for a ready-to-apply Kubernetes sidecar manifest with SPIFFE CSI workload certificates and zero `/dev/shm` footprint.

---

## Supported 3GPP, O-RAN, IETF & 6G Profiles

- **Terrestrial O-RAN & GPU AI-RAN (`TS 28.541` + WG4 M-Plane):** `NRCellDU`, `GNBCUCPFunction`, `GNBCUUPFunction`, `NRCellCU` (`gpuAcceleratorProfile = AERIAL_CUDA | DOCA_DPU`, `aiRrmPolicyId`), `o-ran-sync`, `writer-origin = o1-client | e2-xapp | gpu-dapp`.
- **6G Non-Terrestrial Networks (`_3gpp-nr-nrm-ntn`, Rel-19/20):** `NTNFunction` (`orbitType = LEO | MEO | GEO | HAPS`, `payloadMode = TRANSPARENT | REGENERATIVE_DU | REGENERATIVE_GNB`, `beamFootprintMode`, `ephemerisEpoch`, `kOffsetMs`), `writer-origin = sat-obc | feeder-handover`, `RFC 8071` outbound Call Home on `AOS`, and `<operational>` `feederLinkState` / `rttMs` / `dopplerShiftHz` / `batterySocPct`.
- **6G Integrated Sensing & Communications (`_3gpp-6g-nrm-isac`, Rel-20 / ETSI ISAC):** `ISACFunction` (`sensingMode = MONOSTATIC | BISTATIC | MULTISTATIC_NTN`, `sensingWaveform = OFDM_JOINT | OTFS | FMCW_HYBRID`, `sensingPrbBudgetPct`, `privacyMaskId`), `writer-origin = isac-sensing`, and `<operational>` `activeTargets` / `rangeResolutionCm` / `velocityResolutionCms` / `sensingConfidencePct`.
- **IETF Management Stack:** `RFC 6241` (`:candidate`, `:confirmed-commit:1.1`, `:validate:1.1`, `:xpath:1.0`), `RFC 6242` (`:base:1.0`/`:base:1.1`), `RFC 6022` (`<get-schema>`), `RFC 6470` + `RFC 5277` (WAL-backed gapless replay), `RFC 7589` (mTLS 1.3), `RFC 7952` (`<with-provenance/>`), `RFC 8071` (Call Home), `RFC 8341` (SPIFFE NACM), `RFC 8342`/`8526` (NMDA `<get-data>` on `ds:operational`), `RFC 8525` (`ietf-yang-library`), and `RFC 8639`/`8641` (YANG-Push).

---

## Operator Persistence & Recovery Guarantee

1. **Authoritative Single-Commit Persistence & Write-Before-Notify:** Southbound `Phase 1: validate` runs before durability; `state.json.tmp` (`fsync`) and a single `redb` ACID write transaction (`state_meta` + SHA-256 `audit_wal`) commit **before** swapping in-memory state, broadcasting `RFC 6470` / `YANG-Push` / `VES` notifications, or invoking southbound `Phase 2: apply`.
2. **Post-Recovery Configuration–Attribution Agreement:** On server-process restart, `DatastoreEngine::open` reconciles `state.redb` vs. `state.json` via monotonic `commit_seq` and atomically rolls back any unconfirmed `PendingCommitState::Pending` with `<changed-by><server/></changed-by>` (`writer-origin = server-rollback`), deterministically rejecting both stale and unissued `persist-id` tokens.
3. **Gapless Subscription Lag Recovery:** Both `RFC 5277` and `RFC 8641` YANG-Push streams automatically recover missed records from the `redb` WAL on `RecvError::Lagged`.

## Build & Verify

```bash
cargo test --locked
cargo test --features yang-rs --locked
cargo run --example fleet_6g_ntn_isac
cargo build --release --locked
```

## License

Apache-2.0
