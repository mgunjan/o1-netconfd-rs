# o1-netconfd-rs

**Embeddable, single-binary Rust O-RAN O1 / M-Plane NETCONF, YANG-Push, NMDA & VES reference server + multi-node 6G testbed simulator** — spanning **Terrestrial O-RAN**, **GPU AI-RAN (`O-CU`/`O-DU`)**, and **6G Release-20/21 Research Sandboxes for Regenerative NTN & ISAC**.

![o1-netconfd-rs Single-Process 6G Fleet Testbed & Mission-Control Visualizer](docs/fig_6g_fleet_visualizer.jpg)

---

## Comparison Across Tested Open-Source Stacks

| Capability | `netopeer2` + `sysrepo` (C) | `Clixon` (C) | **`o1-netconfd-rs` (Rust Reference)** |
| :--- | :--- | :--- | :--- |
| **External C libraries required** | 4 (`libyang`, `sysrepo`, `libssh`, `libnetconf2`) | 2 (`cligen`, `clixon`) | **0** (`cargo add o1-netconfd-rs`) |
| **POSIX `/dev/shm` IPC in K8s GPU pods** | Yes (`/dev/shm/sr_*` locks) | No | **Zero `/dev/shm`** (ACID `redb` + Unix socket) |
| **Multi-node simulator mode** | Separate OS container per node | Separate daemon per node | **Built-in `--fleet <N>` + `--dashboard` in 1 process** |
| **RFC 6241 Confirmed Commit across Restart** | Accepts stale `persist-id` (`T3a`/`T3c`) | Accepts unissued `persist-id` (`T2`/`T5`) | **Algebraic state machine (`7/7` exact in `T1–T6`)** |
| **Causal Write Provenance (`Q2` for AI Agents)** | Optional RFC 6470 only | None | **Per-leaf RFC 7952 `o1p:*` + `tx-id` + W3C `traceparent` + SHA-256 WAL** |
| **RFC 8639 / 8641 YANG-Push + 3GPP VES 7.x** | Plugin required | No | **Built in (`on-change`, `periodic`, `notifyMOIChanges`)** |
| **O-RAN WG11 mTLS 1.3 + Call Home + SPIFFE NACM** | External TLS wrapper | Partial | **Built in (`rustls` TLS 1.3 + `RFC 8071` + `spiffe://` NACM)** |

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

### 2. Launch a 36-Node 6G Multi-Writer Testbed + Live Mission-Control Visualizer

```bash
cargo run --release -- --fleet 36 --dashboard 127.0.0.1:8090 --listen 127.0.0.1:18900
```

Open **`http://127.0.0.1:8090`** to inspect live OS resident memory (`RSS`), per-node `redb` SHA-256 WAL chains, and interactive multi-writer scenarios:
1. **Paired `H1` vs. `H2` Multi-Writer Contention** (shows why `get-config` read-back takes wrong credit while `o1p:*` + RFC 6470 isolate the writer).
2. **6G Regenerative LEO NTN Pass (`urn:o1-6g-sandbox:ntn`):** Ground SMO vs. onboard eclipse power autonomy (`sat-obc`) across `LOS_BLACKOUT` / `AOS_CONNECTED` handovers.
3. **6G ISAC Sensing + Comm (`urn:o1-6g-sandbox:isac`):** Comm SLA controller vs. radar target tracker (`isac-sensing`) sharing PRB guardrails.
4. **`T4` Southbound Radio Fault (`Q3` NMDA):** `<running>` reports `UNLOCKED`, while `<get-data>` on `ds:operational` exposes `DISABLED / FAILED`.

### 3. Connect C++ / Python RAN Stacks (`OCUDU`, `srsRAN`, `OAI`, `Sionna`) via Unix-Socket Sidecar

```bash
python3 examples/ocudu_southbound_agent.py /tmp/ocudu_radio.sock
cargo run --release -- --listen 127.0.0.1:8831 --southbound-sock /tmp/ocudu_radio.sock
```

---

## Standards Scope & Prototype Boundaries

To keep claims transparent for 3GPP, O-RAN, and IETF reviewers:

1. **Normative vs. Candidate 6G Sandbox Namespaces:**
   - O-DU and O-CU NRM profiles (`demo-nrcelldu`, `_3gpp-nr-nrm-nrcelldu`, `_3gpp-nr-nrm-nrcellcu`) model simplified subsets of 3GPP `TS 28.541` attributes (`administrativeState`, plus prototype GPU policy leaves).
   - Regenerative NTN (`o1-exp-ntn`, `urn:o1-6g-sandbox:ntn`) and 6G ISAC (`o1-exp-isac`, `urn:o1-6g-sandbox:isac`) intentionally use **`urn:o1-6g-sandbox:*`** namespaces—they are **forward-looking Release-20/21 research sandboxes** (motivated by 3GPP `TR 32.801-01` and `TR 22.837`), **not** published 3GPP SA5 YANG modules.
2. **Subset YANG 1.1 Validation (`src/yang.rs`):**
   - Validates module namespaces, `container`/`list`/`leaf` hierarchy, mandatory `key` leaves, primitive/enumeration types, and `config false` state-write rejection on self-contained `.yang` files. Full `forge.3gpp.org` `TS 28.541` `import` / `grouping` / `augment` / `must` / `leafref` compilation is tracked on the open roadmap.
3. **Process-Restart Persistence Guarantee:**
   - Mutations commit `state.json.tmp` (`fsync`) and a single ACID `redb` transaction (`state_meta` + SHA-256 `audit_wal`) **before** swapping in-memory `running` state or emitting live `RFC 6470` / `YANG-Push` / `VES` notifications. Tests verify server-process restarts (`SIGKILL`), injected snapshot/`redb` failures, and L4 TCP drops on a healthy filesystem (host power-loss media faults and hardware TPM/DPU WAL signing `#26` are outside current scope).

## Build & Verify

```bash
cargo test --locked
cargo test --features yang-rs --locked
cargo run --example fleet_6g_ntn_isac
cargo build --release --locked
```

## License

Apache-2.0
