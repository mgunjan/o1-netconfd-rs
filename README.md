# o1-netconfd-rs

**Embeddable, single-binary Rust O-RAN O1 / M-Plane NETCONF, YANG-Push, NMDA & VES reference server** — built to evaluate post-reconnect write attribution, confirmed-commit recovery, and session-bound notification replay across concurrent RAN writers and server restarts.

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

### 3. Multi-Node Fleet Simulator & Loopback SSH2 Wire Inspector

```bash
cargo run --release -- --fleet 12 --dashboard 127.0.0.1:8090 --listen 127.0.0.1:18900
```

Every scenario button in `--dashboard` opens real loopback SSH2 NETCONF client connections (`russh::client`) to the target node's TCP port and evaluates both plain `<get-config>` read-back (`M1`/`S1`) and `<create-subscription>` replay + NMDA `<get-data>` (`M4b`/`Q3`) over the wire.

---

## Namespace Hygiene & Prototype Scope

1. **Author-Namespaced Extensions & Schemas (`urn:mgunjan:o1-netconfd-rs:*`):**
   - Standard `urn:ietf:params:*` URNs are advertised **only** for published IETF RFCs (`RFC 6241`, `6022`, `6470`, `5277`, `8341`, `8525`, `8526`, `8639`, `8641`).
   - All custom capabilities (`urn:mgunjan:o1-netconfd-rs:capability:with-provenance:1.0`, `urn:mgunjan:o1-netconfd-rs:capability:txid:1.0`), RFC 7952 provenance annotations (`urn:mgunjan:o1-netconfd-rs:provenance:1.0`), and simplified O-DU/O-CU/sync test models (`mgunjan-nrcelldu`, `mgunjan-nrcellcu`, `mgunjan-sync-example`, plus benchmark fixture `urn:demo:o1:nrcelldu`) live in author-owned namespaces so they are never confused with normative 3GPP SA5, O-RAN, or IANA-registered IETF modules.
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
