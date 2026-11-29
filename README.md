# o1-netconfd-rs

A memory-safe, zero-`/dev/shm`, platform-agnostic **Rust O-RAN O1 / M-Plane NETCONF reference server** (`RFC 6241`, `RFC 6242`, `RFC 6470`, `RFC 5277`, `RFC 6022`, `RFC 7589`, `RFC 7952`, `RFC 8071`, `RFC 8341`, `RFC 8342`, `RFC 8525`, `RFC 8526`, `RFC 8639`, `RFC 8641`) demonstrating session-bound change provenance, YANG 1.1 validation, YANG-Push, Mutual TLS 1.3 + Call Home + SPIFFE NACM, and a two-phase NMDA `<operational>` southbound radio bus across server-process restarts and lost replies.

## Operator Persistence & Recovery Guarantee

In this codebase, **process-restart consistency** means:

1. **Authoritative Single-Commit Persistence & Write-Before-Notify (`#12`, `#16`):**
   - Mutations and `NotificationRecord`s are staged in memory first, and validated against the southbound radio subscriber (`Phase 1: validate`) before durability.
   - `state.json.tmp` is written and `fsync`ed, and **a single `redb` ACID write transaction** commits both `state_meta` (`PersistedStore` with monotonic `commit_seq`) and `audit_wal` (`NotificationRecord` SHA-256 hash chain) as the authoritative durability point before renaming `state.json.tmp` -> `state.json` and syncing the parent directory.
   - In-memory `running` state is swapped, live `RFC 6470` / `YANG-Push` / `VES` notifications are broadcast, and southbound `Phase 2: apply` executes **only after** the `redb` transaction commits. If southbound `validate`, snapshot, or `redb` persistence fails before durability, `abort` is signaled, the RPC returns `operation-failed`, `running` is unchanged, and zero live or replayed notifications are emitted.
2. **Post-Recovery Configuration–Attribution Agreement (`#18`):**
   - On server-process restart (`DatastoreEngine::open`), if `state.redb` carries a higher valid `commit_seq` than `state.json`, recovery restores from `state.redb` and re-synchronizes `state.json`.
   - Any unconfirmed `PendingCommitState::Pending` is atomically rolled back to `PendingCommitState::Idle` in a single durable transition while recording `<changed-by><server/></changed-by>` (`writer-origin = server-rollback`), so stale `persist-id` values (`T3a`, `T3c`) and never-issued `persist-id` values (`T2`, `T3b`, `T5`) are deterministically rejected with `invalid-value`.
3. **Gapless Subscription Lag Recovery (`#13`, `#17`):**
   - If a live `RFC 5277` or `RFC 8641` YANG-Push subscriber lags behind a burst on the in-memory broadcast channel (`RecvError::Lagged`), the forwarder recovers missed records (`seq > last_sent_seq`) directly from the persisted WAL in monotonic sequence before resuming live delivery, and emits `<replayComplete/>` if and only if `<startTime>` was requested (`RFC 5277` §3.3.3).

*(Scope note: Tests verify server-process restart and injected snapshot/`redb`/southbound/L4-TCP stream failures on a healthy filesystem; host power-loss / kernel-panic / torn-block media faults are outside scope.)*

## Key Capabilities (`v0.1` – `v0.4` Complete)

- **Algebraic Confirmed-Commit State Machine (`PendingCommitState`):** Eliminates both `netopeer2`'s post-restart stale `persist-id` acceptance (`T3a`, `T3c`) and `Clixon`'s acceptance of unissued `persist-id` values when no confirmed commit is pending (`RFC 6241` §8.4.1 / Appendix C vs. §8.4.5.1).
- **Per-Leaf RFC 7952 Provenance + IETF `tx-id` / W3C `traceparent` (`#1`):** Tracks `LeafProvenance` (`owner_principal`, `owner_session_id`, `writer_origin`, `tx_id`, `traceparent`, `updated_at`), echoes `tx-id` on `<rpc-reply>`, and supports `<get-config><with-provenance/></get-config>` (`urn:o1:provenance:1.0`, `o1p:*` attributes).
- **Tamper-Evident SHA-256 Hash-Chained WAL (`#2`):** Links every `NotificationRecord` with `seq`, `prev_hash`, and `entry_hash` in `redb`. Verify via `--verify-audit-chain` or `<verify-provenance-chain/>`.
- **3GPP TS 28.532 `notifyMOIChanges` VES 7.x Emitter (`#3`):** `--ves-endpoint <http://host:port/eventListener/v7>` emits standard VES `stndDefined` `notifyMOIChanges` JSON enriched with `writerPrincipal`, `sessionId`, `writerOrigin`, `txId`, `traceparent`, and `auditEntryHash`.
- **YANG 1.1 Schema Validation, `:xpath:1.0`, `ietf-yang-library`, & `<get-schema>` (`#4`):** Bundles 3GPP `TS 28.541` (`demo-nrcelldu`, `_3gpp-nr-nrm-nrcellcu`), O-RAN WG4 M-Plane (`o-ran-sync`), and IETF YANG 1.1 schemas (`--yang-dir`, `--features yang-rs`), supporting `<validate/>`, XPath/subtree filtering, `RFC 8525` `<yang-library>`, and `RFC 6022` `<get-schema>`.
- **RFC 8639 / RFC 8641 YANG-Push Subscriptions (`#5`):** Supports `<establish-subscription>`, `<modify-subscription>`, and `<delete-subscription>` (`on-change` with `sync-on-start` / `dampening-period` and `periodic`), emitting `<push-change-update>` (`yang-patch` + causal writer provenance) and `<push-update>` for AI-RAN rApps and 3GPP NWDAF.
- **O-RAN WG11 mTLS 1.3 (`RFC 7589`), Outbound Call Home (`RFC 8071`), & SPIFFE Path-Level NACM (`RFC 8341`, `#6`):** `--tls-listen` and `--call-home` authenticate client X.509 certificates via `rustls` TLS 1.3 and map ETSI GR ZSM 020 SPIFFE SVIDs (`spiffe://...`) into path- and RPC-level `RFC 8341` NACM rules (`--nacm-file`).
- **Two-Phase Southbound Radio/Simulator Bus + RFC 8342 NMDA `<operational>` (`#7`):** Replaces `/dev/shm` IPC with a memory-safe Unix-domain socket (`--southbound-sock`) two-phase (`validate -> apply -> abort`) protocol for `OCUDU` / `nextgsim`, exposing `operationalState`, `availabilityStatus`, `cellState`, and slice PM counters via `RFC 8526` `<get-data>` on `ds:operational` (closing `T4` / `Q3` end-to-end).
- **3GPP TS 28.541 O-CU & GPU AI-RAN Sidecar Profile (`#8`):** Supports `<GNBCUCPFunction>`, `<GNBCUUPFunction>`, and `<NRCellCU>` alongside `<NRCellDU>` (`administrativeState`, `gpuAcceleratorProfile` [`NONE` | `AERIAL_CUDA` | `DOCA_DPU`], `aiRrmPolicyId`).

## Build & Test

```bash
cargo test --locked
cargo test --features yang-rs --locked
cargo build --release --locked
./target/release/o1-netconfd-rs --listen 127.0.0.1:8831 --state-file /tmp/o1-netconfd-rs/state.json
```
