# Southbound Plugin Integration Specification (v1)

`o1-netconfd-rs` exposes a memory-safe, two-phase (`validate -> apply / abort`) southbound bus over a Unix-domain stream socket (`AF_UNIX`, `SOCK_STREAM`) using Newline-Delimited JSON (NDJSON). External RAN stacks, simulators, and E3/dApp adapters connect by listening on the socket path passed to `--southbound-sock`.

Formal machine-readable contract: [`docs/southbound-v1.schema.json`](southbound-v1.schema.json) (JSON Schema Draft 2020-12), matching [`src/southbound.rs`](../src/southbound.rs).

---

## 1. Transport & Framing

- **Socket type:** `AF_UNIX`, `SOCK_STREAM` (the plugin binds and listens; `o1-netconfd-rs` connects as a client).
- **Connection model:** One short-lived connection per phase (`UnixSocketSouthboundBus::roundtrip`). For each phase, `o1-netconfd-rs` connects, writes a single UTF-8 JSON line terminated by `\n`, flushes, reads a single UTF-8 JSON line terminated by `\n`, and closes the stream.
- **Payloads:**
  - Server -> Plugin: [`WireSouthboundMsg`](southbound-v1.schema.json) (`phase`: `"validate" | "apply" | "abort"`).
  - Plugin -> Server: [`WireSouthboundReply`](southbound-v1.schema.json) (`ok`, optional `error`, optional `operational` array).

---

## 2. Two-Phase `validate -> apply / abort` Lifecycle

```text
NETCONF <edit-config target=running> or <commit>
  │
  │  (1) Phase 1: {"phase":"validate","request":...}  [BEFORE redb commit]
  ├──── ok: false (or socket/JSON error) ──▶ {"phase":"abort","tx_id":...,"reason":...}
  │                                          └─▶ NETCONF <rpc-error> (running unchanged)
  │
  ▼  ok: true
Durable atomic persistence (state.json.tmp + redb ACID WAL)
  │
  ├──── persistence error ─────────────────▶ {"phase":"abort","tx_id":...,"reason":...}
  │                                          └─▶ NETCONF <rpc-error>
  │
  ▼  persisted
NETCONF <ok/> returned to client
  │
  │  (2) Phase 2: {"phase":"apply","request":...}     [AFTER redb commit]
  ├──── ok: true  ──▶ ds:operational updated from `operational[]` (RFC 8342 NMDA)
  └──── ok: false ──▶ Scenario T4: running stays committed, ds:operational degraded
                      (operationalState=DISABLED, availabilityStatus=FAILED,
                       cellState=INACTIVE, origin=or:system, last_error=<reason>)
```

Key invariants:
- **`validate` is atomic pre-commit admission control.** Rejecting here leaves `<running>`, `redb`, and RFC 6470 / RFC 5277 notifications untouched.
- **`abort` cleans up staged state.** Called whenever `validate` returns `ok: false` (or fails transport) or if durable `redb` persistence fails after `validate` succeeded.
- **`apply` drives NMDA `ds:operational` (Scenario `T4`).** Because `<running>` is already durably committed, an `apply` failure does **not** roll back `<running>`; instead, `o1-netconfd-rs` marks affected managed functions `DISABLED` / `FAILED` / `INACTIVE` with `last_error` in `ds:operational`.

---

## 3. Exact NDJSON Wire Frames

### 3.1 `validate`

Request (`o1-netconfd-rs` -> plugin):
```json
{"phase":"validate","request":{"tx_id":"tx-sb-1","commit_seq":1,"writer_principal":"smo","session_id":1,"writer_origin":"o1-client","changes":[{"kind":"NRCellDU","id":"cell-1","target_path":"/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']","administrative_state":"UNLOCKED","rrm_policy_id":"policy-embb"}]}}
```

Response — accept:
```json
{"ok":true,"error":null,"operational":[]}
```

Response — reject:
```json
{"ok":false,"error":"RF PRB budget exceeded on cell-1","operational":[]}
```

### 3.2 `apply`

Request (`o1-netconfd-rs` -> plugin):
```json
{"phase":"apply","request":{"tx_id":"tx-sb-1","commit_seq":1,"writer_principal":"smo","session_id":1,"writer_origin":"o1-client","changes":[{"kind":"NRCellDU","id":"cell-1","target_path":"/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']","administrative_state":"UNLOCKED","rrm_policy_id":"policy-embb"}]}}
```

Response — activated with slice PM (`ds:operational` updated with `or:dynamic`):
```json
{"ok":true,"error":null,"operational":[{"kind":"NRCellDU","id":"cell-1","operational_state":"ENABLED","availability_status":"IN_SERVICE","cell_state":"ACTIVE","origin":"or:dynamic","slices":[{"snssai":"1-010203","dl_thp_mbps":"912.4","ul_thp_mbps":"188.0","ran_latency_ms":"2.4","prb_used_pct":71,"active_ues":64}]}]}
```

Response — hardware/RU activation failure (`T4` degraded operational state):
```json
{"ok":false,"error":"RU optical fronthaul LOS fault","operational":[]}
```

> **6G NTN / ISAC extensions:** When `kind` is `"NTNFunction"` or `"ISACFunction"`, `SouthboundChangeItem` may include `orbit_type`, `altitude_km`, `min_elevation_deg`, `beam_footprint_mode`, `sensing_mode`, `bandwidth_mhz`, `carrier_freq_ghz`, and `sensing_prb_budget_pct`. `OperationalStateEntry` may include `ntn` (`NtnOperationalTelemetry`) or `isac` (`IsacOperationalTelemetry`).

### 3.3 `abort`

Request (`o1-netconfd-rs` -> plugin):
```json
{"phase":"abort","tx_id":"tx-sb-1","reason":"RF PRB budget exceeded on cell-1"}
```

Response (`plugin` -> `o1-netconfd-rs`):
```json
{"ok":true,"error":null,"operational":[]}
```

---

## 4. Error Mapping to NETCONF `<rpc-error>`

| Condition | Server Action | NETCONF Reply (`<error-type>` / `<error-tag>`) |
| :--- | :--- | :--- |
| Pre-southbound YANG / edit validation failure | `validate` not called | `<rpc-error>` (`protocol` / `invalid-value`) |
| Datastore lock conflict or NACM denial | `validate` not called | `<rpc-error>` (`protocol` / `lock-denied` or `access-denied`) |
| `If-Match` `tx-id` mismatch or lease conflict | `validate` not called | `<rpc-error>` (`application` / `operation-failed`, `<error-app-tag>txid-mismatch</error-app-tag>` or `lease-priority-conflict`) |
| `validate` returns `ok: false` | Calls `abort(tx_id, reason)`; aborts before `redb` commit | `<rpc-error>` (`application` / `operation-failed`, `<error-message>` = `error` or `"Southbound subscriber rejected validate"`) |
| Socket connect / write / read / JSON parse error during `validate` | Calls `abort(tx_id, reason)`; aborts before `redb` commit | `<rpc-error>` (`application` / `operation-failed`, `<error-message>` = transport error) |
| `redb` / snapshot persistence error after `validate` | Calls `abort(tx_id, err)` | `<rpc-error>` (`application` / `operation-failed`) |
| `apply` returns `ok: false` or fails socket roundtrip | Keeps `<running>` committed; sets `ds:operational` to `DISABLED` / `FAILED` / `INACTIVE` with `last_error` (`T4`) | `<ok/>` |

---

## 5. Connecting Radio Stacks & Control Loops (`--southbound-sock`)

Start your southbound plugin listener first, then launch `o1-netconfd-rs`:

```bash
python3 examples/southbound_echo_plugin.py /tmp/o1-southbound.sock
cargo run --release -- --listen 127.0.0.1:8831 --southbound-sock /tmp/o1-southbound.sock
```

In Kubernetes sidecar deployments (see [`deploy/k8s-o1-sidecar.yaml`](../deploy/k8s-o1-sidecar.yaml)), mount a shared `emptyDir` volume (e.g., `/run/o1-bus`) into both containers and point `--southbound-sock=/run/o1-bus/radio.sock`.

### Stack-Specific Integration Notes

- **OpenAirInterface (OAI):** Run a lightweight sidecar daemon in the OAI gNB/CU/DU pod that accepts `validate`/`apply`/`abort` over `--southbound-sock`. During `validate`, verify cell bandwidth/PRB/policy feasibility (`administrative_state`, `rrm_policy_id`) against the gNB config; during `apply`, trigger OAI cell/slice reconfiguration and return live MAC/RLC slice KPIs in `OperationalStateEntry.slices`.
- **srsRAN / OCUDU:** Connect a Python or C++ shim (see [`examples/ocudu_southbound_agent.py`](../examples/ocudu_southbound_agent.py)) to the srsRAN/OCUDU control interface. Stage candidate cell/RRM changes on `validate`, commit them on `apply` while streaming `operational_state` and `SlicePmMetrics`, and discard staged state on `abort`.
- **MAVERIC:** Attach MAVERIC's scenario controller as the `--southbound-sock` listener. Validate simulated RF/SLA bounds in `validate`, advance or reconfigure simulated `NRCellDU`/`NRCellCU`/`NTNFunction`/`ISACFunction` entities in `apply`, and populate `OperationalStateEntry` (including `slices`, `ntn`, or `isac` telemetry) from the simulator state.
- **`libe3` (E3AP / dApp / xApp Adapter):** Implement a `libe3` agent bridging `o1-netconfd-rs` O1 configuration transactions to E3AP control/indication channels. Inspect `writer_origin` (e.g., `o1-client`, `e2-xapp`, `ran-controller`) and `rrm_policy_id` in `validate` to enforce cross-plane admission control before `redb` commit, push E3 control messages in `apply`, and map E3 telemetry indications back into `OperationalStateEntry` for RFC 8526 `<get-data>`.
