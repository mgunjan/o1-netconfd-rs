"""Tests for Southbound v1 JSON Schema, reference echo plugin, and live NETCONF roundtrip."""
from __future__ import annotations

import ast
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "docs" / "southbound-v1.schema.json"
PLUGIN_PATH = REPO_ROOT / "examples" / "southbound_echo_plugin.py"
SPEC_PATH = REPO_ROOT / "docs" / "SOUTHBOUND_PLUGIN_SPEC.md"

sys.path.insert(0, str(REPO_ROOT / "examples"))
from southbound_echo_plugin import SouthboundEchoPlugin, serve_unix_socket  # noqa: E402

try:
    from ncclient import manager as nc_manager
    from ncclient.operations import RPCError
    from ncclient.xml_ import to_ele
    NCCLIENT_AVAILABLE = True
except ImportError:
    nc_manager = None  # type: ignore[assignment]
    RPCError = Exception  # type: ignore[assignment,misc]
    to_ele = None  # type: ignore[assignment]
    NCCLIENT_AVAILABLE = False


def find_o1_netconfd_binary() -> Path | None:
    """Locate `o1-netconfd-rs` binary without hardcoded user paths."""
    env_bin = os.environ.get("O1_NETCONFD_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    which_bin = shutil.which("o1-netconfd-rs")
    if which_bin:
        return Path(which_bin)
    candidates = [
        REPO_ROOT / "target" / "release" / "o1-netconfd-rs",
        REPO_ROOT / "target" / "debug" / "o1-netconfd-rs",
    ]
    if REPO_ROOT.parent.name == ".worktrees":
        parent_repo = REPO_ROOT.parent.parent
        candidates.extend([
            parent_repo / "target" / "release" / "o1-netconfd-rs",
            parent_repo / "target" / "debug" / "o1-netconfd-rs",
        ])
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


O1_BIN = find_o1_netconfd_binary()


def validate_against_schema(instance: Any, schema: dict[str, Any], root: dict[str, Any], path: str = "$") -> None:
    """Minimal Draft 2020-12 structural validator for `docs/southbound-v1.schema.json`."""
    if "$ref" in schema:
        ref = schema["$ref"]
        assert ref.startswith("#/$defs/"), f"Unsupported ref {ref}"
        target = root["$defs"][ref.split("/", 2)[2]]
        validate_against_schema(instance, target, root, path)
        return
    if "allOf" in schema:
        for sub in schema["allOf"]:
            validate_against_schema(instance, sub, root, path)
        return
    if "anyOf" in schema:
        errors: list[str] = []
        for sub in schema["anyOf"]:
            try:
                validate_against_schema(instance, sub, root, path)
                return
            except AssertionError as exc:
                errors.append(str(exc))
        raise AssertionError(f"{path}: failed anyOf: {errors}")
    if "oneOf" in schema:
        matches = 0
        for sub in schema["oneOf"]:
            try:
                validate_against_schema(instance, sub, root, path)
                matches += 1
            except AssertionError:
                pass
        if matches != 1:
            raise AssertionError(f"{path}: expected exactly 1 oneOf match, got {matches}")
        return
    if "const" in schema:
        assert instance == schema["const"], f"{path}: expected const {schema['const']!r}, got {instance!r}"
    if "enum" in schema:
        assert instance in schema["enum"], f"{path}: {instance!r} not in enum {schema['enum']}"
    if "type" in schema:
        allowed = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        type_ok = any(
            (t == "null" and instance is None)
            or (t == "boolean" and isinstance(instance, bool))
            or (t == "integer" and isinstance(instance, int) and not isinstance(instance, bool))
            or (t == "string" and isinstance(instance, str))
            or (t == "array" and isinstance(instance, list))
            or (t == "object" and isinstance(instance, dict))
            for t in allowed
        )
        assert type_ok, f"{path}: expected {allowed}, got {type(instance).__name__}"
    if isinstance(instance, int) and not isinstance(instance, bool):
        if "minimum" in schema:
            assert instance >= schema["minimum"], f"{path}: {instance} < minimum {schema['minimum']}"
        if "maximum" in schema:
            assert instance <= schema["maximum"], f"{path}: {instance} > maximum {schema['maximum']}"
    if isinstance(instance, str) and "minLength" in schema:
        assert len(instance) >= schema["minLength"], f"{path}: string shorter than {schema['minLength']}"
    if isinstance(instance, list) and "items" in schema:
        for idx, item in enumerate(instance):
            validate_against_schema(item, schema["items"], root, f"{path}[{idx}]")
    if isinstance(instance, dict):
        for req in schema.get("required", []):
            assert req in instance, f"{path}: missing required key {req!r}"
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(instance) - set(props)
            assert not extra, f"{path}: unexpected properties {sorted(extra)}"
        for key, val in instance.items():
            if key in props:
                validate_against_schema(val, props[key], root, f"{path}.{key}")


def send_ndjson(sock_path: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Send one NDJSON request over AF_UNIX and decode one NDJSON reply."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
        cli.settimeout(5.0)
        cli.connect(sock_path)
        cli.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        with cli.makefile("r", encoding="utf-8") as reader:
            line = reader.readline()
    assert line.strip(), "Empty reply from southbound socket"
    return json.loads(line)


class TestSouthboundV1Schema(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_schema_draft_and_definitions(self) -> None:
        self.assertEqual(self.schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        expected_defs = {
            "ManagedFunctionKind",
            "SlicePmMetrics",
            "NtnOperationalTelemetry",
            "IsacOperationalTelemetry",
            "OperationalStateEntry",
            "SouthboundChangeItem",
            "SouthboundTxRequest",
            "ValidateRequest",
            "ApplyRequest",
            "AbortRequest",
            "WireSouthboundMsg",
            "WireSouthboundReply",
            "ValidateResponse",
            "ApplyResponse",
            "AbortResponse",
        }
        self.assertTrue(expected_defs.issubset(self.schema["$defs"].keys()))
        self.assertTrue(SPEC_PATH.is_file())

    def test_validate_apply_abort_frames_against_schema(self) -> None:
        tx_req = {
            "tx_id": "tx-1",
            "commit_seq": 1,
            "writer_principal": "smo",
            "session_id": 7,
            "writer_origin": "o1-client",
            "changes": [
                {
                    "kind": "NRCellDU",
                    "id": "cell-1",
                    "target_path": "/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']",
                    "administrative_state": "UNLOCKED",
                    "rrm_policy_id": "policy-a",
                },
                {
                    "kind": "NTNFunction",
                    "id": "ntn-1",
                    "target_path": "/mgunjan-6g-ntn:ManagedElement/NTNFunction[id='ntn-1']",
                    "orbit_type": "LEO",
                    "altitude_km": 550,
                    "min_elevation_deg": 10,
                    "beam_footprint_mode": "EARTH_FIXED",
                },
                {
                    "kind": "ISACFunction",
                    "id": "isac-1",
                    "target_path": "/mgunjan-6g-isac:ManagedElement/ISACFunction[id='isac-1']",
                    "sensing_mode": "MONOSTATIC",
                    "bandwidth_mhz": 400,
                    "carrier_freq_ghz": 28,
                    "sensing_prb_budget_pct": 25,
                },
            ],
        }
        frames = [
            ("ValidateRequest", {"phase": "validate", "request": tx_req}),
            ("ApplyRequest", {"phase": "apply", "request": tx_req}),
            ("AbortRequest", {"phase": "abort", "tx_id": "tx-1", "reason": "validate failed"}),
            ("ValidateResponse", {"ok": True, "error": None, "operational": []}),
            ("ValidateResponse", {"ok": False, "error": "PRB exceeded", "operational": []}),
            (
                "ApplyResponse",
                {
                    "ok": True,
                    "error": None,
                    "operational": [
                        {
                            "kind": "NRCellDU",
                            "id": "cell-1",
                            "operational_state": "ENABLED",
                            "availability_status": "IN_SERVICE",
                            "cell_state": "ACTIVE",
                            "origin": "or:dynamic",
                            "slices": [
                                {
                                    "snssai": "1-010203",
                                    "dl_thp_mbps": "912.4",
                                    "ul_thp_mbps": "188.0",
                                    "ran_latency_ms": "2.4",
                                    "prb_used_pct": 68,
                                    "active_ues": 52,
                                }
                            ],
                        },
                        {
                            "kind": "NTNFunction",
                            "id": "ntn-1",
                            "operational_state": "ENABLED",
                            "availability_status": "IN_SERVICE",
                            "cell_state": "ACTIVE",
                            "origin": "or:dynamic",
                            "slices": [],
                            "ntn": {
                                "feeder_link_state": "AOS_CONNECTED",
                                "elevation_deg": "42.5",
                                "slant_range_km": 780,
                                "rtt_ms": 6,
                                "doppler_shift_hz": "+120400",
                                "battery_soc_pct": 91,
                            },
                        },
                        {
                            "kind": "ISACFunction",
                            "id": "isac-1",
                            "operational_state": "ENABLED",
                            "availability_status": "IN_SERVICE",
                            "cell_state": "ACTIVE",
                            "origin": "or:dynamic",
                            "slices": [],
                            "isac": {
                                "range_resolution_cm": 150,
                                "velocity_resolution_cms": 27,
                                "comm_dl_thp_mbps": "2535.0",
                                "tracked_targets": 3,
                            },
                        },
                    ],
                },
            ),
            ("AbortResponse", {"ok": True, "operational": []}),
        ]
        for def_name, frame in frames:
            validate_against_schema(frame, self.schema, self.schema)
            validate_against_schema(frame, {"$ref": f"#/$defs/{def_name}"}, self.schema)

        with self.assertRaises(AssertionError):
            validate_against_schema({"phase": "unknown", "tx_id": "x"}, self.schema, self.schema)


class TestSouthboundEchoPluginSocket(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.tmpdir = tempfile.TemporaryDirectory()
        self.sock_path = os.path.join(self.tmpdir.name, "echo.sock")
        self.plugin = SouthboundEchoPlugin()
        self.stop_event = threading.Event()
        ready = threading.Event()
        self.thread = threading.Thread(
            target=serve_unix_socket,
            args=(self.sock_path, self.plugin, self.stop_event, ready),
            daemon=True,
        )
        self.thread.start()
        self.assertTrue(ready.wait(timeout=3.0))

    def tearDown(self) -> None:
        self.stop_event.set()
        self.thread.join(timeout=3.0)
        self.tmpdir.cleanup()

    def test_plugin_line_count_and_stdlib_only(self) -> None:
        src = PLUGIN_PATH.read_text(encoding="utf-8")
        self.assertLess(len(src.splitlines()), 90)
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], sys.stdlib_module_names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertIn(node.module.split(".")[0], sys.stdlib_module_names)

    def test_af_unix_validate_apply_abort_roundtrip(self) -> None:
        base_req = {
            "tx_id": "tx-echo-1",
            "commit_seq": 1,
            "writer_principal": "smo",
            "session_id": 1,
            "writer_origin": "o1-client",
            "changes": [
                {
                    "kind": "NRCellDU",
                    "id": "cell-1",
                    "target_path": "/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']",
                    "administrative_state": "UNLOCKED",
                    "rrm_policy_id": "policy-ok",
                }
            ],
        }
        val_req = {"phase": "validate", "request": base_req}
        validate_against_schema(val_req, self.schema, self.schema)
        val_reply = send_ndjson(self.sock_path, val_req)
        validate_against_schema(val_reply, {"$ref": "#/$defs/ValidateResponse"}, self.schema)
        self.assertTrue(val_reply["ok"])
        self.assertIn("tx-echo-1", self.plugin.validated)

        apply_req = {"phase": "apply", "request": base_req}
        validate_against_schema(apply_req, self.schema, self.schema)
        apply_reply = send_ndjson(self.sock_path, apply_req)
        validate_against_schema(apply_reply, {"$ref": "#/$defs/ApplyResponse"}, self.schema)
        self.assertTrue(apply_reply["ok"])
        self.assertEqual(len(apply_reply["operational"]), 1)
        self.assertEqual(apply_reply["operational"][0]["operational_state"], "ENABLED")
        self.assertEqual(apply_reply["operational"][0]["slices"][0]["snssai"], "1-010203")
        self.assertEqual(len(self.plugin.applied), 1)

        bad_req = json.loads(json.dumps(base_req))
        bad_req["tx_id"] = "tx-echo-reject"
        bad_req["changes"][0]["rrm_policy_id"] = "REJECT_POLICY"
        rej_reply = send_ndjson(self.sock_path, {"phase": "validate", "request": bad_req})
        validate_against_schema(rej_reply, {"$ref": "#/$defs/ValidateResponse"}, self.schema)
        self.assertFalse(rej_reply["ok"])
        self.assertIn("Rejected", rej_reply["error"])

        abort_req = {"phase": "abort", "tx_id": "tx-echo-reject", "reason": rej_reply["error"]}
        validate_against_schema(abort_req, self.schema, self.schema)
        abort_reply = send_ndjson(self.sock_path, abort_req)
        validate_against_schema(abort_reply, {"$ref": "#/$defs/AbortResponse"}, self.schema)
        self.assertTrue(abort_reply["ok"])
        self.assertEqual(self.plugin.aborted, [("tx-echo-reject", rej_reply["error"])])

    def test_cli_entrypoint_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as cli_dir:
            cli_sock = os.path.join(cli_dir, "cli.sock")
            with subprocess.Popen(
                [sys.executable, str(PLUGIN_PATH), cli_sock],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as proc:
                try:
                    deadline = time.monotonic() + 5.0
                    while not os.path.exists(cli_sock) and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertTrue(os.path.exists(cli_sock))
                    reply = send_ndjson(cli_sock, {"phase": "abort", "tx_id": "tx-cli", "reason": "smoke"})
                    self.assertTrue(reply["ok"])
                finally:
                    proc.terminate()
                    proc.wait(timeout=5)


@unittest.skipUnless(
    NCCLIENT_AVAILABLE and O1_BIN is not None,
    "Requires compiled o1-netconfd-rs binary and ncclient",
)
class TestLiveO1NetconfdSouthbound(unittest.TestCase):
    def setUp(self) -> None:
        assert O1_BIN is not None
        self.tmpdir = tempfile.TemporaryDirectory()
        self.sock_path = os.path.join(self.tmpdir.name, "live-sb.sock")
        self.state_path = os.path.join(self.tmpdir.name, "state.json")
        self.plugin = SouthboundEchoPlugin()
        self.stop_event = threading.Event()
        ready = threading.Event()
        self.sb_thread = threading.Thread(
            target=serve_unix_socket,
            args=(self.sock_path, self.plugin, self.stop_event, ready),
            daemon=True,
        )
        self.sb_thread.start()
        self.assertTrue(ready.wait(timeout=3.0))

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]

        self.proc = subprocess.Popen(
            [
                str(O1_BIN),
                "--listen", f"127.0.0.1:{self.port}",
                "--state-file", self.state_path,
                "--southbound-sock", self.sock_path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
                self.fail(f"o1-netconfd-rs exited early: {err}")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            self.fail("Timed out waiting for o1-netconfd-rs SSH port")

    def tearDown(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
        self.stop_event.set()
        self.sb_thread.join(timeout=3.0)
        self.tmpdir.cleanup()

    def test_live_ncclient_validate_reject_apply_and_t4_degraded(self) -> None:
        assert nc_manager is not None and to_ele is not None
        with nc_manager.connect(
            host="127.0.0.1",
            port=self.port,
            username="smo",
            password="smopass",
            hostkey_verify=False,
            allow_agent=False,
            look_for_keys=False,
            timeout=10,
        ) as mgr:
            # 1. Phase-1 validate rejection -> NETCONF <rpc-error> + southbound abort
            reject_cfg = (
                '<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                '<managed-element xmlns="urn:demo:o1:nrcelldu">'
                "<NRCellDU><id>cell-1</id><attributes>"
                "<administrativeState>UNLOCKED</administrativeState>"
                "<rrmPolicyId>REJECT_POLICY</rrmPolicyId>"
                "</attributes></NRCellDU></managed-element></config>"
            )
            with self.assertRaises(RPCError) as ctx:
                mgr.edit_config(target="running", config=reject_cfg)
            self.assertEqual(ctx.exception.tag, "operation-failed")
            self.assertEqual(ctx.exception.type, "application")
            self.assertGreaterEqual(len(self.plugin.aborted), 1)

            # 2. Happy-path two-phase commit -> NMDA ds:operational shows ENABLED + slicePm
            ok_cfg = (
                '<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                '<managed-element xmlns="urn:demo:o1:nrcelldu">'
                "<NRCellDU><id>cell-1</id><attributes>"
                "<administrativeState>UNLOCKED</administrativeState>"
                "<rrmPolicyId>policy-embb</rrmPolicyId>"
                "</attributes></NRCellDU></managed-element></config>"
            )
            reply = mgr.edit_config(target="running", config=ok_cfg)
            self.assertTrue(reply.ok)
            self.assertGreaterEqual(len(self.plugin.applied), 1)

            nmda_req = to_ele(
                '<get-data xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-nmda" '
                'xmlns:ds="urn:ietf:params:xml:ns:yang:ietf-datastores">'
                "<datastore>ds:operational</datastore>"
                "<xpath-filter>//NRCellDU[id='cell-1']</xpath-filter>"
                "</get-data>"
            )
            op_xml = mgr.dispatch(nmda_req).xml
            self.assertIn("<operationalState>ENABLED</operationalState>", op_xml)
            self.assertIn("<dlThpMbps>912.4</dlThpMbps>", op_xml)

            # 3. Scenario T4: apply fails after commit -> <ok/> returned, ds:operational degraded
            t4_cfg = (
                '<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                '<managed-element xmlns="urn:demo:o1:nrcelldu">'
                "<NRCellDU><id>cell-2</id><attributes>"
                "<administrativeState>UNLOCKED</administrativeState>"
                "<rrmPolicyId>FAIL_APPLY</rrmPolicyId>"
                "</attributes></NRCellDU></managed-element></config>"
            )
            t4_reply = mgr.edit_config(target="running", config=t4_cfg)
            self.assertTrue(t4_reply.ok)
            nmda_t4 = to_ele(
                '<get-data xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-nmda" '
                'xmlns:ds="urn:ietf:params:xml:ns:yang:ietf-datastores">'
                "<datastore>ds:operational</datastore>"
                "<xpath-filter>//NRCellDU[id='cell-2']</xpath-filter>"
                "</get-data>"
            )
            t4_xml = mgr.dispatch(nmda_t4).xml
            self.assertIn("<operationalState>DISABLED</operationalState>", t4_xml)
            self.assertIn("<availabilityStatus>FAILED</availabilityStatus>", t4_xml)


if __name__ == "__main__":
    unittest.main()
