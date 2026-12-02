#!/usr/bin/env python3
"""Reference AF_UNIX NDJSON southbound v1 plugin for `o1-netconfd-rs --southbound-sock`."""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
from typing import Any

VALID_ADMIN_STATES = (None, "LOCKED", "UNLOCKED", "SHUTTINGDOWN")

def _reply(ok: bool, error: str | None = None, operational: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"ok": ok, "error": error, "operational": operational or []}

class SouthboundEchoPlugin:
    """Two-phase (`validate -> apply / abort`) southbound v1 echo handler."""

    def __init__(self) -> None:
        self.validated: dict[str, dict[str, Any]] = {}
        self.applied: list[dict[str, Any]] = []
        self.aborted: list[tuple[str, str]] = []

    def handle_frame(self, msg: dict[str, Any]) -> dict[str, Any]:
        phase = msg.get("phase")
        if phase == "abort":
            tx_id = str(msg.get("tx_id", ""))
            self.validated.pop(tx_id, None)
            self.aborted.append((tx_id, str(msg.get("reason", ""))))
            return _reply(True)
        if phase not in ("validate", "apply"):
            return _reply(False, f"Unsupported southbound phase: {phase!r}")
        req = msg["request"]
        changes = req.get("changes", [])
        if phase == "validate":
            for ch in changes:
                if ch.get("rrm_policy_id") == "REJECT_POLICY":
                    return _reply(False, f"Rejected rrm_policy_id on {ch['id']}")
                if ch.get("administrative_state") not in VALID_ADMIN_STATES:
                    return _reply(False, f"Invalid administrative_state: {ch.get('administrative_state')}")
            self.validated[req["tx_id"]] = req
            return _reply(True)
        if any(ch.get("rrm_policy_id") == "FAIL_APPLY" for ch in changes):
            return _reply(False, "Simulated T4 apply failure")
        self.validated.pop(req["tx_id"], None)
        self.applied.append(req)
        return _reply(True, operational=[self._op_entry(c) for c in changes])

    @staticmethod
    def _op_entry(ch: dict[str, Any]) -> dict[str, Any]:
        up = ch.get("administrative_state", "UNLOCKED") == "UNLOCKED"
        slices = [{"snssai": "1-010203", "dl_thp_mbps": "912.4" if up else "0.0", "ul_thp_mbps": "188.0" if up else "0.0",
                   "ran_latency_ms": "2.4", "prb_used_pct": 68 if up else 0, "active_ues": 52 if up else 0}
                  ] if ch["kind"] in ("NRCellDU", "NRCellCU") else []
        return {"kind": ch["kind"], "id": ch["id"], "operational_state": "ENABLED" if up else "DISABLED",
                "availability_status": "IN_SERVICE" if up else "OFF_LINE", "cell_state": "ACTIVE" if up else "IDLE",
                "origin": "or:dynamic", "slices": slices}


def serve_unix_socket(sock_path: str, plugin: SouthboundEchoPlugin | None = None,
                      stop_event: threading.Event | None = None, ready_event: threading.Event | None = None) -> None:
    """Serve NDJSON southbound v1 frames on `sock_path` until `stop_event` is set."""
    handler = plugin or SouthboundEchoPlugin()
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
        srv.bind(sock_path)
        srv.listen(16)
        srv.settimeout(0.1)
        if ready_event:
            ready_event.set()
        try:
            while not (stop_event and stop_event.is_set()):
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                with conn, conn.makefile("r", encoding="utf-8") as reader:
                    if (line := reader.readline()).strip():
                        conn.sendall((json.dumps(handler.handle_frame(json.loads(line))) + "\n").encode("utf-8"))
        finally:
            if os.path.exists(sock_path):
                os.unlink(sock_path)

if __name__ == "__main__":
    serve_unix_socket(sys.argv[1] if len(sys.argv) > 1 else "/tmp/o1-southbound.sock")
