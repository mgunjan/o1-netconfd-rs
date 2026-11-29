#!/usr/bin/env python3
"""Reference zero-dependency Python southbound subscriber for `o1-netconfd-rs --southbound-sock`.

Connects C++/Python RAN stacks (`OCUDU`, `srsRAN`, `OpenAirInterface`, `Sionna`, `nextgsim`)
to `o1-netconfd-rs` via a memory-safe two-phase (`validate -> apply -> abort`) Unix-domain socket
without `sysrepo` or POSIX `/dev/shm` shared-memory locks.

Usage:
    python3 examples/ocudu_southbound_agent.py /tmp/ocudu_radio.sock
"""

import json
import os
import socket
import sys


def handle_message(msg: dict) -> dict:
    phase = msg.get("phase")
    if phase == "validate":
        req = msg.get("request", {})
        for ch in req.get("changes", []):
            # Example guardrail: cap 6G ISAC radar sensing budget at <= 50% of PRBs
            prb_pct = ch.get("sensing_prb_budget_pct")
            if prb_pct is not None and int(prb_pct) > 50:
                return {
                    "ok": False,
                    "error": f"ISAC sensingPrbBudgetPct={prb_pct}% exceeds 50% comm SLA guardrail",
                    "operational": [],
                }
        return {"ok": True, "operational": []}

    if phase == "apply":
        req = msg.get("request", {})
        operational = []
        for ch in req.get("changes", []):
            unlocked = ch.get("administrative_state", "UNLOCKED") == "UNLOCKED"
            operational.append(
                {
                    "kind": ch["kind"],
                    "id": ch["id"],
                    "operational_state": "ENABLED" if unlocked else "DISABLED",
                    "availability_status": "IN_SERVICE" if unlocked else "OFF_LINE",
                    "cell_state": "ACTIVE" if unlocked else "IDLE",
                    "origin": "or:dynamic",
                    "slices": [
                        {
                            "snssai": "1-010203",
                            "dl_thp_mbps": "940.0" if unlocked else "0.0",
                            "ul_thp_mbps": "195.0" if unlocked else "0.0",
                            "ran_latency_ms": "2.1",
                            "prb_used_pct": 68 if unlocked else 0,
                            "active_ues": 52 if unlocked else 0,
                        }
                    ],
                }
            )
        return {"ok": True, "operational": operational}

    return {"ok": True, "operational": []}


def main() -> None:
    sock_path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/ocudu_radio.sock"
    if os.path.exists(sock_path):
        os.unlink(sock_path)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(16)
    print(f"[southbound] Listening on {sock_path} (two-phase validate/apply/abort)")
    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                raw = b""
                while not raw.endswith(b"\n"):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                if raw.strip():
                    resp = handle_message(json.loads(raw.decode("utf-8")))
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    finally:
        srv.close()
        if os.path.exists(sock_path):
            os.unlink(sock_path)


if __name__ == "__main__":
    main()
