"""Standalone ncclient SSH2 interoperability and concurrency suite for o1-netconfd-rs.

Discovers the server binary from:
  1. RUST_NETCONFD_BIN environment variable
  2. <repo_root>/target/release/o1-netconfd-rs
  3. <repo_root>/target/debug/o1-netconfd-rs

Auto-skips cleanly when `ncclient` is not installed or no binary has been built.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    from ncclient import manager
    from ncclient.operations import RPCError
    from ncclient.xml_ import to_ele

    NCCLIENT_AVAILABLE = True
except ImportError:
    manager = None  # type: ignore[assignment]
    RPCError = Exception  # type: ignore[assignment,misc]
    to_ele = None  # type: ignore[assignment]
    NCCLIENT_AVAILABLE = False

NETCONF_BASE_NS = "urn:ietf:params:xml:ns:netconf:base:1.0"
NRCELDU_NS = "urn:demo:o1:nrcelldu"
PROVENANCE_NS = "urn:mgunjan:o1-netconfd-rs:provenance:1.0"

REPO_ROOT = Path(__file__).resolve().parent.parent


def discover_binary() -> Path:
    env_bin = os.environ.get("RUST_NETCONFD_BIN")
    if env_bin:
        candidate = Path(env_bin)
        if not candidate.is_file():
            raise FileNotFoundError(f"RUST_NETCONFD_BIN does not exist: {candidate}")
        return candidate

    for rel in ("target/release/o1-netconfd-rs", "target/debug/o1-netconfd-rs"):
        candidate = REPO_ROOT / rel
        if candidate.is_file():
            return candidate

    which_bin = shutil.which("o1-netconfd-rs")
    if which_bin:
        return Path(which_bin)

    raise unittest.SkipTest(
        "o1-netconfd-rs binary not found; set RUST_NETCONFD_BIN or run `cargo build`"
    )


def allocate_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class ManagedNetconfServer:
    """Lifecycle wrapper for an isolated o1-netconfd-rs SSH2 subprocess."""

    def __init__(self, binary: Path, extra_users: list[str] | None = None) -> None:
        self.binary = binary
        self.port = allocate_free_port()
        self.tmpdir = tempfile.TemporaryDirectory(prefix="o1-ncclient-interop-")
        self.state_file = Path(self.tmpdir.name) / "state.json"
        self.log_file_path = Path(self.tmpdir.name) / "server.log"
        self._log_fh = None
        self.proc: subprocess.Popen[bytes] | None = None
        self.users = ["smo:smopass", "ops2:ops2pass"] + (extra_users or [])

    def __enter__(self) -> ManagedNetconfServer:
        cmd = [
            str(self.binary),
            "--listen",
            f"127.0.0.1:{self.port}",
            "--state-file",
            str(self.state_file),
        ]
        for user in self.users:
            cmd.extend(["--user", user])

        self._log_fh = open(self.log_file_path, "wb")
        self.proc = subprocess.Popen(
            cmd,
            stdout=self._log_fh,
            stderr=subprocess.STDOUT,
            cwd=str(REPO_ROOT),
        )
        self._wait_ready(timeout_s=10.0)
        return self

    def _wait_ready(self, timeout_s: float) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self.proc is not None and self.proc.poll() is not None:
                logs = self.read_logs()
                raise RuntimeError(
                    f"o1-netconfd-rs exited prematurely with code {self.proc.returncode}:\n{logs}"
                )
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        logs = self.read_logs()
        raise TimeoutError(
            f"Timed out waiting for o1-netconfd-rs on 127.0.0.1:{self.port}:\n{logs}"
        )

    def read_logs(self) -> str:
        if self._log_fh is not None and not self._log_fh.closed:
            self._log_fh.flush()
        if self.log_file_path.exists():
            return self.log_file_path.read_text(encoding="utf-8", errors="replace")
        return ""

    def connect(self, username: str = "smo", password: str = "smopass", timeout: int = 15):
        return manager.connect(
            host="127.0.0.1",
            port=self.port,
            username=username,
            password=password,
            hostkey_verify=False,
            allow_agent=False,
            look_for_keys=False,
            timeout=timeout,
        )

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        exit_code = None
        if self.proc is not None:
            exit_code = self.proc.poll()
            if exit_code is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
        if self._log_fh is not None:
            self._log_fh.close()
        logs = self.read_logs()
        self.tmpdir.cleanup()
        if exc_type is None:
            if exit_code is not None:
                raise AssertionError(
                    f"Server exited unexpectedly during test (code={exit_code}):\n{logs}"
                )
            if "panicked at" in logs:
                raise AssertionError(f"Server panic detected in logs:\n{logs}")


def _cell_config_xml(
    cell_id: str = "cell-1",
    admin_state: str | None = None,
    rrm_policy_id: str | None = None,
    if_match: str | None = None,
    tx_id: str | None = None,
    writer_origin: str | None = None,
    priority: int | None = None,
) -> str:
    root_attrs = [f'xmlns="{NRCELDU_NS}"', f'xmlns:o1p="{PROVENANCE_NS}"']
    if tx_id is not None:
        root_attrs.append(f'o1p:tx-id="{tx_id}"')
    if writer_origin is not None:
        root_attrs.append(f'o1p:writer-origin="{writer_origin}"')
    if priority is not None:
        root_attrs.append(f'o1p:priority="{priority}"')

    cell_attr = f' o1p:if-match="{if_match}"' if if_match is not None else ""
    leaf_xml = []
    if admin_state is not None:
        leaf_xml.append(f"<administrativeState>{admin_state}</administrativeState>")
    if rrm_policy_id is not None:
        leaf_xml.append(f"<rrmPolicyId>{rrm_policy_id}</rrmPolicyId>")

    return (
        "<config>"
        f'<managed-element {" ".join(root_attrs)}>'
        f"<NRCellDU{cell_attr}>"
        f"<id>{cell_id}</id>"
        f"<attributes>{''.join(leaf_xml)}</attributes>"
        "</NRCellDU>"
        "</managed-element>"
        "</config>"
    )


def _find_cell_fields(reply_xml: str, cell_id: str = "cell-1") -> dict[str, str | None]:
    root = ET.fromstring(reply_xml)
    for cell in root.iter(f"{{{NRCELDU_NS}}}NRCellDU"):
        cid_el = cell.find(f"{{{NRCELDU_NS}}}id")
        if cid_el is not None and cid_el.text == cell_id:
            attrs = cell.find(f"{{{NRCELDU_NS}}}attributes")
            if attrs is None:
                continue
            admin_el = attrs.find(f"{{{NRCELDU_NS}}}administrativeState")
            rrm_el = attrs.find(f"{{{NRCELDU_NS}}}rrmPolicyId")
            tx_attr_key = f"{{{PROVENANCE_NS}}}tx-id"
            owner_attr_key = f"{{{PROVENANCE_NS}}}owner"
            return {
                "administrativeState": admin_el.text if admin_el is not None else None,
                "rrmPolicyId": rrm_el.text if rrm_el is not None else None,
                "admin_tx_id": admin_el.attrib.get(tx_attr_key) if admin_el is not None else None,
                "rrm_tx_id": rrm_el.attrib.get(tx_attr_key) if rrm_el is not None else None,
                "rrm_owner": rrm_el.attrib.get(owner_attr_key) if rrm_el is not None else None,
            }
    raise AssertionError(f"NRCellDU '{cell_id}' not found in reply:\n{reply_xml}")


def _get_config_with_provenance(sess, source: str = "running") -> str:
    rpc_el = to_ele(
        f'<get-config xmlns="{NETCONF_BASE_NS}">'
        f"<source><{source}/></source>"
        "<with-provenance/>"
        "</get-config>"
    )
    return sess.dispatch(rpc_el).xml


@unittest.skipUnless(NCCLIENT_AVAILABLE, "ncclient package is not installed")
class NcclientInteropTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.binary = discover_binary()

    def test_capabilities_and_get_config(self) -> None:
        with ManagedNetconfServer(self.binary) as srv:
            with srv.connect("smo", "smopass") as m:
                caps = set(m.server_capabilities)
                expected_caps = {
                    "urn:ietf:params:netconf:base:1.0",
                    "urn:ietf:params:netconf:base:1.1",
                    "urn:ietf:params:netconf:capability:writable-running:1.0",
                    "urn:ietf:params:netconf:capability:candidate:1.0",
                    "urn:ietf:params:netconf:capability:confirmed-commit:1.1",
                    "urn:ietf:params:netconf:capability:validate:1.1",
                    "urn:ietf:params:netconf:capability:xpath:1.0",
                    "urn:ietf:params:netconf:capability:notification:1.0",
                    "urn:mgunjan:o1-netconfd-rs:capability:with-provenance:1.0",
                    "urn:mgunjan:o1-netconfd-rs:capability:txid:1.0",
                }
                missing = expected_caps - caps
                self.assertFalse(missing, f"Missing expected capabilities: {missing}")

                running = m.get_config(source="running")
                fields = _find_cell_fields(running.xml, "cell-1")
                self.assertEqual(fields["administrativeState"], "LOCKED")

                filtered = m.get_config(
                    source="running",
                    filter=(
                        "subtree",
                        f'<managed-element xmlns="{NRCELDU_NS}"><NRCellDU><id>cell-1</id></NRCellDU></managed-element>',
                    ),
                )
                self.assertEqual(_find_cell_fields(filtered.xml, "cell-1")["administrativeState"], "LOCKED")

    def test_lock_unlock_datastore_isolation(self) -> None:
        with ManagedNetconfServer(self.binary) as srv:
            with srv.connect("smo", "smopass") as m1, srv.connect("ops2", "ops2pass") as m2:
                m1.lock(target="candidate")
                try:
                    with self.assertRaises(RPCError) as lock_ctx:
                        m2.lock(target="candidate")
                    self.assertEqual(lock_ctx.exception.tag, "lock-denied")

                    with self.assertRaises(RPCError) as edit_ctx:
                        m2.edit_config(
                            target="candidate",
                            config=_cell_config_xml(admin_state="UNLOCKED"),
                        )
                    self.assertEqual(edit_ctx.exception.tag, "lock-denied")
                finally:
                    m1.unlock(target="candidate")

                m2.lock(target="candidate")
                m2.unlock(target="candidate")

                m2.lock(target="running")
                try:
                    with self.assertRaises(RPCError) as run_ctx:
                        m1.edit_config(
                            target="running",
                            config=_cell_config_xml(admin_state="UNLOCKED"),
                        )
                    self.assertEqual(run_ctx.exception.tag, "lock-denied")
                finally:
                    m2.unlock(target="running")

                m1.edit_config(
                    target="running",
                    config=_cell_config_xml(admin_state="UNLOCKED"),
                )
                self.assertEqual(
                    _find_cell_fields(m1.get_config(source="running").xml)["administrativeState"],
                    "UNLOCKED",
                )

    def test_edit_config_candidate_commit_and_running(self) -> None:
        with ManagedNetconfServer(self.binary) as srv:
            with srv.connect("smo", "smopass") as m:
                m.edit_config(
                    target="candidate",
                    config=_cell_config_xml(admin_state="UNLOCKED"),
                )
                self.assertEqual(
                    _find_cell_fields(m.get_config(source="running").xml)["administrativeState"],
                    "LOCKED",
                )
                self.assertEqual(
                    _find_cell_fields(m.get_config(source="candidate").xml)["administrativeState"],
                    "UNLOCKED",
                )

                m.commit()
                self.assertEqual(
                    _find_cell_fields(m.get_config(source="running").xml)["administrativeState"],
                    "UNLOCKED",
                )

                m.edit_config(
                    target="running",
                    config=_cell_config_xml(admin_state="SHUTTINGDOWN"),
                )
                self.assertEqual(
                    _find_cell_fields(m.get_config(source="running").xml)["administrativeState"],
                    "SHUTTINGDOWN",
                )

    def test_confirmed_commit_persist_id_and_ephemeral_rollback(self) -> None:
        with ManagedNetconfServer(self.binary) as srv:
            # 1. Confirmed commit with persist token survives session close and requires exact persist-id.
            with srv.connect("smo", "smopass") as m1:
                m1.edit_config(
                    target="candidate",
                    config=_cell_config_xml(admin_state="UNLOCKED"),
                )
                m1.commit(confirmed=True, timeout="30", persist="nc-persist-1")
                self.assertEqual(
                    _find_cell_fields(m1.get_config(source="running").xml)["administrativeState"],
                    "UNLOCKED",
                )

            with srv.connect("smo", "smopass") as m2:
                self.assertEqual(
                    _find_cell_fields(m2.get_config(source="running").xml)["administrativeState"],
                    "UNLOCKED",
                )
                with self.assertRaises(RPCError) as bad_pid:
                    m2.commit(persist_id="wrong-persist-id")
                self.assertEqual(bad_pid.exception.tag, "invalid-value")

                m2.commit(persist_id="nc-persist-1")

                # Token must be one-shot; replaying it must fail with invalid-value.
                with self.assertRaises(RPCError) as replay_pid:
                    m2.commit(persist_id="nc-persist-1")
                self.assertEqual(replay_pid.exception.tag, "invalid-value")

            # 2. Ephemeral confirmed commit (no persist) rolls back when originating session closes.
            with srv.connect("smo", "smopass") as m3:
                m3.edit_config(
                    target="candidate",
                    config=_cell_config_xml(admin_state="LOCKED"),
                )
                m3.commit(confirmed=True, timeout="30")
                self.assertEqual(
                    _find_cell_fields(m3.get_config(source="running").xml)["administrativeState"],
                    "LOCKED",
                )

            with srv.connect("smo", "smopass") as m4:
                rolled_back = False
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    state = _find_cell_fields(m4.get_config(source="running").xml)[
                        "administrativeState"
                    ]
                    if state == "UNLOCKED":
                        rolled_back = True
                        break
                    time.sleep(0.05)
                self.assertTrue(
                    rolled_back,
                    "Expected ephemeral confirmed-commit to roll back to UNLOCKED on session close",
                )

    def test_concurrent_10_threads_if_match_and_commit_race(self) -> None:
        num_threads = 10
        users = [f"rapp-{i}:pw{i}" for i in range(num_threads)]
        with ManagedNetconfServer(self.binary, extra_users=users) as srv:
            # Seed baseline tx-id on both administrativeState and rrmPolicyId.
            with srv.connect("smo", "smopass") as seed_sess:
                seed_sess.edit_config(
                    target="running",
                    config=_cell_config_xml(
                        admin_state="LOCKED",
                        rrm_policy_id="pol-seed",
                        tx_id="tx-seed-10",
                        writer_origin="smo-rapp",
                    ),
                )

            # Part A: 10 concurrent SSH2 threads racing <edit-config target="running"> with if-match="tx-seed-10".
            barrier_a = threading.Barrier(num_threads)
            results_a: list[tuple[int, str, str | None]] = []
            results_lock = threading.Lock()

            def run_edit_race(idx: int) -> None:
                with srv.connect(f"rapp-{idx}", f"pw{idx}") as sess:
                    barrier_a.wait(timeout=15)
                    try:
                        sess.edit_config(
                            target="running",
                            config=_cell_config_xml(
                                rrm_policy_id=f"pol-run-{idx}",
                                if_match="tx-seed-10",
                                tx_id=f"tx-run-{idx}",
                                writer_origin="smo-rapp",
                            ),
                        )
                        outcome = ("ok", None)
                    except RPCError as err:
                        outcome = (f"rpc-error:{err.tag}", err.app_tag)
                with results_lock:
                    results_a.append((idx, outcome[0], outcome[1]))

            threads_a = [threading.Thread(target=run_edit_race, args=(i,)) for i in range(num_threads)]
            for t in threads_a:
                t.start()
            for t in threads_a:
                t.join(timeout=30)
                self.assertFalse(t.is_alive(), "Worker thread timed out during running edit race")

            winners_a = [r for r in results_a if r[1] == "ok"]
            losers_a = [r for r in results_a if r[1] != "ok"]
            self.assertEqual(len(winners_a), 1, f"Expected 1 CAS winner, got {results_a}")
            self.assertEqual(len(losers_a), num_threads - 1)
            for idx, status, app_tag in losers_a:
                self.assertEqual(status, "rpc-error:operation-failed", f"Thread {idx} unexpected status")
                self.assertEqual(app_tag, "txid-mismatch", f"Thread {idx} unexpected app-tag")

            winner_idx = winners_a[0][0]
            winner_tx = f"tx-run-{winner_idx}"

            with srv.connect("smo", "smopass") as check_sess:
                fields = _find_cell_fields(_get_config_with_provenance(check_sess, "running"))
                self.assertEqual(fields["rrmPolicyId"], f"pol-run-{winner_idx}")
                self.assertEqual(fields["rrm_tx_id"], winner_tx)
                self.assertEqual(fields["rrm_owner"], f"rapp-{winner_idx}")

            # Part B: 10 concurrent SSH2 threads racing <edit-config target="candidate"> + <commit><if-match>.
            # Each thread acquires candidate lock briefly so its candidate edit + commit(<if-match>) executes atomically.
            barrier_b = threading.Barrier(num_threads)
            results_b: list[tuple[int, str, str | None]] = []

            def run_commit_race(idx: int) -> None:
                with srv.connect(f"rapp-{idx}", f"pw{idx}") as sess:
                    barrier_b.wait(timeout=15)
                    deadline = time.monotonic() + 20.0
                    locked = False
                    while time.monotonic() < deadline:
                        try:
                            sess.lock(target="candidate")
                            locked = True
                            break
                        except RPCError as err:
                            if err.tag == "lock-denied":
                                time.sleep(0.02)
                                continue
                            raise
                    if not locked:
                        raise TimeoutError(f"Thread {idx} failed to acquire candidate lock")

                    try:
                        sess.edit_config(
                            target="candidate",
                            config=_cell_config_xml(
                                rrm_policy_id=f"pol-cand-{idx}",
                                tx_id=f"tx-cand-{idx}",
                                writer_origin="smo-rapp",
                            ),
                        )
                        commit_el = to_ele(
                            f'<commit xmlns="{NETCONF_BASE_NS}" xmlns:o1p="{PROVENANCE_NS}" o1p:tx-id="tx-cand-{idx}">'
                            f"<if-match>{winner_tx}</if-match>"
                            "</commit>"
                        )
                        sess.dispatch(commit_el)
                        outcome = ("ok", None)
                    except RPCError as err:
                        outcome = (f"rpc-error:{err.tag}", err.app_tag)
                        try:
                            sess.discard_changes()
                        except Exception:
                            pass
                    finally:
                        sess.unlock(target="candidate")

                with results_lock:
                    results_b.append((idx, outcome[0], outcome[1]))

            threads_b = [threading.Thread(target=run_commit_race, args=(i,)) for i in range(num_threads)]
            for t in threads_b:
                t.start()
            for t in threads_b:
                t.join(timeout=30)
                self.assertFalse(t.is_alive(), "Worker thread timed out during candidate/commit race")

            winners_b = [r for r in results_b if r[1] == "ok"]
            losers_b = [r for r in results_b if r[1] != "ok"]
            self.assertEqual(len(winners_b), 1, f"Expected 1 commit CAS winner, got {results_b}")
            self.assertEqual(len(losers_b), num_threads - 1)
            for idx, status, app_tag in losers_b:
                self.assertEqual(status, "rpc-error:operation-failed", f"Thread {idx} unexpected status")
                self.assertEqual(app_tag, "txid-mismatch", f"Thread {idx} unexpected app-tag")

            commit_winner_idx = winners_b[0][0]
            with srv.connect("smo", "smopass") as check_sess:
                fields = _find_cell_fields(_get_config_with_provenance(check_sess, "running"))
                self.assertEqual(fields["rrmPolicyId"], f"pol-cand-{commit_winner_idx}")
                self.assertEqual(fields["rrm_tx_id"], f"tx-cand-{commit_winner_idx}")

    def test_concurrent_10_threads_wg2_priority_lease_race(self) -> None:
        num_threads = 10
        users = [f"rapp-{i}:pw{i}" for i in range(num_threads)]
        with ManagedNetconfServer(self.binary, extra_users=users) as srv:
            # Step 1: 10 concurrent SSH2 threads race <acquire-lease> with priorities 10..100.
            barrier_acq = threading.Barrier(num_threads)
            acq_results: list[tuple[int, str, str | None]] = []
            lock = threading.Lock()

            def acquire_worker(idx: int) -> None:
                prio = (idx + 1) * 10
                with srv.connect(f"rapp-{idx}", f"pw{idx}") as sess:
                    barrier_acq.wait(timeout=15)
                    acq_el = to_ele(
                        f'<acquire-lease xmlns="{PROVENANCE_NS}">'
                        "<target>/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']</target>"
                        "<owner-origin>smo-rapp</owner-origin>"
                        f"<priority>{prio}</priority>"
                        "<ttl-secs>60</ttl-secs>"
                        "</acquire-lease>"
                    )
                    try:
                        sess.dispatch(acq_el)
                        res = ("ok", None)
                    except RPCError as err:
                        res = (f"rpc-error:{err.tag}", err.app_tag)
                with lock:
                    acq_results.append((idx, res[0], res[1]))

            acq_threads = [threading.Thread(target=acquire_worker, args=(i,)) for i in range(num_threads)]
            for t in acq_threads:
                t.start()
            for t in acq_threads:
                t.join(timeout=30)
                self.assertFalse(t.is_alive(), "Worker thread timed out during acquire-lease race")

            acq_by_idx = {idx: (status, app_tag) for idx, status, app_tag in acq_results}
            self.assertEqual(
                acq_by_idx[num_threads - 1],
                ("ok", None),
                f"Highest-priority thread (100) must hold the lease: {acq_results}",
            )
            for idx, status, app_tag in acq_results:
                if status != "ok":
                    self.assertEqual(status, "rpc-error:operation-failed")
                    self.assertEqual(app_tag, "lease-priority-conflict")

            # Step 2: All 10 threads race <edit-config target="running"> against the active priority-100 lease.
            barrier_edit = threading.Barrier(num_threads)
            edit_results: list[tuple[int, str, str | None]] = []

            def edit_worker(idx: int) -> None:
                prio = (idx + 1) * 10
                with srv.connect(f"rapp-{idx}", f"pw{idx}") as sess:
                    barrier_edit.wait(timeout=15)
                    try:
                        sess.edit_config(
                            target="running",
                            config=_cell_config_xml(
                                rrm_policy_id=f"pol-lease-{idx}",
                                tx_id=f"tx-lease-{idx}",
                                writer_origin="smo-rapp",
                                priority=prio,
                            ),
                        )
                        res = ("ok", None)
                    except RPCError as err:
                        res = (f"rpc-error:{err.tag}", err.app_tag)
                with lock:
                    edit_results.append((idx, res[0], res[1]))

            edit_threads = [threading.Thread(target=edit_worker, args=(i,)) for i in range(num_threads)]
            for t in edit_threads:
                t.start()
            for t in edit_threads:
                t.join(timeout=30)
                self.assertFalse(t.is_alive(), "Worker thread timed out during lease-guarded edit race")

            winners = [r for r in edit_results if r[1] == "ok"]
            blocked = [r for r in edit_results if r[1] != "ok"]
            self.assertEqual(len(winners), 1, f"Expected only priority-100 lease holder to win: {edit_results}")
            self.assertEqual(winners[0][0], num_threads - 1)
            self.assertEqual(len(blocked), num_threads - 1)
            for idx, status, app_tag in blocked:
                self.assertEqual(status, "rpc-error:operation-failed", f"Thread {idx} unexpected status")
                self.assertEqual(app_tag, "lease-priority-conflict", f"Thread {idx} unexpected app-tag")

            with srv.connect("smo", "smopass") as check_sess:
                fields = _find_cell_fields(_get_config_with_provenance(check_sess, "running"))
                self.assertEqual(fields["rrmPolicyId"], "pol-lease-9")
                self.assertEqual(fields["rrm_tx_id"], "tx-lease-9")
                self.assertEqual(fields["rrm_owner"], "rapp-9")

            # Step 3: Release the lease and verify rapp-0 (priority 10) can now write cleanly.
            with srv.connect("rapp-9", "pw9") as holder_sess:
                holder_sess.dispatch(
                    to_ele(
                        f'<release-lease xmlns="{PROVENANCE_NS}">'
                        "<target>/demo-nrcelldu:managed-element/NRCellDU[id='cell-1']</target>"
                        "<owner-origin>smo-rapp</owner-origin>"
                        "</release-lease>"
                    )
                )

            with srv.connect("rapp-0", "pw0") as low_sess:
                low_sess.edit_config(
                    target="running",
                    config=_cell_config_xml(
                        rrm_policy_id="pol-after-release",
                        tx_id="tx-after-release",
                        writer_origin="smo-rapp",
                        priority=10,
                    ),
                )
                fields = _find_cell_fields(_get_config_with_provenance(low_sess, "running"))
                self.assertEqual(fields["rrmPolicyId"], "pol-after-release")
                self.assertEqual(fields["rrm_tx_id"], "tx-after-release")


if __name__ == "__main__":
    unittest.main()
