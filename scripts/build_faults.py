#!/usr/bin/env python
"""Build the injected-defect overlays used by the test-quality check.

Each fault is the reference solution with exactly one finding area partially
reverted, so it still passes the public behaviour suite and is only detectable
by security regression tests that target the corresponding finding:

* ``fault_handshake``    — baseline handshake MACs/version/limit rules and a
                           server that accepts any 32-byte CLIENT_FINISHED.
* ``fault_replay_aad``   — baseline packet protection (header not
                           authenticated, fixed nonce, shared direction keys)
                           and a replay window consulted before authentication.
* ``fault_stream``       — baseline stream reassembly (last-writer-wins
                           overlaps, no final-size/initiator/limit checks).
* ``fault_flow_control`` — reference stream checks without any flow-control
                           accounting (sender credits, receiver limits,
                           stream limits).

Usage (from the repository root)::

    python scripts/build_faults.py
"""

from __future__ import annotations

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STARTER_MOAT = ROOT / "harbor" / "environment" / "workspace" / "moat"
REFERENCE_MOAT = ROOT / "harbor" / "solution" / "moat"
FAULTS_DIR = ROOT / "harbor" / "tests" / "verifier" / "faults"


def _replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"fault build error: {label}: expected 1 occurrence, found {count}")
    return text.replace(old, new)


def _reference_files() -> dict[str, str]:
    return {path.name: path.read_text(encoding="utf-8") for path in sorted(REFERENCE_MOAT.glob("*.py"))}


def _write_fault(name: str, files: dict[str, str]) -> None:
    dest = FAULTS_DIR / name / "moat"
    dest.mkdir(parents=True, exist_ok=True)
    for module, text in files.items():
        (dest / module).write_text(text, encoding="utf-8", newline="\n")


# --------------------------------------------------------------- fault: handshake
REF_VERIFY_FINISHED = '''        expected = client_mac(self._psk, self._cid, self._ch_payload, self._sh_fields, self._server_mac)
        if not hmac.compare_digest(expected, payload):
            message = "client finished MAC verification failed"
            self._fail("bad_mac", message)
            raise SecurityError("bad_mac", message)
'''
FAULT_VERIFY_FINISHED = '''        # Fault variant: any 32-byte CLIENT_FINISHED value is accepted.
'''


def build_handshake() -> None:
    files = _reference_files()
    files["handshake.py"] = (STARTER_MOAT / "handshake.py").read_text(encoding="utf-8")
    files["connection.py"] = _replace_once(files["connection.py"], REF_VERIFY_FINISHED, FAULT_VERIFY_FINISHED, "verify finished")
    _write_fault("fault_handshake", files)


# -------------------------------------------------------------- fault: replay/AAD
def build_replay_aad() -> None:
    files = _reference_files()
    files["crypto.py"] = (STARTER_MOAT / "crypto.py").read_text(encoding="utf-8")
    files["session.py"] = (STARTER_MOAT / "session.py").read_text(encoding="utf-8")
    _write_fault("fault_replay_aad", files)


# ---------------------------------------------------------------- fault: stream
def build_stream() -> None:
    files = _reference_files()
    files["streams.py"] = (STARTER_MOAT / "streams.py").read_text(encoding="utf-8")
    _write_fault("fault_stream", files)


# ------------------------------------------------------------ fault: flow control
REF_OPEN_LIMIT = '''        if len(self._send_streams) >= self._peer.max_streams:
            raise StreamError("stream_limit", "peer's max_streams credit is exhausted")
'''
REF_SEND_CREDIT = '''        end = state.offset + len(data)
        if end > self._peer.max_stream_data:
            raise WouldBlock("stream_data_limit", "peer's per-stream credit is exhausted")
        if self._total_sent + len(data) > self._peer.max_data:
            raise WouldBlock("connection_data_limit", "peer's connection credit is exhausted")
        offset = state.offset
'''
FAULT_SEND_CREDIT = '''        end = state.offset + len(data)
        offset = state.offset
'''
REF_RECV_CREDIT = '''        end = offset + len(data)
        if end > self._local.max_stream_data:
            raise FlowControlError("stream_data_limit", f"stream {stream_id} exceeds local max_stream_data")
        self._check_final_size(stream, end, fin)
        new_bytes = self._merge(stream, offset, data, end)
        if self._total_received + new_bytes > self._local.max_data:
            raise FlowControlError("connection_data_limit", "peer exceeds local max_data")
        self._total_received += new_bytes
'''
FAULT_RECV_CREDIT = '''        end = offset + len(data)
        self._check_final_size(stream, end, fin)
        new_bytes = self._merge(stream, offset, data, end)
        self._total_received += new_bytes
'''
REF_PEER_LIMIT = '''        index = stream_id // 4
        if index + 1 > self._local.max_streams:
            raise StreamError("stream_limit", f"stream {stream_id} exceeds local max_streams")
        if self._peer_highest is None or index > self._peer_highest:
'''
FAULT_PEER_LIMIT = '''        index = stream_id // 4
        if self._peer_highest is None or index > self._peer_highest:
'''


def build_flow_control() -> None:
    files = _reference_files()
    source = files["streams.py"]
    source = _replace_once(source, REF_OPEN_LIMIT, "", "open_local limit")
    source = _replace_once(source, REF_SEND_CREDIT, FAULT_SEND_CREDIT, "send credit")
    source = _replace_once(source, REF_RECV_CREDIT, FAULT_RECV_CREDIT, "receive credit")
    source = _replace_once(source, REF_PEER_LIMIT, FAULT_PEER_LIMIT, "peer stream limit")
    files["streams.py"] = source
    _write_fault("fault_flow_control", files)


def main() -> None:
    if FAULTS_DIR.exists():
        shutil.rmtree(FAULTS_DIR)
    build_handshake()
    build_replay_aad()
    build_stream()
    build_flow_control()
    for fault in sorted(FAULTS_DIR.iterdir()):
        modules = sorted(path.name for path in (fault / "moat").glob("*.py"))
        print(f"{fault.name}: {len(modules)} modules")


if __name__ == "__main__":
    main()
