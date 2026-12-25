#!/usr/bin/env python3
"""Isolated WebSocket integration tests for strfry's RAM ephemeral store.

Run from the strfry source root with the Python environment that provides
coincurve and websocket-client, for example:

    python -B test/ram_ws_suite.py --binary ./strfry

Only the candidate binary is executed. The relay, its fresh LMDB, configs,
and all logs live below a temporary directory. Failed runs preserve that
directory even without --keep-temp.
"""

import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.request

import coincurve
import websocket


DEFAULT_MAX_COUNT = 10000
DEFAULT_LIFETIME = 3600
IO_TIMEOUT = 8.0


class TestFailure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise TestFailure(message)


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def event_ids(events):
    return [ev["id"] for ev in events]


def format_ids(ids):
    return "[" + ", ".join(ids) + "]"


def expect_id_set(actual_events, expected_events, context):
    actual = event_ids(actual_events)
    expected = event_ids(expected_events)
    actual_counts = collections.Counter(actual)
    duplicates = sorted(eid for eid, count in actual_counts.items() if count != 1)
    require(not duplicates, f"{context}: duplicate deliveries: {format_ids(duplicates)}")
    require(
        set(actual) == set(expected) and len(actual) == len(expected),
        f"{context}: ID set mismatch\n  actual={format_ids(actual)}\n"
        f"  expected={format_ids(expected)}",
    )


def expect_id_order(actual_events, expected_events, context):
    actual = event_ids(actual_events)
    expected = event_ids(expected_events)
    require(
        actual == expected,
        f"{context}: ordered IDs mismatch\n  actual={format_ids(actual)}\n"
        f"  expected={format_ids(expected)}",
    )


def message_summary(msg):
    if not isinstance(msg, list) or not msg:
        return repr(msg)
    if msg[0] == "EVENT" and len(msg) >= 3 and isinstance(msg[2], dict):
        ev = msg[2]
        return f"EVENT sub={msg[1]} id={ev.get('id')} kind={ev.get('kind')} created_at={ev.get('created_at')}"
    return compact(msg)[:1000]


class EventFactory:
    def __init__(self, seed):
        self.seed = seed
        self.counter = 0
        self.keys = {}
        # Use the seed for reproducible labels/content as well as key material.
        self.random = random.Random(seed)

    def key(self, name):
        if name in self.keys:
            return self.keys[name]
        attempt = 0
        while True:
            material = f"ram-ws-suite:{self.seed}:key:{name}:{attempt}".encode()
            secret = hashlib.sha256(material).digest()
            try:
                private = coincurve.PrivateKey(secret)
                break
            except Exception:
                attempt += 1
        public = private.public_key.format(compressed=True)[1:].hex()
        self.keys[name] = (private, public)
        return self.keys[name]

    def event(self, key_name, kind, created_at, label, tags=None, content=None):
        self.counter += 1
        private, public = self.key(key_name)
        nonce = self.random.getrandbits(64)
        ev = {
            "kind": kind,
            "created_at": int(created_at),
            "tags": [["t", label]] + list(tags or []),
            "content": content or f"ram-ws-suite {label} n={self.counter} nonce={nonce:016x}",
            "pubkey": public,
        }
        serialized = compact(
            [0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]]
        ).encode()
        ev["id"] = hashlib.sha256(serialized).hexdigest()
        ev["sig"] = private.sign_schnorr(bytes.fromhex(ev["id"])).hex()
        return ev


class WSClient:
    def __init__(self, url, label, timeout=IO_TIMEOUT):
        self.url = url
        self.label = label
        self.trace = []
        try:
            self.ws = websocket.create_connection(
                url,
                timeout=timeout,
                suppress_origin=True,
                http_proxy_host=None,
                http_proxy_port=None,
            )
        except Exception as exc:
            raise TestFailure(f"{label}: WebSocket connect to {url} failed: {exc}") from exc

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass

    def send(self, msg):
        self.trace.append(("send", message_summary(msg)))
        if len(self.trace) > 80:
            del self.trace[:-80]
        try:
            self.ws.send(compact(msg))
        except Exception as exc:
            raise TestFailure(f"{self.label}: WebSocket send failed: {exc}") from exc

    def send_coalesced(self, messages):
        """Put multiple masked text frames in one loopback TCP write."""
        payload = bytearray()
        for msg in messages:
            self.trace.append(("send", message_summary(msg)))
            frame = websocket.ABNF.create_frame(compact(msg), websocket.ABNF.OPCODE_TEXT)
            if self.ws.get_mask_key:
                frame.get_mask_key = self.ws.get_mask_key
            payload.extend(frame.format())
        if len(self.trace) > 80:
            del self.trace[:-80]
        try:
            with self.ws.lock:
                self.ws.sock.sendall(payload)
        except Exception as exc:
            raise TestFailure(f"{self.label}: coalesced WebSocket send failed: {exc}") from exc

    def recv(self, timeout):
        try:
            self.ws.settimeout(max(0.001, timeout))
            raw = self.ws.recv()
        except websocket.WebSocketTimeoutException:
            return None
        except Exception as exc:
            raise TestFailure(f"{self.label}: WebSocket receive failed: {exc}\n{self.traceback_text()}") from exc
        if raw == "":
            raise TestFailure(f"{self.label}: WebSocket EOF\n{self.traceback_text()}")
        try:
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            msg = json.loads(raw)
        except Exception as exc:
            raise TestFailure(f"{self.label}: invalid relay JSON {raw!r}: {exc}") from exc
        self.trace.append(("recv", message_summary(msg)))
        if len(self.trace) > 80:
            del self.trace[:-80]
        return msg

    def traceback_text(self):
        return "recent WebSocket messages:\n" + "\n".join(
            f"  {direction} {text}" for direction, text in self.trace[-16:]
        )

    def wait_for(self, predicate, description, timeout=IO_TIMEOUT):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TestFailure(
                    f"{self.label}: timeout waiting for {description}\n{self.traceback_text()}"
                )
            msg = self.recv(remaining)
            if msg is not None and predicate(msg):
                return msg

    def request(self, filters, sub_id="q", timeout=IO_TIMEOUT):
        if isinstance(filters, dict):
            filters = [filters]
        self.send(["REQ", sub_id] + list(filters))
        events = []
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TestFailure(
                    f"{self.label}: timeout waiting for EOSE sub={sub_id}; "
                    f"received={format_ids(event_ids(events))}\n{self.traceback_text()}"
                )
            msg = self.recv(remaining)
            if msg is None or not isinstance(msg, list) or not msg:
                continue
            if msg[0] == "EVENT" and len(msg) >= 3 and msg[1] == sub_id:
                require(isinstance(msg[2], dict), f"{self.label}: malformed EVENT: {msg!r}")
                events.append(msg[2])
            elif msg[0] == "EOSE" and len(msg) >= 2 and msg[1] == sub_id:
                return events
            elif msg[0] == "CLOSED" and len(msg) >= 3 and msg[1] == sub_id:
                raise TestFailure(f"{self.label}: subscription {sub_id} closed: {msg[2]}")
            elif msg[0] == "NOTICE":
                raise TestFailure(f"{self.label}: NOTICE during REQ {sub_id}: {msg[1:]}")

    def count(self, filters, sub_id="count", timeout=IO_TIMEOUT):
        if isinstance(filters, dict):
            filters = [filters]
        self.send(["COUNT", sub_id] + list(filters))

        def is_count(msg):
            return (
                isinstance(msg, list)
                and len(msg) >= 3
                and msg[0] == "COUNT"
                and msg[1] == sub_id
            )

        msg = self.wait_for(is_count, f"COUNT sub={sub_id}", timeout)
        require(isinstance(msg[2], dict) and isinstance(msg[2].get("count"), int),
                f"{self.label}: malformed COUNT response: {msg!r}")
        return msg[2]

    def expect_closed(self, command, filters, sub_id, reason_fragment, timeout=IO_TIMEOUT):
        if isinstance(filters, dict):
            filters = [filters]
        require(command in ("REQ", "COUNT"), f"invalid expect_closed command {command}")
        self.send([command, sub_id] + list(filters))
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TestFailure(
                    f"{self.label}: timeout waiting for CLOSED {command} sub={sub_id}; "
                    f"expected reason containing {reason_fragment!r}\n{self.traceback_text()}"
                )
            msg = self.recv(remaining)
            if not isinstance(msg, list) or not msg:
                continue
            if msg[0] == "CLOSED" and len(msg) >= 3 and msg[1] == sub_id:
                require(reason_fragment in str(msg[2]),
                        f"{self.label}: CLOSED reason {msg[2]!r} does not contain "
                        f"{reason_fragment!r}")
                return msg
            if msg[0] == "NOTICE":
                raise TestFailure(f"{self.label}: expected CLOSED but got NOTICE: {msg[1:]}")
            if msg[0] in ("EOSE", "COUNT") and len(msg) >= 2 and msg[1] == sub_id:
                raise TestFailure(f"{self.label}: {command} unexpectedly succeeded: {msg!r}")

    def publish(self, ev, expect_accepted=True, reason_prefix=None):
        self.send(["EVENT", ev])

        def is_ok(msg):
            return (
                isinstance(msg, list)
                and len(msg) >= 3
                and msg[0] == "OK"
                and msg[1] == ev["id"]
            )

        msg = self.wait_for(is_ok, f"OK id={ev['id']}")
        require(isinstance(msg[2], bool), f"{self.label}: malformed OK: {msg!r}")
        reason = str(msg[3]) if len(msg) >= 4 else ""
        require(
            msg[2] is expect_accepted,
            f"{self.label}: publish kind={ev['kind']} id={ev['id']} "
            f"accepted={msg[2]} expected={expect_accepted} reason={reason!r}",
        )
        if reason_prefix is not None:
            require(
                reason.startswith(reason_prefix),
                f"{self.label}: publish id={ev['id']} reason={reason!r}, "
                f"expected prefix={reason_prefix!r}",
            )
        return msg

    def publish_batch(self, events):
        """Send every EVENT before waiting for any OK, forcing one writer flush when possible."""
        pending = {ev["id"]: ev for ev in events}
        require(len(pending) == len(events), f"{self.label}: duplicate IDs in explicit publish batch")
        responses = {}
        self.send_coalesced([["EVENT", ev] for ev in events])
        deadline = time.monotonic() + IO_TIMEOUT
        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TestFailure(
                    f"{self.label}: timeout waiting for batched OKs; pending={format_ids(sorted(pending))}\n"
                    f"{self.traceback_text()}"
                )
            msg = self.recv(remaining)
            if not (isinstance(msg, list) and len(msg) >= 3 and msg[0] == "OK" and msg[1] in pending):
                continue
            ev = pending.pop(msg[1])
            require(isinstance(msg[2], bool), f"{self.label}: malformed batched OK: {msg!r}")
            reason = str(msg[3]) if len(msg) >= 4 else ""
            require(msg[2] is True,
                    f"{self.label}: batched publish kind={ev['kind']} id={ev['id']} "
                    f"was rejected: {reason!r}")
            responses[ev["id"]] = msg
        return responses

    def drain(self, duration):
        result = []
        deadline = time.monotonic() + duration
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return result
            msg = self.recv(remaining)
            if msg is not None:
                result.append(msg)


class RelayHarness:
    def __init__(self, binary, root, seed):
        self.binary = binary
        self.root = root
        self.factory = EventFactory(seed)
        self.db_dir = root / "db"
        self.logs_dir = root / "logs"
        self.db_dir.mkdir()
        self.logs_dir.mkdir()
        self.suite_log_path = self.logs_dir / "suite.log"
        self.suite_log = self.suite_log_path.open("a", encoding="utf-8")
        self.generation = 0
        self.offline_generation = 0
        self.proc = None
        self.port = None
        self.url = None
        self.config_path = None
        self.relay_log_path = None
        self.legacy_ids = set()
        self.ram_ids = set()
        self.persistent_ids = set()
        self.boundary_persistent_ids = set()

    def log(self, text):
        self.suite_log.write(f"[{time.strftime('%Y-%m-%dT%H:%M:%S')}] {text}\n")
        self.suite_log.flush()

    @staticmethod
    def clean_env():
        env = os.environ.copy()
        env.pop("NSEC", None)
        env.pop("BUNKER_TOKEN", None)
        env.pop("http_proxy", None)
        env.pop("https_proxy", None)
        env.pop("HTTP_PROXY", None)
        env.pop("HTTPS_PROXY", None)
        return env

    @staticmethod
    def free_high_port():
        for _ in range(100):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
                if port >= 20000:
                    return port
            finally:
                sock.close()
        raise TestFailure("could not allocate a dynamic loopback port >= 20000")

    def config_text(self, port, max_count, lifetime, query_timeslice, max_filter_limit,
                    max_query_captured, max_total_captured, max_journal_entries,
                    max_in_flight, db_scan_perf, max_req_filter_size, req_workers=1):
        db = json.dumps(str(self.db_dir) + "/")
        return f"""db = {db}
dbParams {{
    maxreaders = 64
    mapsize = 67108864
    noReadAhead = true
}}
events {{
    maxEventSize = 65536
    rejectEventsNewerThanSeconds = 900
    rejectEventsOlderThanSeconds = 94608000
    rejectEphemeralEventsOlderThanSeconds = 60
    ephemeralEventsLifetimeSeconds = {lifetime}
    ephemeralEventsMaxCount = {max_count}
    ephemeralEventsMaxBytes = 16777216
    ephemeralMaxQueryCapturedEntries = {max_query_captured}
    ephemeralMaxTotalCapturedEntries = {max_total_captured}
    ephemeralMaxJournalEntries = {max_journal_entries}
    ephemeralMaxInFlight = {max_in_flight}
    maxNumTags = 2000
    maxTagValSize = 1024
}}
relay {{
    bind = "127.0.0.1"
    port = {port}
    nofiles = 0
    realIpHeader = ""
    auth {{
        enabled = false
        serviceUrl = ""
    }}
    maxWebsocketPayloadSize = 131072
    maxReqFilterSize = {max_req_filter_size}
    autoPingSeconds = 55
    enableTcpKeepalive = false
    queryTimesliceBudgetMicroseconds = {query_timeslice}
    maxFilterLimit = {max_filter_limit}
    maxFilterLimitCount = 1000000
    maxSubsPerConnection = 200
    maxReqPerIPPerDecaSec = 0
    maxReqPerDecaSecGlobal = 0
    maxEventPerIPPerDecaSec = 0
    maxEventPerDecaSecGlobal = 0
    writePolicy {{
        plugin = ""
        timeoutSeconds = 2
    }}
    compression {{
        enabled = false
        slidingWindow = false
    }}
    logging {{
        dumpInAll = false
        dumpInEvents = false
        dumpInReqs = false
        dbScanPerf = {'true' if db_scan_perf else 'false'}
        invalidEvents = true
    }}
    numThreads {{
        ingester = 1
        reqWorker = {req_workers}
        reqMonitor = 1
        negentropy = 1
    }}
    negentropy {{
        enabled = false
        maxSyncEvents = 1000
    }}
    filterValidation {{
        enabled = false
    }}
}}
"""

    def start(self, max_count=DEFAULT_MAX_COUNT, lifetime=DEFAULT_LIFETIME,
              query_timeslice=1000, max_filter_limit=500,
              max_query_captured=1000000, max_total_captured=4000000,
              max_journal_entries=100000, max_in_flight=10000,
              db_scan_perf=False, max_req_filter_size=200, req_workers=1):
        require(self.proc is None, "harness mistake: relay start requested while already running")
        self.generation += 1
        generation = self.generation
        self.port = self.free_high_port()
        self.url = f"ws://127.0.0.1:{self.port}"
        self.config_path = self.root / f"relay-{generation:02d}.conf"
        self.relay_log_path = self.logs_dir / f"relay-{generation:02d}.log"
        self.config_path.write_text(
            self.config_text(
                self.port, max_count, lifetime, query_timeslice, max_filter_limit,
                max_query_captured, max_total_captured, max_journal_entries,
                max_in_flight, db_scan_perf, max_req_filter_size, req_workers,
            ),
            encoding="utf-8",
        )
        cmd = [str(self.binary), "--config", str(self.config_path), "relay"]
        with self.relay_log_path.open("w", encoding="utf-8") as output:
            self.proc = subprocess.Popen(
                cmd,
                cwd=self.root,
                env=self.clean_env(),
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        self.log(
            f"START generation={generation} pid={self.proc.pid} port={self.port} "
            f"max_count={max_count} lifetime={lifetime} query_timeslice={query_timeslice} "
            f"max_filter_limit={max_filter_limit} capture_query={max_query_captured} "
            f"capture_total={max_total_captured} journal={max_journal_entries} "
            f"in_flight={max_in_flight} db_scan_perf={db_scan_perf} config={self.config_path} "
            f"log={self.relay_log_path}"
        )
        deadline = time.monotonic() + 12
        last_error = None
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self.stop()
                raise TestFailure(
                    f"relay generation={generation} exited during startup; "
                    f"log={self.relay_log_path}\n{self.read_log_tail(self.relay_log_path)}"
                )
            try:
                with WSClient(self.url, f"ready-{generation}", timeout=0.4):
                    # Keep the readiness probe open until all worker pools are
                    # initialized (also avoids a pre-existing TSAN startup race).
                    time.sleep(0.25)
                    self.log(f"READY generation={generation} url={self.url}")
                    return
            except Exception as exc:
                last_error = exc
                time.sleep(0.08)
        self.stop()
        raise TestFailure(
            f"relay generation={generation} did not become ready: {last_error}; "
            f"log={self.relay_log_path}\n{self.read_log_tail(self.relay_log_path)}"
        )

    def stop(self):
        if self.proc is None:
            return
        proc = self.proc
        generation = self.generation
        self.proc = None
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.log(f"STOP escalation SIGKILL generation={generation} pid={proc.pid}")
                proc.kill()
                proc.wait(timeout=5)
        else:
            proc.wait(timeout=1)
        self.log(f"STOP generation={generation} pid={proc.pid} returncode={proc.returncode}")

    def restart(self, max_count=DEFAULT_MAX_COUNT, lifetime=DEFAULT_LIFETIME,
                query_timeslice=1000, max_filter_limit=500,
                max_query_captured=1000000, max_total_captured=4000000,
                max_journal_entries=100000, max_in_flight=10000,
                db_scan_perf=False, max_req_filter_size=200, req_workers=1):
        self.stop()
        self.start(max_count=max_count, lifetime=lifetime,
                   query_timeslice=query_timeslice, max_filter_limit=max_filter_limit,
                   max_query_captured=max_query_captured,
                   max_total_captured=max_total_captured,
                   max_journal_entries=max_journal_entries, max_in_flight=max_in_flight,
                   db_scan_perf=db_scan_perf, max_req_filter_size=max_req_filter_size,
                   req_workers=req_workers)

    def ws(self, label):
        require(self.proc is not None and self.proc.poll() is None,
                f"{label}: relay is not running")
        return WSClient(self.url, label)

    def publish(self, client, ev, expect_accepted=True, reason_prefix=None):
        if 20000 <= ev["kind"] < 30000:
            self.ram_ids.add(ev["id"])
        response = client.publish(
            ev, expect_accepted=expect_accepted, reason_prefix=reason_prefix
        )
        if expect_accepted and not (20000 <= ev["kind"] < 30000):
            self.persistent_ids.add(ev["id"])
        return response

    def publish_batch(self, client, events):
        for ev in events:
            if 20000 <= ev["kind"] < 30000:
                self.ram_ids.add(ev["id"])
        responses = client.publish_batch(events)
        for ev in events:
            if not (20000 <= ev["kind"] < 30000):
                self.persistent_ids.add(ev["id"])
        return responses

    def query(self, filters, label="query"):
        with self.ws(label) as client:
            return client.request(filters, sub_id=label[:200])

    def count(self, filters, label="count"):
        with self.ws(label) as client:
            return client.count(filters, sub_id=label[:200])

    @staticmethod
    def read_text(path):
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    @classmethod
    def read_log_tail(cls, path, limit=12000):
        text = cls.read_text(path)
        return text[-limit:] if text else "<empty or unavailable>"

    def wait_log(self, needle, timeout=4.0, path=None):
        path = path or self.relay_log_path
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            text = self.read_text(path)
            if needle in text:
                return text
            time.sleep(0.05)
        raise TestFailure(
            f"log line not found within {timeout:g}s: {needle!r}; log={path}\n"
            f"{self.read_log_tail(path)}"
        )

    def assert_storage_log(self, ev, ram):
        if ram:
            self.wait_log(f"Accepted ephemeral event in RAM. id={ev['id']} seq=")
            text = self.read_text(self.relay_log_path)
            require(
                f"Inserted event. id={ev['id']} " not in text,
                f"RAM event also has LMDB Inserted log: id={ev['id']}; log={self.relay_log_path}",
            )
        else:
            self.wait_log(f"Inserted event. id={ev['id']} ")
            text = self.read_text(self.relay_log_path)
            require(
                f"Accepted ephemeral event in RAM. id={ev['id']} " not in text,
                f"persistent event has RAM log: id={ev['id']}; log={self.relay_log_path}",
            )

    def run_offline(self, command, stem, input_text=None):
        require(self.proc is None, f"offline {command} requires the relay to be stopped")
        self.offline_generation += 1
        base = f"{self.offline_generation:02d}-{stem}"
        stdout_path = self.logs_dir / f"{base}.out"
        stderr_path = self.logs_dir / f"{base}.log"
        cmd = [str(self.binary), "--config", str(self.config_path), command]
        with stdout_path.open("w", encoding="utf-8") as stdout, stderr_path.open(
            "w", encoding="utf-8"
        ) as stderr:
            try:
                result = subprocess.run(
                    cmd,
                    cwd=self.root,
                    env=self.clean_env(),
                    input=input_text,
                    text=True,
                    stdout=stdout,
                    stderr=stderr,
                    timeout=45,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise TestFailure(f"offline {command} timed out; log={stderr_path}") from exc
        self.log(f"OFFLINE command={command} returncode={result.returncode} log={stderr_path}")
        require(
            result.returncode == 0,
            f"offline {command} exited {result.returncode}; stdout={stdout_path} "
            f"stderr={stderr_path}\n{self.read_log_tail(stderr_path)}",
        )
        return stdout_path, stderr_path

    def import_events(self, events, legacy_ephemeral=True, stem="import-legacy"):
        if legacy_ephemeral:
            self.legacy_ids.update(event_ids(events))
        self.persistent_ids.update(
            ev["id"] for ev in events if not (20000 <= ev["kind"] < 30000)
        )
        payload = "".join(compact(ev) + "\n" for ev in events)
        stdout, stderr = self.run_offline("import", stem, payload)
        log_text = self.read_text(stderr)
        require(
            f"{len(events)} added" in log_text,
            f"offline import did not report {len(events)} added; log={stderr}\n{log_text}",
        )
        return stdout

    def export_events(self):
        stdout, _ = self.run_offline("export", "export-final")
        events = []
        for line_number, line in enumerate(self.read_text(stdout).splitlines(), 1):
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except Exception as exc:
                raise TestFailure(f"bad export JSON line {line_number}: {exc}") from exc
        return events, stdout

    def scan_events(self, filter_obj):
        # scan is a positional argument, so append its JSON to the command manually.
        require(self.proc is None, "offline scan requires the relay to be stopped")
        self.offline_generation += 1
        base = f"{self.offline_generation:02d}-scan-final"
        stdout_path = self.logs_dir / f"{base}.out"
        stderr_path = self.logs_dir / f"{base}.log"
        cmd = [str(self.binary), "--config", str(self.config_path), "scan", compact(filter_obj)]
        with stdout_path.open("w", encoding="utf-8") as stdout, stderr_path.open(
            "w", encoding="utf-8"
        ) as stderr:
            result = subprocess.run(
                cmd,
                cwd=self.root,
                env=self.clean_env(),
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                timeout=45,
                check=False,
            )
        self.log(f"OFFLINE command=scan returncode={result.returncode} log={stderr_path}")
        require(
            result.returncode == 0,
            f"offline scan exited {result.returncode}; stderr={stderr_path}\n"
            f"{self.read_log_tail(stderr_path)}",
        )
        return [json.loads(line) for line in self.read_text(stdout_path).splitlines() if line.strip()], stdout_path


class RamWebSocketSuite:
    RACE_BACKGROUND_COUNT = 1200

    def __init__(self, harness):
        self.h = harness
        self.race_background_loaded = False
        self.race_background_ids = set()

    def metric_value(self, name):
        url = f"http://127.0.0.1:{self.h.port}/metrics"
        with urllib.request.urlopen(url, timeout=2) as response:
            text = response.read().decode("utf-8")
        for line in text.splitlines():
            if line.startswith(name + " "):
                return int(line.rsplit(" ", 1)[1])
        raise TestFailure(f"metric {name} not found at {url}")

    def prepare_race_relay(self):
        """Install a reusable persistent scan workload and start cap=1/tiny-slice relay."""
        h = self.h
        h.stop()
        try:
            if not self.race_background_loaded:
                base = int(time.time()) - 1000
                background = [
                    h.factory.event(
                        "race-background", 1, base + (index % 300), "race-background",
                        content=f"slow persistent scan record {index}",
                    )
                    for index in range(self.RACE_BACKGROUND_COUNT)
                ]
                h.import_events(
                    background, legacy_ephemeral=False, stem="import-race-background"
                )
                self.race_background_ids = set(event_ids(background))
                self.race_background_loaded = True
        finally:
            h.start(max_count=1, query_timeslice=1, max_filter_limit=5000)

    def race_filters(self, first, second):
        return [
            {
                "kinds": [1],
                "authors": [self.h.factory.key("race-background")[1]],
                "#t": ["race-background"],
            },
            {"ids": [first["id"], second["id"]]},
        ]

    def record_handoff_message(self, msg, sub_id, current_ids, deliveries,
                               background_seen, eose):
        if not isinstance(msg, list) or not msg:
            return eose
        if msg[0] == "EVENT" and len(msg) >= 3 and msg[1] == sub_id:
            eid = msg[2]["id"]
            if eid in current_ids:
                deliveries[eid].append("after" if eose else "before")
                require(len(deliveries[eid]) == 1,
                        f"duplicate handoff delivery id={eid}; phases={deliveries[eid]}")
            else:
                require(eid in self.race_background_ids,
                        f"unexpected EVENT during handoff sub={sub_id} id={eid}")
                require(not eose, f"persistent background event arrived after EOSE id={eid}")
                require(eid not in background_seen,
                        f"duplicate persistent background event in one REQ id={eid}")
                background_seen.add(eid)
        elif msg[0] == "EOSE" and len(msg) >= 2 and msg[1] == sub_id:
            require(not eose, f"duplicate EOSE for sub={sub_id}")
            return True
        elif msg[0] == "CLOSED" and len(msg) >= 3 and msg[1] == sub_id:
            raise TestFailure(f"handoff subscription CLOSED: {msg[2]}")
        elif msg[0] == "NOTICE":
            raise TestFailure(f"NOTICE during handoff: {msg[1:]}")
        return eose

    def collect_handoff(self, client, sub_id, current_ids, deliveries,
                        background_seen, eose, wait_ids, timeout=25):
        deadline = time.monotonic() + timeout
        while not (eose and all(deliveries[eid] for eid in wait_ids)):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TestFailure(
                    f"handoff receive timeout sub={sub_id} eose={eose} "
                    f"deliveries={deliveries} background={len(background_seen)}/"
                    f"{self.RACE_BACKGROUND_COUNT}\n{client.traceback_text()}"
                )
            msg = client.recv(min(0.25, remaining))
            if msg is not None:
                eose = self.record_handoff_message(
                    msg, sub_id, current_ids, deliveries, background_seen, eose
                )
        return eose

    def wait_handoff_scan_start(self, client, sub_id, current_ids, deliveries,
                                background_seen, timeout=15):
        """The first background EVENT proves the REQ and its RAM pin exist."""
        deadline = time.monotonic() + timeout
        while not background_seen:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TestFailure(f"timed out waiting for slowed scan to start: {client.traceback_text()}")
            msg = client.recv(min(0.25, remaining))
            if msg is None:
                continue
            eose = self.record_handoff_message(
                msg, sub_id, current_ids, deliveries, background_seen, False
            )
            require(not eose, "slowed scan reached EOSE before emitting background work")
        return False

    def drain_handoff(self, client, sub_id, current_ids, deliveries,
                      background_seen, eose, duration=0.15):
        for msg in client.drain(duration):
            eose = self.record_handoff_message(
                msg, sub_id, current_ids, deliveries, background_seen, eose
            )
        return eose

    def collect_existing_response(self, client, sub_id, count_only=False, timeout=30):
        """Collect an already-sent REQ/COUNT and timestamp its terminal response."""
        events = []
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TestFailure(f"timeout collecting existing {sub_id}: {client.traceback_text()}")
            msg = client.recv(min(0.25, remaining))
            if msg is None or not isinstance(msg, list) or not msg:
                continue
            if msg[0] == "EVENT" and len(msg) >= 3 and msg[1] == sub_id:
                require(not count_only, f"COUNT sub={sub_id} emitted EVENT")
                events.append(msg[2])
            elif msg[0] == "EOSE" and len(msg) >= 2 and msg[1] == sub_id:
                require(not count_only, f"COUNT sub={sub_id} emitted EOSE")
                return events, None, time.monotonic()
            elif msg[0] == "COUNT" and len(msg) >= 3 and msg[1] == sub_id:
                require(count_only and isinstance(msg[2], dict), f"malformed COUNT response {msg!r}")
                return events, msg[2], time.monotonic()
            elif msg[0] == "CLOSED" and len(msg) >= 3 and msg[1] == sub_id:
                raise TestFailure(f"subscription {sub_id} CLOSED: {msg[2]}")
            elif msg[0] == "NOTICE":
                raise TestFailure(f"NOTICE collecting {sub_id}: {msg[1:]}")

    def wait_pre_sent_ok(self, client, ev):
        """Finish a publication whose EVENT was intentionally sent before a REQ."""
        msg = client.wait_for(
            lambda m: isinstance(m, list) and len(m) >= 3 and m[0] == "OK" and m[1] == ev["id"],
            f"pre-sent OK id={ev['id']}",
        )
        require(len(msg) >= 3 and msg[2] is True,
                f"pre-sent publication id={ev['id']} rejected: {msg!r}")
        if 20000 <= ev["kind"] < 30000:
            self.h.ram_ids.add(ev["id"])
        else:
            self.h.persistent_ids.add(ev["id"])
        return msg

    def run_response_collector(self, client, sub_id, count_only=False):
        """Start a thread for cross-connection deletion/EOSE ordering evidence."""
        result = {"events": None, "count": None, "time": None, "error": None}

        def run():
            try:
                events, count_body, response_time = self.collect_existing_response(
                    client, sub_id, count_only=count_only
                )
                result.update(events=events, count=count_body, time=response_time)
            except Exception as exc:
                result["error"] = exc

        thread = threading.Thread(target=run, name=f"collector-{sub_id}")
        thread.start()
        return thread, result

    def finish_response_collector(self, thread, result):
        thread.join(timeout=35)
        require(not thread.is_alive(), f"response collector {thread.name} did not terminate")
        if result["error"] is not None:
            raise TestFailure(f"response collector {thread.name} failed: {result['error']}")
        require(result["time"] is not None, f"response collector {thread.name} has no terminal response")
        return result

    def test_01_persistent_vs_ram_publish_and_id_req(self):
        h = self.h
        now = int(time.time())
        persistent = h.factory.event("t01", 1, now, "t01-persistent")
        ram = h.factory.event("t01", 20001, now + 1, "t01-ram")
        with h.ws("t01-publisher") as client:
            h.publish(client, persistent)
            h.publish(client, ram)
        h.assert_storage_log(persistent, ram=False)
        h.assert_storage_log(ram, ram=True)
        for ev in (persistent, ram):
            found = h.query({"ids": [ev["id"]]}, "t01-by-id")
            expect_id_set(found, [ev], f"REQ by ID kind={ev['kind']}")

    def test_02_mixed_lmdb_ram_union_order_limit_dedup_count(self):
        h = self.h
        now = int(time.time())
        db_new = h.factory.event("t02", 20001, now + 20, "t02-mixed", content="LMDB new")
        db_tie = h.factory.event("t02", 20001, now, "t02-mixed", content="LMDB tie")
        db_old = h.factory.event("t02", 20001, now - 10, "t02-mixed", content="LMDB old")
        legacy = [db_new, db_tie, db_old]
        h.stop()
        try:
            h.import_events(legacy)
        finally:
            h.start()
        ram_new = h.factory.event("t02", 20001, now + 10, "t02-mixed", content="RAM new")
        ram_tie = h.factory.event("t02", 20001, now, "t02-mixed", content="RAM tie")
        ram_old = h.factory.event("t02", 20001, now - 20, "t02-mixed", content="RAM old")
        ram = [ram_new, ram_tie, ram_old]
        with h.ws("t02-publisher") as client:
            for ev in ram:
                h.publish(client, ev)
        for ev in ram:
            h.assert_storage_log(ev, ram=True)

        base_filter = {
            "kinds": [20001],
            "authors": [h.factory.key("t02")[1]],
            "#t": ["t02-mixed"],
        }
        full = h.query(base_filter, "t02-full")
        expect_id_order(
            full,
            [db_new, ram_new, ram_tie, db_tie, db_old, ram_old],
            "mixed LMDB+RAM created_at order and equal-time RAM-first rule",
        )
        limited_filter = dict(base_filter, limit=4)
        limited = h.query(limited_filter, "t02-limit")
        expect_id_order(
            limited,
            [db_new, ram_new, ram_tie, db_tie],
            "mixed union per-filter limit=4",
        )

        overlap_filters = [
            dict(base_filter, limit=3),
            {"ids": [db_tie["id"], ram_tie["id"], db_old["id"], ram_old["id"]], "limit": 2},
        ]
        overlap = h.query(overlap_filters, "t02-overlap")
        expect_id_order(
            overlap,
            [db_new, ram_new, ram_tie, db_tie],
            "overlapping multi-filter per-filter limits and cross-source dedup",
        )
        require(h.count(base_filter, "t02-count")["count"] == 6,
                "mixed COUNT must return 6 unique LMDB+RAM events")
        require(h.count(limited_filter, "t02-count-limit")["count"] == 4,
                "mixed COUNT with limit=4 must return 4")
        require(h.count(overlap_filters, "t02-count-overlap")["count"] == 4,
                "overlapping multi-filter COUNT must deduplicate to 4")

    def test_03_duplicate_ok_no_duplicate_delivery(self):
        h = self.h
        ev = h.factory.event("t03", 20001, int(time.time()), "t03-duplicate")
        filter_obj = {
            "kinds": [20001],
            "authors": [h.factory.key("t03")[1]],
            "#t": ["t03-duplicate"],
        }
        with h.ws("t03-live") as live, h.ws("t03-publisher") as publisher:
            initial = live.request(filter_obj, "t03-live-sub")
            require(initial == [], f"duplicate test initial subscription not empty: {event_ids(initial)}")
            h.publish(publisher, ev)
            msg = live.wait_for(
                lambda m: isinstance(m, list) and len(m) >= 3 and m[0] == "EVENT"
                and m[1] == "t03-live-sub" and m[2].get("id") == ev["id"],
                "first live delivery",
            )
            require(msg[2]["id"] == ev["id"], "wrong first live event")
            duplicate = h.publish(publisher, ev)
            duplicate_reason = str(duplicate[3]) if len(duplicate) >= 4 else ""
            require(duplicate_reason.startswith("duplicate:"),
                    f"second publish OK reason is not duplicate: {duplicate_reason!r}")
            trailing = live.drain(0.7)
            duplicates = [m for m in trailing if isinstance(m, list) and len(m) >= 3
                          and m[0] == "EVENT" and m[1] == "t03-live-sub"]
            require(not duplicates,
                    "duplicate publication produced extra live delivery: "
                    + "; ".join(message_summary(m) for m in duplicates))
        historical = h.query({"ids": [ev["id"]]}, "t03-historical")
        expect_id_set(historical, [ev], "duplicate publication historical retrieval")

    def test_04_live_limit0_and_close(self):
        h = self.h
        now = int(time.time())
        seed = h.factory.event("t04", 20001, now - 1, "t04-live", content="before REQ")
        live_one = h.factory.event("t04", 20001, now, "t04-live", content="after EOSE")
        after_close = h.factory.event("t04", 20001, now + 1, "t04-live", content="after CLOSE")
        filter_obj = {
            "kinds": [20001],
            "authors": [h.factory.key("t04")[1]],
            "#t": ["t04-live"],
            "limit": 0,
        }
        with h.ws("t04-publisher") as publisher:
            h.publish(publisher, seed)
            with h.ws("t04-live-client") as live:
                initial = live.request(filter_obj, "t04-limit0")
                require(initial == [],
                        f"limit=0 initial REQ returned events: {event_ids(initial)}")
                h.publish(publisher, live_one)
                live.wait_for(
                    lambda m: isinstance(m, list) and len(m) >= 3 and m[0] == "EVENT"
                    and m[1] == "t04-limit0" and m[2].get("id") == live_one["id"],
                    "limit=0 live delivery after EOSE",
                )
                live.send(["CLOSE", "t04-limit0"])
                # A REQ on the same connection is a deterministic reqWorker barrier:
                # its EOSE is ordered after processing the preceding CLOSE.
                barrier = live.request({"ids": ["00" * 32]}, "t04-close-barrier")
                require(barrier == [], "close barrier unexpectedly returned the zero ID")
                h.publish(publisher, after_close)
                trailing = live.drain(0.7)
                delivered = [m for m in trailing if isinstance(m, list) and len(m) >= 3
                             and m[0] == "EVENT" and m[1] == "t04-limit0"]
                require(not delivered,
                        "CLOSE did not stop live delivery: "
                        + "; ".join(message_summary(m) for m in delivered))
            found = h.query({"ids": [seed["id"], live_one["id"], after_close["id"]]},
                            "t04-final-history")
            expect_id_set(found, [seed, live_one, after_close],
                          "limit=0/CLOSE events remain historically queryable")

    def test_05_repeated_req_eose_burst_handoff(self):
        h = self.h
        rounds = 8
        burst_size = 6
        now = int(time.time())
        all_events = []
        rounds_events = []
        for round_number in range(rounds):
            burst = [
                h.factory.event(
                    "t05", 20001, now + (index % 3), "t05-handoff",
                    content=f"round={round_number} burst-index={index}",
                )
                for index in range(burst_size)
            ]
            rounds_events.append(burst)
            all_events.extend(burst)
        filter_obj = {
            "kinds": [20001],
            "authors": [h.factory.key("t05")[1]],
            "#t": ["t05-handoff"],
        }
        with h.ws("t05-subscriber") as subscriber:
            for round_number, burst in enumerate(rounds_events):
                errors = []
                done = threading.Event()

                def publish_burst(events=burst):
                    try:
                        with h.ws(f"t05-publisher-{round_number}") as publisher:
                            for event in events:
                                h.publish(publisher, event)
                    except Exception as exc:
                        errors.append(exc)
                    finally:
                        done.set()

                publisher_thread = threading.Thread(
                    target=publish_burst,
                    name=f"t05-publisher-{round_number}",
                )
                subscriber.send(["REQ", "t05-handoff-sub", filter_obj])
                publisher_thread.start()
                seen = {}
                got_eose = False
                deadline = time.monotonic() + 18
                try:
                    while time.monotonic() < deadline:
                        if errors:
                            raise TestFailure(f"round {round_number} publisher failed: {errors[0]}")
                        if got_eose and done.is_set() and all(ev["id"] in seen for ev in burst):
                            break
                        msg = subscriber.recv(0.25)
                        if msg is None or not isinstance(msg, list) or not msg:
                            continue
                        if msg[0] == "EVENT" and len(msg) >= 3 and msg[1] == "t05-handoff-sub":
                            ev = msg[2]
                            eid = ev["id"]
                            require(eid not in seen,
                                    f"round {round_number}: duplicate within one REQ/EOSE cycle: "
                                    f"id={eid}; first={seen.get(eid)!r} second={ev!r}")
                            seen[eid] = ev
                        elif msg[0] == "EOSE" and len(msg) >= 2 and msg[1] == "t05-handoff-sub":
                            got_eose = True
                        elif msg[0] == "CLOSED" and len(msg) >= 3 and msg[1] == "t05-handoff-sub":
                            raise TestFailure(f"round {round_number}: CLOSED: {msg[2]}")
                    trailing = subscriber.drain(0.25)
                    for msg in trailing:
                        if isinstance(msg, list) and len(msg) >= 3 and msg[0] == "EVENT" \
                                and msg[1] == "t05-handoff-sub":
                            eid = msg[2]["id"]
                            require(eid not in seen,
                                    f"round {round_number}: trailing duplicate after EOSE id={eid}")
                            seen[eid] = msg[2]
                finally:
                    publisher_thread.join(timeout=12)
                require(not publisher_thread.is_alive(),
                        f"round {round_number}: publisher thread did not terminate")
                if errors:
                    raise TestFailure(f"round {round_number} publisher failed: {errors[0]}")
                missing = [ev["id"] for ev in burst if ev["id"] not in seen]
                require(got_eose, f"round {round_number}: no EOSE before timeout")
                require(not missing,
                        f"round {round_number}: unexplained burst delivery gap; "
                        f"missing={format_ids(missing)}\n{subscriber.traceback_text()}")
        final = h.query(filter_obj, "t05-final")
        expect_id_set(final, all_events, "all bursts after repeated REQ/EOSE handoffs")

    def test_06_count_cap_evicts_oldest_sequence(self):
        h = self.h
        h.restart(max_count=3)
        now = int(time.time())
        offsets = [20, 10, -10, 30, -20]
        events = [
            h.factory.event("t06", 20001, now + offset, "t06-cap", content=f"accept-seq={index + 1}")
            for index, offset in enumerate(offsets)
        ]
        filter_obj = {
            "kinds": [20001],
            "authors": [h.factory.key("t06")[1]],
            "#t": ["t06-cap"],
        }
        with h.ws("t06-live") as live, h.ws("t06-publisher") as publisher:
            require(live.request(filter_obj, "t06-live-sub") == [], "cap test initial REQ not empty")
            for ev in events:
                h.publish(publisher, ev)
            live_events = []
            deadline = time.monotonic() + 8
            while len(live_events) < len(events) and time.monotonic() < deadline:
                msg = live.recv(deadline - time.monotonic())
                if isinstance(msg, list) and len(msg) >= 3 and msg[0] == "EVENT" \
                        and msg[1] == "t06-live-sub":
                    live_events.append(msg[2])
            expect_id_order(live_events, events,
                            "installed live subscriber receives every publication, including evicted entries")
            require(not live.drain(0.4), "cap test received unexpected extra live frames")
        seqs = []
        log_text = self.h.read_text(h.relay_log_path)
        for ev in events:
            match = re.search(
                rf"Accepted ephemeral event in RAM\. id={re.escape(ev['id'])} seq=(\d+)",
                log_text,
            )
            require(match is not None, f"missing RAM sequence log for id={ev['id']}")
            seqs.append(int(match.group(1)))
        require(all(a < b for a, b in zip(seqs, seqs[1:])),
                f"RAM acceptance sequences not increasing: {seqs}")

        retained = events[2:]
        historical = h.query(filter_obj, "t06-history")
        expected_order = sorted(retained, key=lambda ev: ev["created_at"], reverse=True)
        expect_id_order(
            historical,
            expected_order,
            "count cap=3 retains newest acceptance sequences, independent of created_at",
        )
        require(h.count(filter_obj, "t06-count")["count"] == 3,
                "count cap=3 historical COUNT must be 3")

    def test_07_ttl_cron_expiry(self):
        h = self.h
        h.restart(lifetime=2)
        ev = h.factory.event("t07", 20001, int(time.time()), "t07-ttl")
        with h.ws("t07-publisher") as publisher:
            h.publish(publisher, ev)
        found = h.query({"ids": [ev["id"]]}, "t07-before-expiry")
        expect_id_set(found, [ev], "TTL event before expiry")
        deadline = time.monotonic() + 25
        expired = False
        while time.monotonic() < deadline:
            time.sleep(1.0)
            found = h.query({"ids": [ev["id"]]}, "t07-expiry-poll")
            if not found:
                expired = True
                break
            require(len(found) == 1 and found[0]["id"] == ev["id"],
                    f"TTL poll returned wrong events: {event_ids(found)}")
        require(expired,
                f"TTL event still returned after 25s with lifetime=2 and 9s cron; "
                f"log={h.relay_log_path}\n{h.read_log_tail(h.relay_log_path)}")
        require(h.count({"ids": [ev["id"]]}, "t07-after-count")["count"] == 0,
                "expired RAM event still included in COUNT")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            text = h.read_text(h.relay_log_path)
            match = re.search(r"RAM ephemeral maintenance: expired=(\d+)", text)
            if match and int(match.group(1)) >= 1:
                break
            time.sleep(0.1)
        else:
            raise TestFailure(
                f"expired event disappeared without a RAM cron expiry log; log={h.relay_log_path}\n"
                f"{h.read_log_tail(h.relay_log_path)}"
            )

    def test_08_nip09_ram_deletion_and_tombstones(self):
        h = self.h
        h.restart()
        now = int(time.time())
        target = h.factory.event("t08-author", 20001, now, "t08-delete", content="RAM target")
        wrong_delete = h.factory.event(
            "t08-wrong", 5, now + 1, "t08-delete", tags=[["e", target["id"]]],
            content="wrong-author deletion",
        )
        right_delete = h.factory.event(
            "t08-author", 5, now + 2, "t08-delete", tags=[["e", target["id"]]],
            content="same-author deletion",
        )
        future_target = h.factory.event(
            "t08-author", 20001, now + 3, "t08-delete", content="deletion-before-target",
        )
        prior_delete = h.factory.event(
            "t08-author", 5, now + 4, "t08-delete", tags=[["e", future_target["id"]]],
            content="tombstone before RAM target",
        )
        with h.ws("t08-publisher") as publisher:
            h.publish(publisher, target)
            h.publish(publisher, wrong_delete)
            found = h.query({"ids": [target["id"]]}, "t08-wrong-author")
            expect_id_set(found, [target], "wrong-author kind-5 deletion is a no-op")

            h.publish(publisher, right_delete)
            found = h.query({"ids": [target["id"]]}, "t08-right-author")
            require(found == [],
                    f"same-author deletion left RAM target queryable: {event_ids(found)}")
            h.publish(publisher, target, expect_accepted=False, reason_prefix="deleted:")
            found = h.query({"ids": [target["id"]]}, "t08-republish")
            require(found == [], "deleted RAM target reappeared after rejected republish")

            h.publish(publisher, prior_delete)
            h.publish(publisher, future_target, expect_accepted=False, reason_prefix="deleted:")
            found = h.query({"ids": [future_target["id"]]}, "t08-prior-tombstone")
            require(found == [],
                    f"deletion-before-target tombstone did not block RAM insertion: {event_ids(found)}")

    def test_09_restart_resets_ram_preserves_lmdb(self):
        h = self.h
        now = int(time.time())
        persistent = h.factory.event("t09", 1, now, "t09-restart", content="persistent survivor")
        ram = h.factory.event("t09", 20001, now + 1, "t09-restart", content="RAM before restart")
        with h.ws("t09-before-publisher") as publisher:
            h.publish(publisher, persistent)
            h.publish(publisher, ram)
        before = h.query({"ids": [persistent["id"], ram["id"]]}, "t09-before")
        expect_id_set(before, [persistent, ram], "persistent and RAM events before restart")
        h.restart()
        after = h.query({"ids": [persistent["id"], ram["id"]]}, "t09-after")
        expect_id_set(after, [persistent], "restart clears RAM and preserves persistent kind1")
        require(h.count({"ids": [ram["id"]]}, "t09-old-ram-count")["count"] == 0,
                "old RAM event COUNT survived restart")
        new_ram = h.factory.event("t09", 20001, int(time.time()) + 2, "t09-restart",
                                  content="RAM after restart")
        with h.ws("t09-after-publisher") as publisher:
            h.publish(publisher, new_ram)
        h.assert_storage_log(new_ram, ram=True)
        found = h.query({"ids": [new_ram["id"]]}, "t09-new-ram")
        expect_id_set(found, [new_ram], "new RAM insertion after restart")

    def test_10_kind_boundaries(self):
        h = self.h
        now = int(time.time())
        kinds = [19999, 20000, 29999, 30000]
        events = [h.factory.event("t10", kind, now + index, "t10-boundary")
                  for index, kind in enumerate(kinds)]
        with h.ws("t10-publisher") as publisher:
            for ev in events:
                h.publish(publisher, ev)
        found = h.query({"ids": event_ids(events)}, "t10-by-ids")
        expect_id_set(found, events, "kind boundary REQ-by-ID retrieval")
        for ev in events:
            is_ram = 20000 <= ev["kind"] < 30000
            h.assert_storage_log(ev, ram=is_ram)
            if not is_ram:
                h.boundary_persistent_ids.add(ev["id"])

    def test_11_same_batch_nip09_two_phase_publication(self):
        """A same-batch target gets legacy OK=true but is never exposed to RAM subscribers."""
        h = self.h
        now = int(time.time())
        target = h.factory.event("t11-author", 20001, now, "t11-batch", content="deleted RAM target")
        persistent = h.factory.event("t11-author", 1, now + 1, "t11-batch",
                                     content="persistent event in mixed batch")
        deletion = h.factory.event(
            "t11-author", 5, now + 2, "t11-batch", tags=[["e", target["id"]]],
            content="same-batch same-author deletion",
        )
        wrong_target = h.factory.event(
            "t11-author", 20001, now + 3, "t11-batch", content="wrong-author control target"
        )
        wrong_deletion = h.factory.event(
            "t11-wrong", 5, now + 4, "t11-batch", tags=[["e", wrong_target["id"]]],
            content="same-batch wrong-author control",
        )
        require(target["created_at"] < deletion["created_at"],
                "harness must sort the ephemeral target before its deletion")
        live_filter = {
            "kinds": [20001],
            "authors": [h.factory.key("t11-author")[1]],
            "#t": ["t11-batch"],
        }
        with h.ws("t11-live") as live, h.ws("t11-publisher") as publisher:
            require(live.request(live_filter, "t11-live-sub") == [],
                    "same-batch test live subscription initially not empty")
            responses = h.publish_batch(publisher, [target, persistent, deletion])
            target_ok = responses[target["id"]]
            target_reason = str(target_ok[3]) if len(target_ok) >= 4 else ""
            require(target_ok[2] is True and not target_reason.startswith("deleted:"),
                    f"same-batch target OK must match legacy target-first written semantics: {target_ok!r}")
            h.wait_log(f"Accepted ephemeral event deleted in same batch. id={target['id']}")
            h.assert_storage_log(persistent, ram=False)
            log_text = h.read_text(h.relay_log_path)
            require(f"Accepted ephemeral event in RAM. id={target['id']} " not in log_text,
                    "same-batch deleted target received a normal RAM insertion log")
            require(f"Inserted event. id={target['id']} " not in log_text,
                    "same-batch deleted target received an LMDB insertion log")
            trailing = live.drain(0.7)
            exposed = [m for m in trailing if isinstance(m, list) and len(m) >= 3
                       and m[0] == "EVENT" and m[1] == "t11-live-sub"
                       and m[2].get("id") == target["id"]]
            require(not exposed,
                    "same-batch deleted target was exposed in a live frame: "
                    + "; ".join(message_summary(m) for m in exposed))
            require(h.query({"ids": [target["id"]]}, "t11-deleted-history") == [],
                    "same-batch deleted target remained historically queryable")
            expect_id_set(h.query({"ids": [persistent["id"]]}, "t11-persistent-history"),
                          [persistent], "persistent member of mixed RAM/LMDB deletion batch")

            h.publish_batch(publisher, [wrong_target, wrong_deletion])
            h.assert_storage_log(wrong_target, ram=True)
            live.wait_for(
                lambda m: isinstance(m, list) and len(m) >= 3 and m[0] == "EVENT"
                and m[1] == "t11-live-sub" and m[2].get("id") == wrong_target["id"],
                "wrong-author same-batch control live target",
            )
            expect_id_set(h.query({"ids": [wrong_target["id"]]}, "t11-wrong-control-history"),
                          [wrong_target], "wrong-author same-batch deletion leaves RAM target intact")
            extra = live.drain(0.3)
            require(not [m for m in extra if isinstance(m, list) and len(m) >= 3
                         and m[0] == "EVENT" and m[1] == "t11-live-sub"],
                    "wrong-author control produced duplicate/unexpected live target frames")

    def test_12_cap1_eviction_req_handoff_race(self):
        """Stress journal catchup before NewSub and live delivery after NewSub with cap=1."""
        h = self.h
        self.prepare_race_relay()
        rng = random.Random(h.factory.seed + 12012)
        repetitions = 24
        coverage = collections.Counter()
        schedule_names = ["resident-then-publish", "pair-after-pin", "publish-after-eose"]
        with h.ws("t12-subscriber") as subscriber, h.ws("t12-publisher") as publisher:
            for iteration in range(repetitions):
                schedule = schedule_names[iteration % len(schedule_names)]
                now = int(time.time())
                first = h.factory.event("t12", 20001, now, "t12-race",
                                        content=f"A iteration={iteration}")
                second = h.factory.event("t12", 20001, now + 1, "t12-race",
                                         content=f"B iteration={iteration}")
                sub_id = "t12-handoff"
                current_ids = {first["id"], second["id"]}
                deliveries = {first["id"]: [], second["id"]: []}
                background_seen = set()
                if schedule != "pair-after-pin":
                    h.publish(publisher, first)
                subscriber.send(["REQ", sub_id] + self.race_filters(first, second))
                eose = False
                if schedule != "publish-after-eose":
                    # Do not mistake a not-yet-started REQ for a journal loss. Seeded
                    # delays after the first scan result vary RamEvent/NewSub timing.
                    self.wait_handoff_scan_start(
                        subscriber, sub_id, current_ids, deliveries, background_seen
                    )
                    time.sleep(rng.choice([0.0, 0.0002, 0.0005, 0.001, 0.003, 0.008]))
                    if schedule == "pair-after-pin":
                        h.publish_batch(publisher, [first, second])
                    else:
                        h.publish(publisher, second)
                    eose = self.collect_handoff(
                        subscriber, sub_id, current_ids, deliveries, background_seen,
                        eose, current_ids,
                    )
                    require(deliveries[second["id"]] == ["after"],
                            f"{schedule}: B must be catchup/live after EOSE, got {deliveries}")
                    if schedule == "resident-then-publish":
                        require(deliveries[first["id"]] == ["before"],
                                f"resident A missing from pinned initial results: {deliveries}")
                    else:
                        require(deliveries[first["id"]] == ["after"],
                                f"post-pin A must come from journal/live, got {deliveries}")
                else:
                    # Explicit barrier: NewSub is installed at EOSE, so B exercises
                    # the RamEvent-after-NewSub live path rather than journal replay.
                    eose = self.collect_handoff(
                        subscriber, sub_id, current_ids, deliveries, background_seen,
                        eose, {first["id"]},
                    )
                    require(deliveries[first["id"]] == ["before"],
                            f"post-EOSE schedule resident A not initial: {deliveries}")
                    h.publish(publisher, second)
                    eose = self.collect_handoff(
                        subscriber, sub_id, current_ids, deliveries, background_seen,
                        eose, {second["id"]},
                    )
                    require(deliveries[second["id"]] == ["after"],
                            f"post-EOSE B was not delivered live exactly once: {deliveries}")
                eose = self.drain_handoff(
                    subscriber, sub_id, current_ids, deliveries, background_seen, eose
                )
                require(eose, f"iteration {iteration} ({schedule}) missing EOSE")
                require(len(background_seen) == self.RACE_BACKGROUND_COUNT,
                        f"iteration {iteration}: slowed scan returned {len(background_seen)}/"
                        f"{self.RACE_BACKGROUND_COUNT} persistent events")
                for ev in (first, second):
                    require(len(deliveries[ev["id"]]) == 1,
                            f"iteration {iteration} ({schedule}) accepted publication {ev['content']} "
                            f"not delivered exactly once: {deliveries}")
                pattern = (schedule, deliveries[first["id"]][0], deliveries[second["id"]][0])
                coverage[pattern] += 1
        coverage_text = ", ".join(
            f"{schedule}:A-{first_phase}/B-{second_phase}={count}"
            for (schedule, first_phase, second_phase), count in sorted(coverage.items())
        )
        h.log(f"RACE COVERAGE test_12 repetitions={repetitions} {coverage_text}")
        print(f"INFO test_12 randomized handoff coverage: {coverage_text}", flush=True)

    def test_13_initial_pin_survives_cap1_eviction(self):
        """A is pinned at REQ start, evicted by B mid-scan, and remains initial; B catches up."""
        h = self.h
        self.prepare_race_relay()
        now = int(time.time())
        first = h.factory.event("t13", 20001, now, "t13-pin", content="A pinned resident")
        second = h.factory.event("t13", 20001, now + 1, "t13-pin", content="B evicts A mid-scan")
        sub_id = "t13-pin-sub"
        current_ids = {first["id"], second["id"]}
        deliveries = {first["id"]: [], second["id"]: []}
        background_seen = set()
        with h.ws("t13-subscriber") as subscriber, h.ws("t13-publisher") as publisher:
            h.publish(publisher, first)
            subscriber.send(["REQ", sub_id] + self.race_filters(first, second))
            eose = self.wait_handoff_scan_start(
                subscriber, sub_id, current_ids, deliveries, background_seen
            )
            # At least 1,199 persistent results remain. B now evicts A from residents,
            # but A's shared_ptr remains in this REQ's pinned initial snapshot.
            h.publish(publisher, second)
            eose = self.collect_handoff(
                subscriber, sub_id, current_ids, deliveries, background_seen,
                eose, current_ids,
            )
            eose = self.drain_handoff(
                subscriber, sub_id, current_ids, deliveries, background_seen, eose
            )
        require(eose, "pinned snapshot scenario did not reach EOSE")
        require(len(background_seen) == self.RACE_BACKGROUND_COUNT,
                "pinned snapshot scenario did not complete its slowed persistent scan")
        require(deliveries[first["id"]] == ["before"],
                f"evicted pinned A must appear exactly once before EOSE: {deliveries}")
        require(deliveries[second["id"]] == ["after"],
                f"post-pin B must appear exactly once as catchup/live after EOSE: {deliveries}")
        expect_id_set(h.query({"ids": [first["id"], second["id"]]}, "t13-resident-after"),
                      [second], "cap=1 resident store contains only B after A eviction")

    def test_14_reaccept_after_eviction_is_new_publication(self):
        """Intended semantics: eviction forgets an ID, so A->B->A assigns A a new seq."""
        h = self.h
        h.restart(max_count=1)
        now = int(time.time())
        first = h.factory.event("t14", 20001, now, "t14-reaccept", content="A original and reaccepted")
        second = h.factory.event("t14", 20001, now + 1, "t14-reaccept", content="B evicts first A")
        sub_id = "t14-live-sub"
        live_filter = {"ids": [first["id"], second["id"]]}
        with h.ws("t14-live") as live, h.ws("t14-publisher") as publisher:
            require(live.request(live_filter, sub_id) == [], "reaccept live subscription not initially empty")
            h.publish(publisher, first)
            live.wait_for(
                lambda m: isinstance(m, list) and len(m) >= 3 and m[0] == "EVENT"
                and m[1] == sub_id and m[2].get("id") == first["id"],
                "first A publication",
            )
            h.publish(publisher, second)
            live.wait_for(
                lambda m: isinstance(m, list) and len(m) >= 3 and m[0] == "EVENT"
                and m[1] == sub_id and m[2].get("id") == second["id"],
                "B publication evicting A",
            )
            reaccepted = h.publish(publisher, first)
            reason = str(reaccepted[3]) if len(reaccepted) >= 4 else ""
            require(not reason.startswith("duplicate:"),
                    f"reaccepted evicted A was incorrectly treated as resident duplicate: {reason!r}")
            live.wait_for(
                lambda m: isinstance(m, list) and len(m) >= 3 and m[0] == "EVENT"
                and m[1] == sub_id and m[2].get("id") == first["id"],
                "second A publication after eviction",
            )
            extra = [m for m in live.drain(0.4) if isinstance(m, list) and len(m) >= 3
                     and m[0] == "EVENT" and m[1] == sub_id]
            require(not extra, "A->B->A produced extra live frames beyond three accepted publications")
        log_text = h.read_text(h.relay_log_path)
        first_seqs = [int(value) for value in re.findall(
            rf"Accepted ephemeral event in RAM\. id={re.escape(first['id'])} seq=(\d+)", log_text
        )]
        second_seqs = [int(value) for value in re.findall(
            rf"Accepted ephemeral event in RAM\. id={re.escape(second['id'])} seq=(\d+)", log_text
        )]
        require(first_seqs == [1, 3] and second_seqs == [2],
                f"A->B->A must assign new sequence 3 to reaccepted A; "
                f"A seqs={first_seqs} B seqs={second_seqs}")
        expect_id_set(h.query({"ids": [first["id"], second["id"]]}, "t14-history"),
                      [first], "cap=1 history retains only newest reaccepted A publication")
        h.log("REACCEPT SEMANTICS A->B->A assigns A seq=3 and emits a second live publication")
        print("INFO test_14 intended semantics: evicted A is forgotten; A->B->A is seq 1->2->3 "
              "and A is published live twice", flush=True)

    def test_15_offline_export_scan_excludes_ram(self):
        h = self.h
        h.stop()
        exported, export_path = h.export_events()
        exported_ids = event_ids(exported)
        require(len(exported_ids) == len(set(exported_ids)), "offline export contains duplicate IDs")
        exported_id_set = set(exported_ids)
        leaked = sorted(h.ram_ids & exported_id_set)
        require(not leaked,
                f"RAM-published ephemeral IDs entered LMDB export: {format_ids(leaked)}; "
                f"export={export_path}")
        unexpected_ephemeral = sorted(
            ev["id"] for ev in exported
            if 20000 <= ev["kind"] < 30000 and ev["id"] not in h.legacy_ids
        )
        require(not unexpected_ephemeral,
                "offline export contains non-legacy ephemeral events: "
                f"{format_ids(unexpected_ephemeral)}; export={export_path}")
        missing_persistent = sorted(h.persistent_ids - exported_id_set)
        require(not missing_persistent,
                f"accepted persistent events missing from final LMDB export: "
                f"{format_ids(missing_persistent)}")
        missing_boundaries = sorted(h.boundary_persistent_ids - exported_id_set)
        require(not missing_boundaries,
                f"persistent boundary kinds 19999/30000 missing from export: "
                f"{format_ids(missing_boundaries)}")

        scan_filter = {"kinds": [19999, 20000, 20001, 29999, 30000]}
        scanned, scan_path = h.scan_events(scan_filter)
        scanned_ids = event_ids(scanned)
        require(len(scanned_ids) == len(set(scanned_ids)), "offline scan contains duplicate IDs")
        expected_scanned = {
            ev["id"] for ev in exported if ev["kind"] in set(scan_filter["kinds"])
        }
        require(set(scanned_ids) == expected_scanned,
                f"offline export/scan mismatch; scan={scan_path}\n"
                f"  actual={format_ids(scanned_ids)}\n"
                f"  expected={format_ids(sorted(expected_scanned))}")
        require(not (h.ram_ids & set(scanned_ids)),
                "offline scan returned RAM-published IDs from LMDB: "
                f"{format_ids(sorted(h.ram_ids & set(scanned_ids)))}")
        require(h.boundary_persistent_ids <= set(scanned_ids),
                "offline scan did not return persistent boundary kinds 19999/30000")


    def test_16_eviction_uses_acceptance_order_not_created_at(self):
        h = self.h
        h.restart(max_count=2)
        now = int(time.time())
        events = [
            h.factory.event("t16", 20001, now + 100, "t16-order", content="accepted first"),
            h.factory.event("t16", 20001, now - 30, "t16-order", content="accepted second"),
            h.factory.event("t16", 20001, now + 50, "t16-order", content="accepted third"),
        ]
        filter_obj = {
            "kinds": [20001],
            "authors": [h.factory.key("t16")[1]],
            "#t": ["t16-order"],
        }
        with h.ws("t16-live") as live, h.ws("t16-publisher") as publisher:
            require(live.request(filter_obj, "t16-live-sub") == [], "acceptance-order test not initially empty")
            h.publish_batch(publisher, events)
            live_events = []
            deadline = time.monotonic() + 8
            while len(live_events) < len(events) and time.monotonic() < deadline:
                msg = live.recv(deadline - time.monotonic())
                if isinstance(msg, list) and len(msg) >= 3 and msg[0] == "EVENT" \
                        and msg[1] == "t16-live-sub":
                    live_events.append(msg[2])
            expect_id_order(live_events, events, "live publication follows acceptance order")

        text = self.h.read_text(h.relay_log_path)
        seqs = []
        for index, ev in enumerate(events, start=1):
            match = re.search(
                rf"Accepted ephemeral event in RAM\. id={re.escape(ev['id'])} seq=(\d+)",
                text,
            )
            require(match is not None, f"missing acceptance sequence for id={ev['id']}")
            require(int(match.group(1)) == index,
                    f"acceptance ordinal mismatch for id={ev['id']}: expected {index}, got {match.group(1)}")
            seqs.append(int(match.group(1)))

        retained = h.query(filter_obj, "t16-retained")
        expect_id_set(retained, events[1:],
                      "cap evicts oldest accepted event, not oldest created_at event")
        require(h.count(filter_obj, "t16-count")["count"] == 2,
                "acceptance-order retained COUNT mismatch")

    def test_17_stale_persistent_candidate_backfill(self):
        """Delete paused candidates: persistent P2/P3 and RAM candidates backfill limit=2."""
        h = self.h
        now = int(time.time())
        label = "t17-stale"
        # These records share the tag index but fail the author/kind predicates.
        # Their created_at range sits between P1 and P2, producing many real
        # timeslices without becoming valid candidates themselves.
        rejected_scan_records = [
            h.factory.event(
                "t17-background", 1, now + 100 - (index % 100), label,
                content=f"indexed nonmatch {index}",
            )
            for index in range(2500)
        ]
        h.stop()
        try:
            h.import_events(
                rejected_scan_records, legacy_ephemeral=False,
                stem="import-stale-scan-background",
            )
        finally:
            h.start(max_count=20, query_timeslice=1, db_scan_perf=True)

        p1 = h.factory.event("t17-author", 1, now + 120, label, content="P1 stale")
        p2 = h.factory.event("t17-author", 1, now - 20, label, content="P2 persistent backfill")
        p3 = h.factory.event("t17-author", 1, now - 21, label, content="P3 persistent backfill")
        q1 = h.factory.event("t17-author", 2, now + 120, label, content="Q1 stale for RAM backfill")
        r1 = h.factory.event("t17-author", 20001, now - 22, label, content="R1 RAM backfill")
        r2 = h.factory.event("t17-author", 20001, now - 23, label, content="R2 RAM backfill")
        delete_p1 = h.factory.event(
            "t17-author", 5, now + 121, label, tags=[["e", p1["id"]]], content="delete P1 mid-scan"
        )
        delete_q1 = h.factory.event(
            "t17-author", 5, now + 122, label, tags=[["e", q1["id"]]], content="delete Q1 mid-scan"
        )
        with h.ws("t17-setup-publisher") as publisher:
            for ev in (p1, p2, p3, q1, r1, r2):
                h.publish(publisher, ev)

        primary_filter = {
            "kinds": [1, 20001],
            "authors": [h.factory.key("t17-author")[1]],
            "#t": [label],
            "limit": 2,
        }
        secondary_filter = dict(primary_filter, kinds=[2, 20001])
        with h.ws("t17-primary") as subscriber, h.ws("t17-primary-count") as counter, \
                h.ws("t17-deletion-publisher") as publisher:
            # Pre-arm the deletion without waiting, then start the scans. This avoids
            # the tiny query finishing before an EVENT sent only afterward reaches Writer.
            publisher.send(["EVENT", delete_p1])
            subscriber.send(["REQ", "t17-primary", primary_filter])
            counter.send(["COUNT", "t17-primary-count", primary_filter])
            req_thread, req_result = self.run_response_collector(subscriber, "t17-primary")
            count_thread, count_result = self.run_response_collector(
                counter, "t17-primary-count", count_only=True
            )
            try:
                self.wait_pre_sent_ok(publisher, delete_p1)
                deletion_time = time.monotonic()
            finally:
                req_thread.join(timeout=35)
                count_thread.join(timeout=35)
            req_result = self.finish_response_collector(req_thread, req_result)
            count_result = self.finish_response_collector(count_thread, count_result)
        expect_id_order(req_result["events"], [p2, p3],
                        "stale P1 must be pruned and persistent candidates backfilled")
        require(count_result["count"]["count"] == 2,
                f"mid-scan COUNT included stale P1 or failed to backfill: {count_result['count']}")
        require(deletion_time < req_result["time"] and deletion_time < count_result["time"],
                "P1 deletion did not complete while REQ/COUNT were still in flight; "
                f"delete={deletion_time} req={req_result['time']} count={count_result['time']}")
        full_primary = dict(primary_filter)
        del full_primary["limit"]
        require(h.count(full_primary, "t17-full-primary-count")["count"] == 4,
                "post-deletion full COUNT must contain P2/P3/R1/R2 only")

        with h.ws("t17-secondary") as subscriber, h.ws("t17-secondary-publisher") as publisher:
            publisher.send(["EVENT", delete_q1])
            subscriber.send(["REQ", "t17-secondary", secondary_filter])
            thread, result = self.run_response_collector(subscriber, "t17-secondary")
            try:
                self.wait_pre_sent_ok(publisher, delete_q1)
                secondary_deletion_time = time.monotonic()
            finally:
                thread.join(timeout=35)
            result = self.finish_response_collector(thread, result)
        expect_id_order(result["events"], [r1, r2],
                        "deleted Q1's released slots must be backfilled by pinned RAM candidates")
        require(secondary_deletion_time < result["time"],
                "Q1 deletion did not complete while the RAM-backfill REQ was in flight")
        full_secondary = dict(secondary_filter)
        del full_secondary["limit"]
        require(h.count(full_secondary, "t17-full-secondary-count")["count"] == 2,
                "post-deletion secondary COUNT must contain R1/R2 only")

        log_text = h.read_text(h.relay_log_path)
        for sub_id in ("t17-primary", "t17-primary-count", "t17-secondary"):
            match = re.search(rf"REQ='{re.escape(sub_id)}'.*saveRestores=(\d+)", log_text)
            require(match is not None and int(match.group(1)) > 0,
                    f"missing dbScanPerf evidence of a paused scan for {sub_id}: {match!r}")
        h.log("STALE SCAN EVIDENCE P1/Q1 deletion OKs preceded terminal responses; "
              "dbScanPerf saveRestores > 0 for primary REQ/COUNT and secondary RAM backfill")
        print("INFO test_17 mid-scan evidence: deletion OK preceded REQ/COUNT completion; "
              "all three scans logged saveRestores > 0", flush=True)

    def test_18_delayed_nip09_delivery_tombstones(self):
        """A deleted before delayed handoff must not replay; queued live delivery is also checked."""
        h = self.h
        self.prepare_race_relay()
        now = int(time.time())
        target = h.factory.event("t18-author", 20001, now, "t18-journal", content="journal replay target")
        unused = h.factory.event("t18-author", 20001, now + 1, "t18-journal", content="unused second ID")
        deletion = h.factory.event(
            "t18-author", 5, now + 2, "t18-journal", tags=[["e", target["id"]]],
            content="delete before journal handoff",
        )
        sub_id = "t18-journal-sub"
        current_ids = {target["id"], unused["id"]}
        deliveries = {target["id"]: [], unused["id"]: []}
        background_seen = set()
        with h.ws("t18-journal-client") as subscriber, h.ws("t18-journal-publisher") as publisher:
            race_filter_pair = self.race_filters(target, unused)
            # Keep the final ID-filter handoff pending until after deletion OK.
            # These filters scan the same persistent tag index but match no events,
            # so they add deterministic work without flooding the test client.
            scan_only_filter = dict(race_filter_pair[0], kinds=[2])
            subscriber.send(
                ["REQ", sub_id, race_filter_pair[0]]
                + [dict(scan_only_filter) for _ in range(100)]
                + [race_filter_pair[1]]
            )
            self.wait_handoff_scan_start(
                subscriber, sub_id, current_ids, deliveries, background_seen
            )
            thread, result = self.run_response_collector(subscriber, sub_id)
            try:
                h.publish(publisher, target)
                h.publish(publisher, deletion)
                deletion_time = time.monotonic()
            finally:
                thread.join(timeout=35)
            result = self.finish_response_collector(thread, result)
            require(deletion_time < result["time"],
                    "journal scenario deletion did not complete before EOSE")
            after_eose = subscriber.drain(0.6)
        before_eose_target = [ev for ev in result["events"] if ev["id"] == target["id"]]
        after_eose_target = [m[2] for m in after_eose if isinstance(m, list) and len(m) >= 3
                             and m[0] == "EVENT" and m[1] == sub_id
                             and m[2].get("id") == target["id"]]
        delivered = before_eose_target + after_eose_target
        require(not delivered,
                f"A arrived via delayed journal/live handoff after deletion OK: {event_ids(delivered)}; "
                f"before_or_at_eose={len(before_eose_target)} after_eose={len(after_eose_target)} "
                f"delete_time={deletion_time} eose_time={result['time']}")
        require(h.query({"ids": [target["id"]]}, "t18-journal-history") == [],
                "journal-deleted A remained historically queryable")

        # Established-monitor control: A's RamEvent is queued before the deletion.
        # A frame genuinely delivered before deletion OK is legal; any later one is not.
        live_target = h.factory.event(
            "t18-author", 20001, int(time.time()) + 3, "t18-live", content="queued live RamEvent target"
        )
        live_deletion = h.factory.event(
            "t18-author", 5, int(time.time()) + 4, "t18-live", tags=[["e", live_target["id"]]],
            content="delete queued live target",
        )
        live_sub_id = "t18-live-sub"
        received = []
        listener_error = []
        stop_listener = threading.Event()
        with h.ws("t18-live-client") as live, h.ws("t18-live-publisher") as publisher:
            require(live.request({"ids": [live_target["id"]]}, live_sub_id) == [],
                    "queued-live control subscription not initially empty")

            def listen():
                try:
                    while not stop_listener.is_set():
                        msg = live.recv(0.1)
                        if isinstance(msg, list) and len(msg) >= 3 and msg[0] == "EVENT" \
                                and msg[1] == live_sub_id and msg[2].get("id") == live_target["id"]:
                            received.append((time.monotonic(), msg[2]))
                except Exception as exc:
                    if not stop_listener.is_set():
                        listener_error.append(exc)

            listener = threading.Thread(target=listen, name="t18-live-listener")
            listener.start()
            try:
                h.publish(publisher, live_target)
                h.publish(publisher, live_deletion)
                live_deletion_time = time.monotonic()
                time.sleep(0.5)
            finally:
                stop_listener.set()
                listener.join(timeout=3)
        require(not listener.is_alive(), "queued-live listener did not terminate")
        require(not listener_error, f"queued-live listener failed: {listener_error}")
        late = [ev["id"] for received_at, ev in received if received_at >= live_deletion_time]
        require(not late,
                f"queued live RamEvent delivered A after deletion OK: {format_ids(late)}")
        require(h.query({"ids": [live_target["id"]]}, "t18-live-history") == [],
                "queued-live deleted A remained historically queryable")
        h.log(f"DELAYED NIP09 journal frames=0; established-monitor frames before deletion={len(received)}")
        print(f"INFO test_18 journal replay suppressed; established live control delivered "
              f"{len(received)} frame(s) before deletion and zero after", flush=True)

    def test_19_capture_budget_rejections(self):
        h = self.h
        h.restart(max_count=20, max_query_captured=3, max_total_captured=1000,
                  max_req_filter_size=256)
        now = int(time.time())
        resident = h.factory.event("t19-per-query", 20001, now, "t19-capture", content="capture resident")
        with h.ws("t19-per-query-publisher") as publisher:
            h.publish(publisher, resident)
        many_filters = [{"ids": [resident["id"]], "limit": 1} for _ in range(201)]
        with h.ws("t19-per-query-req") as client:
            client.expect_closed(
                "REQ", many_filters, "t19-many-req", "per-query captured entry limit"
            )
            expect_id_set(client.request({"ids": [resident["id"]]}, "t19-small-after-req"),
                          [resident], "small REQ after 201-filter per-query rejection")
        with h.ws("t19-per-query-count") as client:
            client.expect_closed(
                "COUNT", many_filters, "t19-many-count", "per-query captured entry limit"
            )
            require(client.count({"ids": [resident["id"]]}, "t19-small-after-count")["count"] == 1,
                    "small COUNT after per-query rejection failed")
        require(h.proc is not None and h.proc.poll() is None,
                "relay crashed after per-query capture rejection")

        # Two slow queries pin two RAM entries each (4/5 globally). A third
        # two-entry pin exceeds the global budget; a one-entry query still fits.
        self.prepare_race_relay()
        h.restart(max_count=20, query_timeslice=1, max_filter_limit=5000,
                  max_query_captured=10, max_total_captured=5, max_req_filter_size=1100,
                  db_scan_perf=True, req_workers=3)
        first = h.factory.event("t19-global", 20001, int(time.time()), "t19-global", content="global A")
        second = h.factory.event("t19-global", 20001, int(time.time()) + 1, "t19-global", content="global B")
        with h.ws("t19-global-publisher") as publisher:
            h.publish(publisher, first)
            h.publish(publisher, second)
        race_filter_pair = self.race_filters(first, second)
        # Long non-matching tag scans keep both RAM pins alive across the
        # overflow REQ. Three workers let the overflow request run while the
        # two scans are active instead of waiting behind one until it finishes.
        scan_only_filter = dict(race_filter_pair[0], kinds=[2])
        slow_filters = [dict(scan_only_filter) for _ in range(1000)] + [race_filter_pair[1]]
        q1 = h.ws("t19-global-slow1")
        q2 = h.ws("t19-global-slow2")
        q3 = h.ws("t19-global-overflow")
        try:
            for client, sub_id in ((q1, "t19-global-slow1"), (q2, "t19-global-slow2")):
                client.send(["REQ", sub_id] + slow_filters)
            # Keep both pins inside their persistent scans; waiting for result
            # events here would let the pins reach monitor handoff and release.
            pin_deadline = time.monotonic() + 8
            while self.metric_value("nostr_ephemeral_store_pins") < 2:
                if time.monotonic() >= pin_deadline:
                    raise TestFailure(
                        "two global-budget query pins did not become live; "
                        f"entries={self.metric_value('nostr_ephemeral_store_pinned_entries')}"
                    )
                time.sleep(0.005)
            require(self.metric_value("nostr_ephemeral_store_pins") == 2,
                    "global-budget overlap must hold exactly two query pins")
            require(self.metric_value("nostr_ephemeral_store_pinned_entries") == 4,
                    "two slow queries must retain exactly four captured RAM entries")
            q3.expect_closed(
                "REQ", [race_filter_pair[1]], "t19-global-overflow", "global pinned entry limit"
            )
            expect_id_set(h.query({"ids": [first["id"]]}, "t19-small-global"),
                          [first], "small query succeeds while global budget has exactly one slot")
            require(h.proc is not None and h.proc.poll() is None,
                    "relay crashed after global capture rejection")
        finally:
            q1.close()
            q2.close()
            q3.close()
        drain_deadline = time.monotonic() + 5
        while (self.metric_value("nostr_ephemeral_store_pins")
               or self.metric_value("nostr_ephemeral_store_pinned_entries")):
            if time.monotonic() >= drain_deadline:
                raise TestFailure("query pin metrics did not drain after clients closed")
            time.sleep(0.005)
        require(self.metric_value("nostr_ephemeral_store_events") == 2,
                "resident-event gauge changed during capture-budget test")
        require(self.metric_value("nostr_ephemeral_store_journal_entries") == 0,
                "journal gauge did not drain after the final query pin closed")
        print("INFO test_19 capture coverage: 201-filter REQ/COUNT per-query rejection; "
              "overlapping slow-pin global rejection; small queries remained healthy", flush=True)


TEST_METHODS = [
    "test_01_persistent_vs_ram_publish_and_id_req",
    "test_02_mixed_lmdb_ram_union_order_limit_dedup_count",
    "test_03_duplicate_ok_no_duplicate_delivery",
    "test_04_live_limit0_and_close",
    "test_05_repeated_req_eose_burst_handoff",
    "test_06_count_cap_evicts_oldest_sequence",
    "test_07_ttl_cron_expiry",
    "test_08_nip09_ram_deletion_and_tombstones",
    "test_09_restart_resets_ram_preserves_lmdb",
    "test_10_kind_boundaries",
    "test_11_same_batch_nip09_two_phase_publication",
    "test_12_cap1_eviction_req_handoff_race",
    "test_13_initial_pin_survives_cap1_eviction",
    "test_14_reaccept_after_eviction_is_new_publication",
    "test_15_offline_export_scan_excludes_ram",
    "test_16_eviction_uses_acceptance_order_not_created_at",
    "test_17_stale_persistent_candidate_backfill",
    "test_18_delayed_nip09_delivery_tombstones",
    "test_19_capture_budget_rejections",
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, help="path to the already-built candidate strfry")
    parser.add_argument("--keep-temp", action="store_true", help="preserve the temp directory even on success")
    parser.add_argument("--seed", type=int, default=20001, help="deterministic event/key seed (default: 20001)")
    parser.add_argument("--skip", action="append", choices=TEST_METHODS, default=[],
                        help="skip a named timing-sensitive test (explicitly reported)")
    args = parser.parse_args()

    binary = Path(args.binary).expanduser().resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print(f"FATAL candidate binary is not executable: {binary}", file=sys.stderr)
        return 2

    root = Path(tempfile.mkdtemp(prefix="strfry-ram-ws-"))
    harness = None
    passed = []
    failed = []
    fatal = None
    print(f"SEED {args.seed}")
    methods = [name for name in TEST_METHODS if name not in args.skip]
    for name in args.skip:
        print(f"SKIP {name}")
    try:
        harness = RelayHarness(binary, root, args.seed)
        harness.log(f"SUITE seed={args.seed} binary={binary} root={root}")
        suite = RamWebSocketSuite(harness)
        harness.start()
        for method_name in methods:
            harness.log(f"TEST BEGIN {method_name}")
            try:
                getattr(suite, method_name)()
            except Exception as exc:
                failed.append((method_name, exc))
                harness.log(f"TEST FAIL {method_name}: {exc}\n{traceback.format_exc()}")
                if harness.relay_log_path is not None:
                    harness.log(
                        f"RELAY LOG TAIL after {method_name} ({harness.relay_log_path}):\n"
                        f"{harness.read_log_tail(harness.relay_log_path)}"
                    )
                print(f"FAIL {method_name}: {exc}", flush=True)
            else:
                passed.append(method_name)
                harness.log(f"TEST PASS {method_name}")
                print(f"PASS {method_name}", flush=True)
    except Exception as exc:
        fatal = exc
        if harness is not None:
            harness.log(f"FATAL {exc}\n{traceback.format_exc()}")
        print(f"FATAL {exc}", file=sys.stderr)
    finally:
        if harness is not None:
            try:
                harness.stop()
            except Exception as exc:
                fatal = fatal or exc
                print(f"FAIL final relay stop: {exc}", file=sys.stderr)
            harness.log(f"SUITE END passed={len(passed)} failed={len(failed)} fatal={fatal!r}")
            harness.suite_log.close()

    preserve = bool(args.keep_temp or failed or fatal)
    if preserve:
        print(f"PRESERVED temp={root}")
        print(f"LOGS {root / 'logs'}")
        print(f"REPRO python -B test/ram_ws_suite.py --binary ./strfry --seed {args.seed} --keep-temp")
    else:
        shutil.rmtree(root)
    total = len(methods)
    print(f"SUMMARY total={total} passed={len(passed)} failed={len(failed) + (1 if fatal else 0)} skipped={len(args.skip)}")
    return 1 if failed or fatal or len(passed) != total else 0


if __name__ == "__main__":
    sys.exit(main())
