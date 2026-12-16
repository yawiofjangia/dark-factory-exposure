import base64
import concurrent.futures
import hashlib
import http.client
import json
import os
import random
import select
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from threading import Event, Thread
from unittest.mock import patch

import service


FIXTURE = {
    "teams": [{"team_id": "team-a", "token": "team"}, {"team_id": "team-b", "token": "other"}],
    "deployments": [
        {"deployment_id": "d2", "team_id": "team-b", "criticality": 2, "windows": [0]},
        {"deployment_id": "d1", "team_id": "team-a", "criticality": 3, "windows": [0, 1]},
    ],
    "feed_token": "feed",
    "scanner_token": "scanner",
    "ops_token": "ops",
}


class RunningService:
    def __init__(self, filename, shared_key_file=None):
        self.filename = filename
        self.shared_key_file = shared_key_file
        self.process = None

    def start(self):
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(Path(__file__).with_name("service.py"))],
            env={
                **os.environ,
                "PORT": "0",
                "EXPOSURE_DB": str(self.filename),
                "EXPOSURE_EXPORT_KEY_FILE": str(self.shared_key_file) if self.shared_key_file else "",
            },
            stdout=subprocess.PIPE,
        )
        readable, _, _ = select.select([self.process.stdout], [], [], 5)
        if not readable:
            raise RuntimeError("The test service did not report its port.")
        self.port = int(self.process.stdout.readline())
        if self.call("GET", "/health")[0] != 200:
            raise RuntimeError("The test service failed to start.")

    def kill(self):
        if self.process:
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait(timeout=5)
            self.process.stdout.close()

    def call(self, method, path, token=None, body=None, key=None, raw=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        if body is not None:
            headers["Content-Type"] = "application/json"
            raw = json.dumps(body)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            conn.request(method, path, body=raw, headers=headers)
            response = conn.getresponse()
            payload = response.read()
            return response.status, json.loads(payload) if payload else None
        finally:
            conn.close()


class ServiceTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.db_dir = Path(temporary.name)
        self.server = RunningService(self.db_dir / "state.sqlite")
        self.addCleanup(self.server.kill)
        self.server.start()
        self.call = self.server.call
        self.assertEqual(self.call("POST", "/_test/reset", body=FIXTURE), (204, None))
        self.key = 0

    def post(self, path, caller, **body):
        self.key += 1
        return self.call("POST", path, caller, body=body, key=str(self.key))

    def error(self, result, status, code):
        self.assertEqual(result[0], status, result)
        self.assertEqual(result[1]["error"]["code"], code)
        self.assertTrue(result[1]["error"]["message"])

    def release(self, package, version, day=0):
        result = self.post("/releases", "feed", package=package, version=version, day=day)
        self.assertEqual(result[0], 201, result)
        return result

    def advisory(self, advisory_id, package, low, high, day, severity=90, ranges=None):
        result = self.post(
            "/advisories", "feed", advisory_id=advisory_id, package=package, severity=severity,
            likelihood=800, day=day, ranges=ranges or [{"introduced": low, "fixed": high}],
        )
        self.assertEqual(result[0], 201, result)
        return result

    def scan(self, deployment, day, **packages):
        result = self.post(
            f"/deployments/{deployment}/scans", "scanner", day=day,
            packages=[{"package": package, "version": version} for package, version in packages.items()],
        )
        self.assertEqual(result[0], 200, result)
        return result[1]["deployment"]

    def exposures(self, token="ops", query=""):
        status, body = self.call("GET", "/exposures" + query, token)
        self.assertEqual(status, 200, body)
        return body

    def test_validation_and_error_precedence(self):
        path = "/deployments/missing/changes"
        self.error(self.call("POST", path, raw="{"), 401, "unauthenticated")
        self.error(self.call("POST", path, "scanner", raw="{"), 403, "forbidden")
        self.error(self.call("POST", path, "ops", raw="{"), 404, "not_found")
        self.error(self.call("POST", "/plans", "ops", raw='{"day":1,"day":0,"slots":1}'),
                   422, "validation_failed")
        self.error(self.call("POST", "/plans", "ops", body={"day": 0, "slots": 1}),
                   422, "validation_failed")
        self.error(self.post("/plans", "ops", day=True, slots=0), 422, "validation_failed")
        self.error(self.post("/plans", "ops", day=0, slots=0, extra=1), 422, "validation_failed")
        self.error(self.post("/releases", "feed", package="p", version="01.1.0", day=0),
                   422, "validation_failed")
        self.error(self.post("/tokens", "ops", token="next", role="feed", team_id="team-a", day=0),
                   422, "validation_failed")
        self.error(self.call("GET", "/deployments/d2", "team"), 404, "not_found")
        self.error(self.call("GET", "/exposures?deployment_id=d2&limit=0", "team"), 404, "not_found")
        self.error(self.call("GET", "/exposures?after=d1%2Fa%2Fb", "ops"), 422, "validation_failed")
        huge_day = 10 ** 80
        self.assertEqual(self.post("/plans", "ops", day=huge_day, slots=0)[1]["plan"]["day"], huge_day)
        self.error(self.post("/plans", "ops", day=1, slots=0), 409, "stale_time")

    def test_exposure_lifecycle_visibility_and_risk(self):
        for version in ("1.9.0", "1.10.0", "2.0.0"):
            self.release("p", version)
        self.advisory("A", "p", None, "2.0.0", 0)
        self.scan("d2", 1, p="1.9.0")
        self.scan("d1", 2, p="1.9.0")
        self.advisory("B", "p", "1.10.0", "2.0.0", 3, severity=70)
        self.scan("d1", 4, p="1.10.0")
        rows = self.exposures("team")["exposures"]
        self.assertEqual([(r["advisory_id"], r["opened_day"], r["fix_by"]) for r in rows],
                         [("A", 2, 9), ("B", 4, 34)])
        self.assertEqual(rows[0]["version"], "1.10.0")
        self.assertEqual(self.post("/advisories/A/exploited", "feed", day=9)[0], 200)
        self.assertFalse(self.exposures("team")["exposures"][0]["overdue"])
        self.assertEqual(self.post("/deployments/d1/changes", "ops", day=10, criticality=5)[0], 200)
        self.assertEqual(self.call("GET", "/summary", "ops"), (200, {
            "day": 10, "open_exposures": 3, "overdue": 2, "exploited_open": 2,
            "risk": 5 * (90 * 10 * 5 + 70) + 2 * 90 * 10 * 5,
        }))
        self.assertTrue(self.exposures(query="?limit=1")["has_more"])
        next_page = self.exposures(query="?after=d1%2FA")
        self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in next_page["exposures"]],
                         [("d1", "B"), ("d2", "A")])
        self.scan("d1", 11, p="2.0.0")
        self.assertEqual(self.exposures("team")["exposures"], [])
        self.scan("d1", 12, p="1.10.0")
        self.assertEqual([r["fix_by"] for r in self.exposures("team")["exposures"]], [19, 42])
        self.assertEqual(self.scan("d1", 13)["packages"], [])

    def test_plans_reduce_risk_and_respect_slots_and_windows(self):
        for package in ("p", "q"):
            for version in ("1.0.0", "1.9.0", "1.10.0"):
                self.release(package, version)
        self.scan("d1", 0, p="1.0.0", q="1.0.0")
        self.scan("d2", 0, p="1.0.0")
        self.advisory("A", "p", None, "1.9.0", 0)
        self.advisory("B", "p", None, "1.10.0", 0)
        self.advisory("C", "p", "1.9.0", "1.10.0", 0)
        self.advisory("D", "q", None, "1.9.0", 0, severity=0)
        self.advisory("E", "q", "1.9.0", None, 0)
        status, result = self.post("/plans", "ops", day=1, slots=3)
        self.assertEqual(status, 201)
        self.assertEqual(result["plan"]["upgrades"], [
            {"deployment_id": "d1", "package": "p", "version": "1.10.0"},
            {"deployment_id": "d1", "package": "q", "version": "1.9.0"},
        ])
        self.assertEqual(self.call("GET", "/deployments/d1", "team")[1]["deployment"]["packages"], [
            {"package": "p", "version": "1.0.0"}, {"package": "q", "version": "1.0.0"},
        ])
        self.error(self.post("/plans", "ops", day=1, slots=1), 409, "already_planned")
        self.scan("d1", 1, p="1.10.0", q="1.9.0")
        self.assertEqual([r["advisory_id"] for r in self.exposures("team")["exposures"]], ["E"])
        self.assertEqual(self.post("/plans", "ops", day=2, slots=5)[1]["plan"]["upgrades"], [])

    def test_retries_survive_token_rotation_kill_and_state_transfer(self):
        bad_scan = {"day": 10, "packages": [{"package": "p", "version": "1.0.0"}]}
        denied = self.call("POST", "/deployments/d1/scans", "scanner", bad_scan, "same")
        self.error(denied, 409, "unknown_release")
        self.release("p", "1.0.0", day=2)
        self.release("p", "1.1.0", day=2)
        self.advisory("A", "p", None, "1.1.0", 2)
        self.scan("d1", 3, p="1.0.0")
        self.assertEqual(self.post("/tokens", "ops", role="scanner", token="new", day=5),
                         (200, {"token": {"role": "scanner", "day": 5}}))
        self.error(self.post("/tokens", "ops", role="feed", token="scanner", day=5), 409, "token_taken")
        self.error(self.call("POST", "/deployments/d1/scans", "scanner", bad_scan, "same"),
                   401, "unauthenticated")
        plan = self.call("POST", "/plans", "ops", {"day": 7, "slots": 1}, "plan")
        self.assertEqual(plan[1]["plan"]["upgrades"],
                         [{"deployment_id": "d1", "package": "p", "version": "1.1.0"}])
        self.assertEqual(self.call("POST", "/deployments/d1/scans", "new", bad_scan, "same"), denied)
        self.error(self.call("POST", "/deployments/d2/scans", "new", bad_scan, "same"),
                   409, "idempotency_key_reuse")
        self.error(self.post("/plans", "ops", day=6, slots=1), 409, "stale_time")
        self.assertEqual(self.post("/tokens", "ops", team_id="team-a", token="reader", day=8)[0], 200)
        self.server.kill()
        self.server.start()
        summary = self.call("GET", "/summary", "ops")
        self.assertEqual(summary[1]["day"], 8)
        self.assertEqual(self.call("POST", "/plans", "ops", {"slots": 1, "day": 7}, "plan"), plan)
        self.assertEqual(self.call("POST", "/deployments/d1/scans", "new", bad_scan, "same"), denied)
        export = self.call("GET", "/_test/export")[1]
        clone = RunningService(self.db_dir / "clone.sqlite", self.db_dir / "state.sqlite.export-key")
        self.addCleanup(clone.kill)
        clone.start()
        self.assertEqual(clone.call("POST", "/_test/import", body=export), (204, None))
        self.assertEqual(clone.call("GET", "/summary", "ops"), summary)
        self.assertEqual(clone.call("GET", "/exposures", "reader"), self.call("GET", "/exposures", "reader"))
        self.assertEqual(clone.call("POST", "/plans", "ops", {"day": 7, "slots": 1}, "plan"), plan)
        self.assertEqual(clone.call("POST", "/deployments/d1/scans", "new", bad_scan, "same"), denied)
        self.error(clone.call("POST", "/_test/import", body={"format": "fake"}), 422, "validation_failed")
        self.assertEqual(clone.call("GET", "/summary", "ops"), summary)

    def test_export_requires_trusted_signature_after_reset_and_restart(self):
        self.release("p", "1.0.0", day=4)
        export = self.call("GET", "/_test/export")[1]
        with tempfile.TemporaryDirectory() as directory:
            clone = RunningService(Path(directory) / "untrusted.sqlite")
            try:
                clone.start()
                self.error(clone.call("POST", "/_test/import", body=export), 422, "validation_failed")
            finally:
                clone.kill()
        compressed = base64.b64decode(export["payload"])
        journal = zlib.decompress(compressed)
        tampered = zlib.compress(journal.replace(b'"p","version"', b'"q","version"'))
        self.assertNotEqual(zlib.decompress(tampered), journal)
        forged = {
            **export, "payload": base64.b64encode(tampered).decode("ascii"),
            "signature": hashlib.sha256(tampered).hexdigest(),
        }
        self.error(self.call("POST", "/_test/import", body=forged), 422, "validation_failed")
        self.assertEqual(self.call("GET", "/summary", "ops")[1]["day"], 4)
        self.assertEqual(self.call("POST", "/_test/reset", body=FIXTURE), (204, None))
        self.server.kill()
        self.server.start()
        self.assertEqual(self.call("GET", "/summary", "ops")[1]["day"], 0)
        self.assertEqual(self.call("POST", "/_test/import", body=export), (204, None))
        self.server.kill()
        self.server.start()
        self.assertEqual(self.call("GET", "/summary", "ops")[1]["day"], 4)
        self.assertEqual(self.call("GET", "/_test/export")[1], export)
        body = {"day": 8, "package": "q", "version": "1.0.0"}
        newer = self.call("POST", "/releases", "feed", body, "tail")
        self.assertEqual(newer[0], 201)
        updated = self.call("GET", "/_test/export")[1]
        self.server.kill()
        self.server.start()
        self.assertEqual(self.call("GET", "/summary", "ops")[1]["day"], 8)
        self.assertEqual(self.call("POST", "/releases", "feed", body, "tail"), newer)
        self.assertEqual(self.call("POST", "/_test/import", body=updated), (204, None))
        self.assertEqual(self.call("GET", "/_test/export")[1], updated)

    def test_utf8_key_lengths_and_durable_replay(self):
        body = {"package": "p", "version": "1.0.0", "day": 0}
        path = "/releases"
        key = ("é" * 101).encode("utf-8")
        initial = self.call("POST", path, "feed", body=body, key=key)
        self.assertEqual(initial[0], 201)
        boundary = ("界" * 200).encode("utf-8")
        over_boundary = ("界" * 201).encode("utf-8")
        self.assertEqual(self.call("POST", path, "feed", {**body, "package": "q"}, boundary)[0], 201)
        self.error(self.call("POST", path, "feed", {**body, "package": "r"}, over_boundary),
                   422, "validation_failed")
        self.server.kill()
        self.server.start()
        self.assertEqual(self.call("POST", path, "feed", body=body, key=key), initial)
        self.error(self.call("POST", path, "feed", {**body, "version": "1.0.1"}, key),
                   409, "idempotency_key_reuse")

    def test_concurrent_release_requests_serialize(self):
        def request(index):
            return self.call("POST", "/releases", "feed", {
                "day": 7, "package": "p", "version": "1.0.0",
            }, f"group-{index % 2}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
            results = list(pool.map(request, range(48)))
        self.assertEqual({status for status, _ in results}, {201, 409})
        self.assertTrue(all(result == results[index % 2] for index, result in enumerate(results)))
        self.error(next(result for result in results if result[0] == 409), 409, "already_released")
        self.assertEqual(self.call("GET", "/summary", "ops")[1]["day"], 7)


class ImportConcurrencyTest(unittest.TestCase):
    def test_live_reads_and_writes_complete_before_import_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = service.Store(Path(tmp) / "state.sqlite")
            self.addCleanup(store.db.close)
            self.addCleanup(store.export_db.close)
            server = service.Server(("127.0.0.1", 0), store)
            serving = Thread(target=server.serve_forever)
            serving.start()
            try:
                client = RunningService(None)
                client.port = server.server_port
                call = client.call
                self.assertEqual(call("POST", "/_test/reset", body=FIXTURE), (204, None))
                retained = {"day": 4, "package": "retained", "version": "1.0.0"}
                first = call("POST", "/releases", "feed", retained, "retained")
                self.assertEqual(first[0], 201)
                snapshot = call("GET", "/_test/export")[1]
                self.assertEqual(call("POST", "/plans", "ops", {"day": 8, "slots": 0}, "live")[0], 201)
                paused, proceed = Event(), Event()
                replay = service.replay

                def slow_replay(*args):
                    paused.set()
                    if not proceed.wait(timeout=5):
                        raise RuntimeError("The import test did not release replay.")
                    return replay(*args)

                with patch.object(service, "replay", slow_replay):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                        incoming = pool.submit(call, "POST", "/_test/import", body=snapshot)
                        try:
                            self.assertTrue(paused.wait(timeout=3))
                            self.assertEqual(call("GET", "/summary", "ops")[1]["day"], 8)
                            later = {"day": 9, "package": "later", "version": "1.0.0"}
                            self.assertEqual(call("POST", "/releases", "feed", later, "later")[0], 201)
                            self.assertEqual(call("GET", "/summary", "ops")[1]["day"], 9)
                            self.assertNotEqual(call("GET", "/_test/export")[1], snapshot)
                            self.assertFalse(incoming.done())
                        finally:
                            proceed.set()
                        self.assertEqual(incoming.result(timeout=3), (204, None))
                self.assertEqual(call("GET", "/summary", "ops")[1]["day"], 4)
                self.assertEqual(call("GET", "/_test/export")[1], snapshot)
                self.assertEqual(call("POST", "/releases", "feed", retained, "retained"), first)
                self.assertEqual(call("POST", "/releases", "feed", {**later, "day": 5}, "later")[0], 201)
            finally:
                server.shutdown()
                serving.join()
                server.server_close()


class JournalStreamTest(unittest.TestCase):
    def test_rows_cross_input_and_output_chunk_boundaries(self):
        rows = [
            b"null",
            b'"' + b"a" * (3 * service.JOURNAL_OUTPUT_CHUNK) + b'"',
            b'"' + random.Random(0).randbytes(120_000).hex().encode("ascii") + b'"',
            b"[]",
        ]
        for ending in (b"", b"\n"):
            payload = zlib.compress(b"\n".join(rows) + ending)
            self.assertEqual(list(service.journal_lines(payload)), rows)
            for malformed in (payload[:-1], payload + b"trailing"):
                with self.assertRaises(zlib.error):
                    list(service.journal_lines(malformed))


if __name__ == "__main__":
    unittest.main()
