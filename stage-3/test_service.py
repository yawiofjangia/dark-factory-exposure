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
from versions import parse_version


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
    def __init__(self, filename, shared_key_file=None, source=None):
        self.filename = filename
        self.shared_key_file = shared_key_file
        self.source = source or Path(__file__).with_name("service.py")
        self.process = None

    def start(self):
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(self.source)],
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

    def call(self, method, path, token=None, body=None, key=None, raw=None, token_encoding=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = b"Bearer " + token if isinstance(token, bytes) else f"Bearer {token}"
        if token_encoding is not None:
            headers["X-Exposure-Token-Encoding"] = token_encoding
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

    def test_unicode_bearer_uses_the_exact_utf8_identity(self):
        token = "ops-é界"
        encoded = token.encode("utf-8")
        similar = "ops-e\u0301界".encode("utf-8")
        fixture = {
            **FIXTURE,
            "ops_token": token,
            "scanner_token": encoded.decode("latin-1"),
            "feed_token": similar.decode("latin-1"),
        }
        self.assertEqual(self.call("POST", "/_test/reset", body=fixture), (204, None))
        self.assertEqual(self.call("GET", "/summary", encoded)[0], 200)
        self.error(self.call("POST", "/plans", similar, raw="{"), 401, "unauthenticated")
        self.error(self.call("POST", "/plans", fixture["scanner_token"].encode("utf-8"), raw="{"),
                   403, "forbidden")
        self.error(self.call("POST", "/plans", encoded, raw="{"), 422, "validation_failed")
        self.assertEqual(self.call("POST", "/_test/reset", body={**FIXTURE, "ops_token": "ops-é"}), (204, None))
        self.assertEqual(self.call("GET", "/summary", "ops-é".encode("utf-8"))[0], 200)
        self.assertEqual(self.call("GET", "/summary", "ops-é".encode("latin-1"))[0], 200)
        raw_space = base64.b64encode("ops-é ".encode("utf-8"))
        self.error(self.call("GET", "/summary", raw_space, token_encoding="base64"), 401, "unauthenticated")
        self.assertEqual(self.call("POST", "/_test/reset", body={**FIXTURE, "ops_token": "ops-é "}), (204, None))
        self.assertEqual(self.call("GET", "/summary", raw_space, token_encoding="base64")[0], 200)
        self.error(self.call("GET", "/summary", "not!base64", token_encoding="base64"), 401, "unauthenticated")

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
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "1.10.0"},
            {"deployment_id": "d1", "ecosystem": "plain", "package": "q", "version": "1.9.0"},
        ])
        self.assertEqual(self.call("GET", "/deployments/d1", "team")[1]["deployment"]["packages"], [
            {"ecosystem": "plain", "package": "p", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "q", "version": "1.0.0"},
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
                         [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "1.1.0"}])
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

    def test_ecosystem_identity_and_equivalent_scans_preserve_version_text(self):
        for ecosystem, values in {
            "plain": ("1.0.0", "2.0.0"),
            "wren": ("1.0.0+published", "2.0.0"),
            "heron": ("1.0", "2.0"),
            "crane": ("1.01", "2.0"),
        }.items():
            for value in values:
                self.assertEqual(self.post("/releases", "feed", ecosystem=ecosystem, package="lib",
                                           version=value, day=0)[0], 201)
            result = self.post("/advisories", "feed", advisory_id=ecosystem, ecosystem=ecosystem,
                               package="lib", ranges=[{"introduced": None, "fixed": values[1]}],
                               severity=90, likelihood=100, day=0)
            self.assertEqual(result[1]["advisory"]["ecosystem"], ecosystem)
        self.error(self.post("/releases", "feed", ecosystem="wren", package="lib",
                             version="1.0.0+different", day=0), 409, "already_released")
        self.error(self.post("/releases", "feed", ecosystem="heron", package="lib",
                             version="0!2.0.0", day=0), 409, "already_released")
        self.error(self.post("/advisories", "feed", advisory_id="zero", ecosystem="heron", package="lib",
                             ranges=[{"introduced": "1.0", "fixed": "1.0.0"}], severity=0,
                             likelihood=0, day=0), 422, "validation_failed")
        for day, wren in ((1, "1.0.0+scanned"), (2, "1.0.0+rescanned")):
            spellings = {"wren": wren, "heron": "0!1.0.0", "crane": "1.1-00", "plain": "1.0.0"}
            packages = [{"package": "lib", "ecosystem": ecosystem, "version": version}
                        for ecosystem, version in spellings.items()]
            status, body = self.post("/deployments/d1/scans", "scanner", day=day, packages=packages)
            self.assertEqual(status, 200, body)
            self.assertEqual([row["ecosystem"] for row in body["deployment"]["packages"]],
                             ["crane", "heron", "plain", "wren"])
        rows = self.exposures(query="?ecosystem=wren&limit=1")
        self.assertFalse(rows["has_more"])
        self.assertEqual([(row["version"], row["opened_day"], row["fix_by"]) for row in rows["exposures"]],
                         [("1.0.0+rescanned", 1, 8)])
        self.error(self.call("GET", "/exposures?ecosystem=unknown", "ops"), 422, "validation_failed")
        self.error(self.post("/deployments/d1/scans", "scanner", day=2, packages=packages + [packages[0]]),
                   422, "validation_failed")

    def test_shared_targets_yanks_and_team_freezes(self):
        fixture = {**FIXTURE, "deployments": [
            {**FIXTURE["deployments"][0], "windows": [0, 1, 2]},
            {**FIXTURE["deployments"][1], "windows": [0, 1, 2]},
            {"deployment_id": "d3", "team_id": "team-a", "criticality": 5, "windows": [0, 1, 2]},
        ]}
        self.assertEqual(self.call("POST", "/_test/reset", body=fixture), (204, None))
        for version in ("1.0", "2.0", "3.0"):
            self.assertEqual(self.post("/releases", "feed", ecosystem="heron", package="p",
                                       version=version, day=0)[0], 201)
        self.assertEqual(self.post("/advisories", "feed", ecosystem="heron", package="p", advisory_id="h",
                                   ranges=[{"introduced": None, "fixed": "2.0"}],
                                   severity=90, likelihood=500, day=0)[0], 201)
        for deployment in ("d1", "d2", "d3"):
            self.assertEqual(self.post(f"/deployments/{deployment}/scans", "scanner", day=0,
                                       packages=[{"ecosystem": "heron", "package": "p", "version": "1"}])[0], 200)
        freeze = {"deployment_id": "d2", "from": 0, "until": 1, "day": 0}
        self.error(self.post("/freezes", "team", **freeze), 404, "not_found")
        self.assertEqual(self.call("POST", "/freezes", "other", freeze, "freeze"), (201, {"freeze": freeze}))
        self.assertEqual(self.call("POST", "/freezes", "other", freeze, "freeze"), (201, {"freeze": freeze}))
        self.error(self.call("POST", "/freezes", "other", {**freeze, "until": 2}, "freeze"),
                   409, "idempotency_key_reuse")
        yank = self.post("/yanks", "feed", ecosystem="heron", package="p", version="2.0.0", day=0)
        self.assertEqual(yank, (200, {"yank": {"ecosystem": "heron", "package": "p", "version": "2.0", "day": 0}}))
        self.error(self.post("/yanks", "feed", ecosystem="heron", package="p", version="2", day=0),
                   409, "already_yanked")
        self.error(self.post("/yanks", "feed", ecosystem="heron", package="p", version="4", day=0),
                   409, "unknown_release")
        for day, deployments in ((0, ["d1", "d3"]), (1, ["d1", "d3"]), (2, ["d1", "d2", "d3"])):
            result = self.post("/plans", "ops", day=day, slots=1)
            self.assertEqual(result[0], 201, result)
            self.assertEqual(result[1]["plan"]["upgrades"], [
                {"deployment_id": deployment, "ecosystem": "heron", "package": "p", "version": "3.0"}
                for deployment in deployments
            ])
        saved_plan, saved_key = result, str(self.key)
        self.assertEqual(self.post("/deployments/d1/scans", "scanner", day=3,
                                   packages=[{"ecosystem": "heron", "package": "p", "version": "2"}])[0], 200)
        self.assertEqual(self.exposures(query="?deployment_id=d1")["exposures"], [])
        snapshot = self.call("GET", "/_test/export")[1]
        self.assertEqual(self.call("POST", "/_test/import", body=snapshot), (204, None))
        self.server.kill()
        self.server.start()
        self.assertEqual(self.call("POST", "/plans", "ops", {"day": 2, "slots": 1}, saved_key), saved_plan)
        self.error(self.post("/yanks", "feed", ecosystem="heron", package="p", version="2", day=3),
                   409, "already_yanked")

    def test_genuine_stage_one_migration_keeps_exact_old_receipts(self):
        source_dir = Path(os.environ.get("EXPOSURE_STAGE1_DIR", Path(__file__).resolve().parents[1] / "stage-1"))
        if not (source_dir / "service.py").is_file():
            self.skipTest("Set EXPOSURE_STAGE1_DIR to the finalized Stage 1 source to test migration.")
        old = RunningService(self.db_dir / "legacy.sqlite", source=source_dir / "service.py")
        self.addCleanup(old.kill)
        old.start()
        self.assertEqual(old.call("POST", "/_test/reset", body=FIXTURE), (204, None))
        requests = [
            ("/releases", "feed", {"day": 0, "version": "1.0.0", "package": "pkg"}, "release", 201),
            ("/releases", "feed", {"day": 0, "version": "2.0.0", "package": "pkg"}, "fixed", 201),
            ("/releases", "feed", {"day": 0, "version": "1.0.0", "package": "pkg", "ecosystem": "wren"},
             "legacy-validation", 422),
            ("/advisories", "feed", {"day": 0, "advisory_id": "old", "package": "pkg",
              "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 90, "likelihood": 500},
             "advisory", 201),
            ("/deployments/d1/scans", "scanner", {"day": 1, "packages": [{"package": "pkg", "version": "9.0.0"}]},
             "rejected", 409),
            ("/deployments/d1/scans", "scanner", {"day": 1, "packages": [{"package": "pkg", "version": "1.0.0"}]},
             "scan", 200),
            ("/plans", "ops", {"day": 1, "slots": 1}, "plan", 201),
        ]
        receipts = []
        for path, actor, body, key, status in requests:
            result = old.call("POST", path, actor, body, key)
            self.assertEqual(result[0], status)
            receipts.append(json.dumps(result))
        legacy = old.call("GET", "/_test/export")[1]
        trusted = RunningService(self.db_dir / "migrated.sqlite", self.db_dir / "legacy.sqlite.export-key")
        self.addCleanup(trusted.kill)
        trusted.start()
        self.assertEqual(trusted.call("POST", "/_test/import", body=legacy), (204, None))
        self.assertEqual(trusted.call("GET", "/exposures", "ops")[1]["exposures"][0]["ecosystem"], "plain")
        self.assertEqual(trusted.call("POST", "/releases", "feed",
                                      {"day": 2, "package": "new", "ecosystem": "heron", "version": "1"}, "new")[0], 201)
        upgraded = trusted.call("GET", "/_test/export")[1]
        self.assertEqual(upgraded["format"], service.FORMAT)
        self.assertEqual(trusted.call("POST", "/_test/import", body=upgraded), (204, None))
        trusted.kill()
        trusted.start()
        for (path, actor, body, key, _), receipt in zip(requests, receipts):
            self.assertEqual(json.dumps(trusted.call("POST", path, actor, body, key)), receipt)
        self.assertEqual(trusted.call("GET", "/summary", "ops")[1]["day"], 2)

    def requirement(self, package, introduced=None, fixed=None):
        return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}

    def dependent_release(self, package, value, *requires, ecosystem="plain"):
        status, result = self.post("/releases", "feed", package=package, ecosystem=ecosystem,
                                   version=value, day=0, requires=list(requires))
        self.assertEqual(status, 201, result)
        self.assertEqual(result["release"]["requires"], list(requires))

    def test_requirements_validation(self):
        future = self.requirement("future", "1.0.0", "2.0.0")
        self.dependent_release("app", "1.0.0", future)
        for requirements in (
            None, [self.requirement("app")], [future, future],
            [{"package": "future", "ecosystem": "heron", "range": {"introduced": None, "fixed": None}}],
            [self.requirement("future", "1.0.0", "1.0.0")],
            [self.requirement(f"p{index}") for index in range(11)],
        ):
            with self.subTest(requires=requirements):
                self.error(self.post("/releases", "feed", package="app", version="2.0.0",
                                     day=0, requires=requirements), 422, "validation_failed")
        self.assertEqual(self.release("future", "1.0.0")[1]["release"]["requires"], [])
        self.dependent_release("app", "2", self.requirement("future", "1.0rc1", "2"), ecosystem="heron")
        self.error(self.post("/releases", "feed", ecosystem="heron", package="app",
                             version="3", day=0, requires=[self.requirement("future", "1", "1.0")]),
                   422, "validation_failed")

    def test_simultaneous_three_package_solution_and_slot_limit(self):
        self.dependent_release("api", "1.0.0", self.requirement("lib", fixed="1.1.0"))
        self.dependent_release("worker", "1.0.0", self.requirement("lib", fixed="1.1.0"))
        self.dependent_release("api", "2.0.0", self.requirement("lib", introduced="1.1.0"))
        self.dependent_release("worker", "2.0.0", self.requirement("lib", "1.1.0", "2.0.0"))
        for value in ("1.0.0", "1.1.0", "2.0.0"):
            self.release("lib", value)
        self.advisory("A", "lib", None, "1.1.0", 0)
        self.scan("d1", 0, lib="1.0.0", api="1.0.0", worker="1.0.0")
        self.assertEqual(self.exposures()["exposures"][0]["via"], ["api", "worker"])
        self.assertEqual(self.post("/plans", "ops", day=0, slots=2)[1]["plan"]["upgrades"], [])
        body = {"day": 1, "slots": 3}
        plan = self.call("POST", "/plans", "ops", body, "triple")
        self.assertEqual(plan[0], 201, plan)
        self.assertEqual({entry["package"]: entry["version"] for entry in plan[1]["plan"]["upgrades"]},
                         {"api": "2.0.0", "worker": "2.0.0", "lib": "1.1.0"})
        self.assertEqual(self.exposures()["exposures"][0]["version"], "1.0.0")
        snapshot = self.call("GET", "/_test/export")[1]
        self.assertEqual(self.call("POST", "/_test/import", body=snapshot), (204, None))
        self.server.kill()
        self.server.start()
        self.assertEqual(self.call("POST", "/plans", "ops", body, "triple"), plan)

    def test_cycles_root_reachability_and_shared_support_slots(self):
        def requirement(name, introduced=None, fixed=None):
            return self.requirement(name, introduced, fixed)
        for package, version, requirements in (
            ("lib", "1", [requirement("client", fixed="2")]),
            ("client", "1", [requirement("lib", fixed="2")]),
            ("root", "1", [requirement("client")]),
            ("lib", "2", [requirement("client", introduced="2")]),
            ("client", "2", [requirement("lib", introduced="2")]),
        ):
            self.dependent_release(package, version, *requirements, ecosystem="heron")
        self.assertEqual(self.post("/advisories", "feed", ecosystem="heron", package="lib",
                                   advisory_id="cycle", ranges=[{"introduced": None, "fixed": "2"}],
                                   severity=85, likelihood=100, day=0)[0], 201)
        for deployment, packages in (("d1", ("lib", "client", "root")), ("d2", ("lib", "client"))):
            status, response = self.post(f"/deployments/{deployment}/scans", "scanner", day=0, packages=[
                {"ecosystem": "heron", "package": package, "version": "1"} for package in packages
            ])
            self.assertEqual(status, 200, response)
        self.assertEqual({row["deployment_id"]: row["via"] for row in self.exposures()["exposures"]},
                         {"d1": ["root"], "d2": []})
        result = self.post("/plans", "ops", day=0, slots=2)
        self.assertEqual(result[0], 201, result)
        self.assertEqual([(row["deployment_id"], row["package"], row["version"])
                          for row in result[1]["plan"]["upgrades"]],
                         [("d1", "client", "2"), ("d1", "lib", "2"), ("d2", "client", "2"), ("d2", "lib", "2")])

    def test_unavailable_requirement_and_unrelated_broken_edge(self):
        self.dependent_release("app", "1.0.0")
        self.dependent_release("app", "2.0.0", self.requirement("missing"))
        self.dependent_release("other", "1.0.0", self.requirement("also-missing"))
        self.advisory("A", "app", None, "2.0.0", 0)
        self.scan("d1", 0, app="1.0.0", other="1.0.0")
        self.assertEqual(self.post("/plans", "ops", day=0, slots=5)[1]["plan"]["upgrades"], [])
        self.assertEqual(self.post("/releases", "feed", package="app", version="3.0.0", day=1)[0], 201)
        self.assertEqual(self.post("/plans", "ops", day=1, slots=1)[1]["plan"]["upgrades"], [
            {"deployment_id":"d1", "package":"app", "ecosystem":"plain", "version":"3.0.0"},
        ])

    def test_history_end_of_day_via_and_reopened_exposures(self):
        for value in ("1.0.0", "1.1.0", "2.0.0"):
            self.release("lib", value)
        self.dependent_release("app", "1.0.0", self.requirement("lib", None, "1.1.0"))
        self.advisory("A", "lib", None, "2.0.0", 0)
        self.scan("d1", 1, app="1.0.0", lib="1.0.0")
        self.scan("d1", 2, lib="2.0.0")
        self.scan("d1", 2, lib="1.1.0")
        self.assertEqual(self.post("/deployments/d1/changes", "ops", day=2, criticality=5)[0], 200)
        self.assertEqual(self.post("/advisories/A/exploited", "feed", day=4)[0], 200)
        self.assertEqual(self.post("/plans", "ops", day=10, slots=0)[0], 201)
        self.assertEqual(self.exposures(query="?as_of=0")["exposures"], [])
        first = self.exposures(query="?as_of=1")["exposures"][0]
        self.assertEqual((first["version"], first["via"], first["opened_day"], first["fix_by"]),
                         ("1.0.0", ["app"], 1, 8))
        second = self.exposures(query="?as_of=2&deployment_id=d1&ecosystem=plain")["exposures"][0]
        self.assertEqual((second["version"], second["via"], second["opened_day"], second["fix_by"]),
                         ("1.1.0", ["lib"], 2, 9))
        self.assertFalse(second["exploited"])
        self.assertFalse(self.exposures(query="?as_of=9")["exposures"][0]["overdue"])
        self.assertTrue(self.exposures()["exposures"][0]["overdue"])
        for day, risk in ((1, 270), (2, 450), (3, 450), (4, 4500), (10, 22500)):
            summary = self.call("GET", f"/summary?as_of={day}", "ops")[1]
            self.assertEqual((summary["day"], summary["risk"]), (day, risk))
        historical = self.call("GET", "/deployments/d1?as_of=1", "team")[1]["deployment"]
        self.assertEqual((historical["last_scan_day"], historical["criticality"]), (1, 3))
        self.error(self.call("GET", "/deployments/d1?as_of=9", "other"), 404, "not_found")
        for query in ("?as_of=-1", "?as_of=11", "?as_of=2.0", "?as_of=2&as_of=3"):
            self.error(self.call("GET", "/summary" + query, "ops"), 422, "validation_failed")
        malformed = self.call("GET", "/exposures?limit=0&as_of=11", "ops")
        self.assertIn("limit", malformed[1]["error"]["message"])
        self.server.kill()
        self.server.start()
        self.assertEqual(self.exposures(query="?as_of=1")["exposures"][0], first)

    def test_genuine_stage_two_migration_historical_floor_and_exact_receipts(self):
        source_dir = Path(os.environ.get("EXPOSURE_STAGE2_DIR", Path(__file__).resolve().parents[1] / "stage-2"))
        if not (source_dir / "service.py").is_file():
            self.skipTest("Set EXPOSURE_STAGE2_DIR to the finalized Stage 2 source to test migration.")
        old = RunningService(self.db_dir / "stage2.sqlite", source=source_dir / "service.py")
        self.addCleanup(old.kill)
        old.start()
        self.assertEqual(old.call("POST", "/_test/reset", body=FIXTURE), (204, None))
        release = {"ecosystem":"heron", "package":"lib", "version":"1", "day":0}
        refusal = {**release, "package":"next", "requires":[]}
        scan = {"day":1, "packages":[{"ecosystem":"heron", "package":"lib", "version":"1.0"}]}
        receipts = [
            ("/releases", "feed", release, "release", 201),
            ("/releases", "feed", refusal, "refusal", 422),
            ("/deployments/d1/scans", "scanner", scan, "scan", 200),
            ("/plans", "ops", {"day":4,"slots":0}, "plan", 201),
        ]
        old_replies = []
        for path, role, body, key, expected in receipts:
            result = old.call("POST", path, role, body, key)
            self.assertEqual(result[0], expected, result)
            old_replies.append(json.dumps(result))
        snapshot = old.call("GET", "/_test/export")[1]
        migrated = RunningService(self.db_dir / "stage3.sqlite", self.db_dir / "stage2.sqlite.export-key")
        self.addCleanup(migrated.kill)
        migrated.start()
        self.assertEqual(migrated.call("POST", "/_test/import", body=snapshot), (204, None))
        self.error(migrated.call("GET", "/summary?as_of=3", "ops"), 422, "validation_failed")
        self.error(migrated.call("GET", "/exposures?as_of=0", "ops"), 422, "validation_failed")
        self.error(migrated.call("GET", "/deployments/d1?as_of=1", "ops"), 422, "validation_failed")
        baseline = migrated.call("GET", "/deployments/d1?as_of=4", "ops")[1]["deployment"]
        self.assertEqual(baseline["packages"], scan["packages"])
        self.assertEqual(migrated.call("POST", "/releases", "feed", {**refusal, "day":5}, "new"),
                         (201, {"release":{**refusal, "day":5}}))
        carried = migrated.call("GET", "/_test/export")[1]
        self.assertEqual(migrated.call("POST", "/_test/import", body=carried), (204, None))
        migrated.kill()
        migrated.start()
        self.error(migrated.call("GET", "/summary?as_of=3", "ops"), 422, "validation_failed")
        self.assertEqual(migrated.call("GET", "/summary?as_of=4", "ops")[1]["day"], 4)
        self.assertEqual(migrated.call("GET", "/summary", "ops")[1]["day"], 5)
        for (path, role, body, key, _), original in zip(receipts, old_replies):
            self.assertEqual(json.dumps(migrated.call("POST", path, role, body, key)), original)


class VersionTest(unittest.TestCase):
    def test_order_and_equivalence(self):
        for ecosystem, ordered in {
            "plain": ["1.2.1", "1.9.0", "1.10.0", "2.0.0"],
            "wren": ["1.0.0-a", "1.0.0-a.1", "1.0.0-2", "1.0.0-10", "1.0.0", "1.0.1"],
            "heron": ["2.dev0", "2a0", "2b0", "2rc1", "2rc2", "2", "2.post1", "1!0"],
            "crane": ["1~rc1", "1", "1a", "1.", "1.1-2", "1.1-10", "1+", "2", "1:0"],
        }.items():
            keys = [parse_version(ecosystem, item).key for item in ordered]
            self.assertEqual(keys, sorted(keys))
            self.assertEqual(len(set(keys)), len(keys))
        for ecosystem, first, second in (
            ("wren", "1.0.0-rc.2+one", "1.0.0-rc.2+two"),
            ("heron", "2.0", "0!2.0.0.0"),
            ("crane", "01.02", "0:1.2-000"),
            ("crane", "1.", "1.0"),
        ):
            self.assertEqual(parse_version(ecosystem, first).key, parse_version(ecosystem, second).key)

    def test_invalid_text_and_numeric_bounds(self):
        for ecosystem, values in {
            "plain": ["1.0", "01.0.0", "1.1000000000.0"],
            "wren": ["1.0.0-alpha.01", "1.0.0-1234567890", "1.0.0+", "1.0.0+abc.!", "1.0.0+" + "z" * 59],
            "heron": ["2.0.dev", "2.0rc1.post2", "1.2.3.4.5.6", "01!1.0", "1.0a01"],
            "crane": ["~1", "01:2", "1::2", "1-", "1-2-3", "1.1234567890"],
        }.items():
            for value in values:
                with self.subTest(ecosystem=ecosystem, value=value), self.assertRaises(ValueError):
                    parse_version(ecosystem, value)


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
