import base64
import binascii
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import sys
import tempfile
import zlib
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import chain
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qsl, unquote, urlsplit

from domain import (
    ID, Advisory, Rejection, conflict, fields, invalid, make_upgrades, missing,
    package_fields, package_key, reset_data, string, validate, version,
)
from versions import ECOSYSTEMS


if hasattr(sys, "set_int_max_str_digits"):
    sys.set_int_max_str_digits(0)

LEGACY_FORMAT = "exposure-stage-1-signed-v1"
FORMAT = "exposure-stage-2-signed-v1"
SIGNING_KEY_BYTES = 32
JOURNAL_INPUT_CHUNK = 32 * 1024
JOURNAL_OUTPUT_CHUNK = 256 * 1024
ASSET_ROOT = Path(__file__).with_name("dashboard")
ASSETS = {
    "/dashboard": ("index.html", "text/html; charset=utf-8"),
    "/dashboard/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
}
HEX_DIGEST = re.compile(r"[0-9a-f]{64}")
DECIMAL = re.compile(r"[0-9]+")


def json_text(value, *, sort_keys=False):
    return json.dumps(
        value, ensure_ascii=True, separators=(",", ":"), sort_keys=sort_keys, allow_nan=False,
    )


def signing_key(filename, shared_file):
    path = Path(shared_file) if shared_file else Path(f"{filename}.export-key")
    if not shared_file and not path.exists():
        # Publish a fully written key atomically, even if two processes start together.
        with tempfile.NamedTemporaryFile(dir=path.parent, suffix=".export-key") as candidate:
            candidate.write(secrets.token_bytes(SIGNING_KEY_BYTES))
            candidate.flush()
            os.fsync(candidate.fileno())
            try:
                os.link(candidate.name, path)
            except FileExistsError:
                pass
    key = path.read_bytes()
    if len(key) != SIGNING_KEY_BYTES:
        raise ValueError("Expected a 32-byte state-transfer key file.")
    return key


def sign(key, payload, format_name=FORMAT):
    mac = hmac.new(key, format_name.encode("ascii") + b"\0", "sha256")
    mac.update(payload)
    return mac.hexdigest()


def object_from_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return result


def reject_constant(value):
    raise ValueError(f"Invalid JSON constant {value}")


def finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON number exceeds the floating-point range")
    return number


def decode_json(raw):
    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=object_from_pairs, parse_constant=reject_constant,
        parse_float=finite_float,
    )


def journal_lines(payload):
    """Inflate signed journal rows without assembling the entire uncompressed history."""
    inflater = zlib.decompressobj()
    pending = b""
    for offset in range(0, len(payload), JOURNAL_INPUT_CHUNK):
        chunk = payload[offset:offset + JOURNAL_INPUT_CHUNK]
        while chunk:
            block = inflater.decompress(chunk, JOURNAL_OUTPUT_CHUNK)
            chunk = inflater.unconsumed_tail
            lines = (pending + block).split(b"\n")
            pending = lines.pop()
            yield from lines
    if not inflater.eof or inflater.unused_data:
        raise zlib.error("Incomplete or trailing data in journal stream")
    if pending:
        yield pending


POST_ROUTES = {
    ("releases",): ("release", ("feed",)),
    ("advisories",): ("advisory", ("feed",)),
    ("advisories", None, "exploited"): ("exploited", ("feed",)),
    ("deployments", None, "scans"): ("scan", ("scanner",)),
    ("deployments", None, "changes"): ("change", ("ops",)),
    ("tokens",): ("token", ("ops",)),
    ("plans",): ("plan", ("ops",)),
    ("yanks",): ("yank", ("feed",)),
    ("freezes",): ("freeze", ("team", "ops")),
}
GET_ROUTES = {
    ("advisories", None): ("advisory", ("ops",)),
    ("deployments", None): ("deployment", ("team", "ops")),
    ("exposures",): ("exposures", ("team", "ops")),
    ("summary",): ("summary", ("ops",)),
}


def route(path, table):
    parts = tuple(map(unquote, path[1:].split("/")))
    target = None
    if len(parts) >= 2:
        target = parts[1]
        parts = (parts[0], None, *parts[2:])
    if parts not in table:
        missing("endpoint")
    return *table[parts], target


def allowed(condition):
    if not condition:
        raise Rejection(403, "forbidden", "This caller may not use this endpoint.")


def valid_key(key):
    if not isinstance(key, str):
        return False
    # The HTTP parser maps each wire byte to a Latin-1 code point.
    try:
        characters = key.encode("latin-1").decode("utf-8")
    except UnicodeError:
        characters = key
    return 1 <= len(characters) <= 200


def request_fingerprint(path, body, malformed):
    return json_text([path, body, malformed], sort_keys=True)


def legacy_view(payload):
    if isinstance(payload, dict):
        return {key: legacy_view(value) for key, value in payload.items() if key != "ecosystem"}
    if isinstance(payload, list):
        return [legacy_view(value) for value in payload]
    return payload


class State:
    def __init__(self, initial=None):
        self.initial = initial
        self.owners, self.deployments = ({}, {}) if initial is None else reset_data(initial)
        self.tokens = {actor: token for token, actor in self.owners.items()}
        self.used_tokens = set(self.owners)
        self.day = 0
        self.releases = {}
        self.yanks = {}
        self.advisories = {}
        self.by_package = {}
        self.affected_versions = {}
        self.plans = {}
        self.requests = {}
        self.summary_cache = None

    def actor(self, authorization, encoding=None):
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() == "bearer":
            # The HTTP parser exposes wire bytes as Latin-1. Prefer an exact UTF-8
            # interpretation so those bytes cannot select a different caller.
            try:
                wire = base64.b64decode(token, validate=True) if encoding == "base64" else token.encode("latin-1")
                token = wire.decode("utf-8")
            except ValueError:
                if encoding == "base64":
                    token = ""
            if token in self.owners:
                return self.owners[token]
        raise Rejection(401, "unauthenticated", "A known bearer token is required.")

    def deployment(self, target, actor):
        deployment = self.deployments.get(target)
        if deployment is None or (actor[0] == "team" and actor[1] != deployment.team_id):
            missing("deployment")
        return deployment

    def advisory(self, target):
        if target not in self.advisories:
            missing("advisory")
        return self.advisories[target]

    def get(self, path, query, actor):
        operation, roles, target = route(path, GET_ROUTES)
        allowed(actor[0] in roles)
        if operation == "advisory":
            return 200, {"advisory": self.advisory(target).view()}
        if operation == "deployment":
            return 200, {"deployment": self.deployment(target, actor).view()}
        if operation == "exposures":
            return 200, self.exposure_list(actor, query)
        return 200, self.summary()

    def exposure_list(self, actor, query):
        pairs = parse_qsl(query, keep_blank_values=True)
        params = dict(pairs)
        deployment_id = params.get("deployment_id")
        if deployment_id is not None:
            deployments = [self.deployment(deployment_id, actor)]
        else:
            deployments = [
                deployment for _, deployment in sorted(self.deployments.items())
                if actor[0] != "team" or deployment.team_id == actor[1]
            ]
        if len(params) != len(pairs) or params.keys() - {"deployment_id", "limit", "after", "ecosystem"}:
            invalid("Unexpected or repeated query parameter.")
        ecosystem = params.get("ecosystem")
        if ecosystem is not None and ecosystem not in ECOSYSTEMS:
            invalid("Invalid ecosystem.")
        limit = params.get("limit", "100")
        if not DECIMAL.fullmatch(limit) or not 1 <= int(limit) <= 500:
            invalid("Expected a limit between 1 and 500.")
        limit = int(limit)
        after = None
        if "after" in params:
            after = tuple(params["after"].split("/"))
            if len(after) != 2 or not all(ID.fullmatch(item) for item in after):
                invalid("Expected a deployment id and advisory id separated by /.")
        rows = []
        for deployment in deployments:
            deployment_id = deployment.deployment_id
            if after is not None and deployment_id < after[0]:
                continue
            for advisory_id, opened in sorted(deployment.exposures.items()):
                if after is not None and (deployment_id, advisory_id) <= after:
                    continue
                advisory = self.advisories[advisory_id]
                if ecosystem is not None and advisory.package[0] != ecosystem:
                    continue
                if len(rows) == limit:
                    return {"exposures": rows, "has_more": True}
                fix_by = advisory.deadline(opened)
                rows.append({
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    **package_fields(advisory.package),
                    "version": deployment.packages[advisory.package].text,
                    "opened_day": opened,
                    "fix_by": fix_by,
                    "exploited": advisory.exploited(self.day),
                    "overdue": self.day > fix_by,
                })
        return {"exposures": rows, "has_more": False}

    def summary(self):
        if self.summary_cache is not None:
            return self.summary_cache
        count = overdue = exploited = risk = 0
        weights = {key: advisory.weight(self.day) for key, advisory in self.advisories.items()}
        flags = {key: advisory.exploited(self.day) for key, advisory in self.advisories.items()}
        for deployment in self.deployments.values():
            count += len(deployment.exposures)
            for key, opened in deployment.exposures.items():
                late = self.day > self.advisories[key].deadline(opened)
                overdue += late
                exploited += flags[key]
                risk += deployment.criticality * weights[key] * (5 if late else 1)
        self.summary_cache = {
            "day": self.day,
            "open_exposures": count,
            "overdue": overdue,
            "exploited_open": exploited,
            "risk": risk,
        }
        return self.summary_cache

    def matches_receipt(self, request_id, prior, path, body, malformed):
        saved, from_journal, response, legacy = prior
        if from_journal:
            _, _, saved_path, saved_body, saved_malformed, *_ = json.loads(saved)
            saved = request_fingerprint(saved_path, saved_body, saved_malformed)
            self.requests[request_id] = saved, False, response, legacy
        return request_fingerprint(path, body, malformed) == saved

    def submit(self, actor, key, path, body, malformed, saved_upgrades=None, journal_row=None, legacy=False):
        operation, roles, target = route(path, POST_ROUTES)
        allowed(actor[0] in roles)
        request_id = actor, key
        has_key = valid_key(key)
        prior = self.requests.get(request_id) if has_key else None
        try:
            if operation == "exploited":
                self.advisory(target)
            if operation in ("scan", "change"):
                self.deployment(target, actor)
            # A Stage 1 receipt can predate changes to the request validation rules.
            if prior is not None and prior[3] and self.matches_receipt(request_id, prior, path, body, malformed):
                return prior[2], False
            if malformed:
                invalid("Malformed JSON body.")
            parsed = validate(operation, body, legacy)
            if not has_key:
                invalid("Expected an Idempotency-Key of 1 to 200 characters.")
            if prior is not None:
                if not self.matches_receipt(request_id, prior, path, body, malformed):
                    conflict("idempotency_key_reuse", "The key was used for another request.")
                return prior[2], False
            if body["day"] < self.day:
                conflict("stale_time", "The request day is earlier than the accepted day.")
            result = self.mutate(actor, operation, target, body, parsed, saved_upgrades, legacy)
            if legacy:
                result = result[0], legacy_view(result[1])
            if body["day"] != self.day or operation in ("advisory", "exploited", "scan", "change"):
                self.summary_cache = None
            self.day = body["day"]
        except Rejection as rejection:
            result = rejection.status, rejection.body
        record = has_key and prior is None
        if record:
            if journal_row is None:
                self.requests[request_id] = request_fingerprint(path, body, malformed), False, result, legacy
            else:
                self.requests[request_id] = journal_row, True, result, legacy
        return result, record

    def matches(self, package, current):
        if current is None or package not in self.by_package:
            return frozenset()
        package_cache = self.affected_versions.setdefault(package, {})
        if current not in package_cache:
            package_cache[current] = frozenset(
                advisory.advisory_id for advisory in self.by_package[package]
                if advisory.includes(current)
            )
        return package_cache[current]

    def mutate(self, actor, operation, target, body, parsed, saved_upgrades, legacy):
        day = body["day"]
        if operation == "release":
            package, released = parsed
            releases = self.releases.setdefault(package, {})
            if released.key in releases:
                conflict("already_released", "This package version is already released.")
            releases[released.key] = released.text
            record = body if legacy else {**package_fields(package), "version": released.text, "day": day}
            return 201, {"release": record}
        if operation == "yank":
            package, released = parsed
            original = self.releases.get(package, {}).get(released.key)
            if original is None:
                conflict("unknown_release", "This package version is not released.")
            yanked = self.yanks.setdefault(package, set())
            if released.key in yanked:
                conflict("already_yanked", "This package version is already yanked.")
            yanked.add(released.key)
            return 200, {"yank": {**package_fields(package), "version": original, "day": day}}
        if operation == "freeze":
            deployment = self.deployment(body["deployment_id"], actor)
            deployment.freezes.append((body["from"], body["until"]))
            return 201, {"freeze": body}
        if operation == "advisory":
            advisory_id = body["advisory_id"]
            if advisory_id in self.advisories:
                conflict("already_exists", "This advisory id already exists.")
            package, ranges = parsed
            advisory = Advisory(advisory_id, package, ranges, body["severity"], body["likelihood"], day)
            self.advisories[advisory_id] = advisory
            self.by_package.setdefault(package, []).append(advisory)
            self.affected_versions.pop(package, None)
            for deployment in self.deployments.values():
                current = deployment.packages.get(package)
                if current is not None and advisory.includes(current.key):
                    deployment.exposures[advisory_id] = day
            return 201, {"advisory": advisory.view()}
        if operation == "exploited":
            advisory = self.advisories[target]
            if advisory.exploited_day is not None:
                conflict("already_exploited", "This advisory is already flagged as exploited.")
            advisory.exploited_day = day
            return 200, {"advisory": advisory.view()}
        if operation == "scan":
            deployment = self.deployments[target]
            for package, current in parsed.items():
                if current.key not in self.releases.get(package, ()):
                    conflict("unknown_release", "The scan contains an unreleased package version.")
            for package in deployment.packages.keys() | parsed.keys():
                version_now = parsed.get(package)
                version_before = deployment.packages.get(package)
                current = version_now.key if version_now is not None else None
                previous = version_before.key if version_before is not None else None
                if current == previous:
                    continue
                affected = self.matches(package, current)
                before = self.matches(package, previous)
                closed = before - affected
                if len(closed) == len(deployment.exposures):
                    deployment.exposures.clear()
                else:
                    for advisory_id in closed:
                        del deployment.exposures[advisory_id]
                deployment.exposures.update(dict.fromkeys(affected - before, day))
            deployment.packages = parsed
            deployment.last_scan_day = day
            return 200, {"deployment": deployment.view()}
        if operation == "change":
            deployment = self.deployments[target]
            deployment.criticality = body.get("criticality", deployment.criticality)
            deployment.windows = body.get("windows", deployment.windows)
            return 200, {"deployment": deployment.view()}
        if operation == "token":
            if parsed not in self.tokens:
                missing("team")
            token = body["token"]
            if token in self.used_tokens:
                conflict("token_taken", "This token has already belonged to a caller.")
            del self.owners[self.tokens[parsed]]
            self.owners[token] = parsed
            self.tokens[parsed] = token
            self.used_tokens.add(token)
            recipient = {"team_id": parsed[1]} if parsed[0] == "team" else {"role": parsed[0]}
            return 200, {"token": {**recipient, "day": day}}
        if day in self.plans:
            conflict("already_planned", "This day already has a plan.")
        slots = body["slots"]
        upgrades = make_upgrades(self, day, slots) if saved_upgrades is None else saved_upgrades
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        self.plans[day] = plan
        return 201, {"plan": plan}


def validate_saved_upgrades(state, body, upgrades, legacy):
    if not isinstance(upgrades, list):
        invalid("Invalid saved plan.")
    seen = set()
    slots = set()
    for upgrade in upgrades:
        fields(upgrade, ("deployment_id", "package", "version") + (() if legacy else ("ecosystem",)))
        deployment_id = string(upgrade["deployment_id"], "deployment_id", ID)
        package = package_key(upgrade)
        target = version(upgrade["version"], package[0])
        deployment = state.deployments.get(deployment_id)
        current = deployment.packages.get(package) if deployment else None
        if (current is None or target.key <= current.key
                or state.releases[package].get(target.key) != target.text
                or target.key in state.yanks.get(package, ())
                or body["day"] % 7 not in deployment.windows or (deployment_id, package) in seen
                or any(low <= body["day"] <= high for low, high in deployment.freezes)
                or not state.matches(package, current.key) - state.matches(package, target.key)):
            invalid("Invalid saved upgrade.")
        seen.add((deployment_id, package))
        slots.add((package, target.key, deployment_id if package[0] == "plain" else None))
    if len(slots) > body["slots"]:
        invalid("Invalid saved plan.")


def replay(initial, event_rows, legacy_only=False):
    state = State(initial)
    for row in event_rows:
        event = json.loads(row)
        if not isinstance(event, list) or len(event) not in (6, 7):
            invalid("Invalid journal event.")
        legacy = len(event) == 6
        if not legacy and (legacy_only or event[6] != 2):
            invalid("Invalid journal event version.")
        actor, key, path, body, malformed, upgrades = event[:6]
        if (not isinstance(actor, list) or len(actor) != 2
                or not isinstance(actor[0], str)
                or (actor[1] is not None and not isinstance(actor[1], str))
                or tuple(actor) not in state.tokens
                or not valid_key(key) or not isinstance(path, str) or not path.startswith("/")
                or (malformed is not None and
                    (body is not None or not isinstance(malformed, str)
                     or not HEX_DIGEST.fullmatch(malformed)))):
            invalid("Invalid journal event.")
        operation, _, _ = route(path, POST_ROUTES)
        if legacy and operation in ("yank", "freeze"):
            invalid("Invalid Stage 1 journal event.")
        if upgrades is not None:
            if operation != "plan" or malformed is not None:
                invalid("Invalid saved plan event.")
            validate("plan", body)
            validate_saved_upgrades(state, body, upgrades, legacy)
        result, recorded = state.submit(tuple(actor), key, path, body, malformed, upgrades, row, legacy)
        if not recorded:
            invalid("Duplicate journal event.")
        if operation == "plan" and (result[0] == 201) != (upgrades is not None):
            invalid("Invalid saved plan result.")
    return state


class Store:
    def __init__(self, filename, shared_key_file=None):
        Path(filename).parent.mkdir(parents=True, exist_ok=True)
        self.filename = filename
        self.signing_key = signing_key(filename, shared_key_file)
        self.import_lock = Lock()
        self.write_lock = Lock()
        self.lock = Lock()
        self.export_cache = None
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS baseline (payload TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS checkpoint (payload BLOB NOT NULL);
        """)
        self.export_db = sqlite3.connect(filename, check_same_thread=False)
        self.export_db.execute("PRAGMA query_only = ON")
        self.reload()

    def reload(self):
        row = self.db.execute("SELECT payload FROM baseline").fetchone()
        initial = json.loads(row[0]) if row else None
        checkpoint = self.checkpoint(self.db)
        rows = journal_lines(checkpoint) if checkpoint else iter(())
        next(rows, None)
        self.state = replay(initial, chain(rows, self.event_rows(self.db)))
        self.export_cache = None

    def event_rows(self, connection):
        for row in connection.execute("SELECT payload FROM events ORDER BY seq"):
            yield row[0]

    def checkpoint(self, connection):
        row = connection.execute("SELECT payload FROM checkpoint").fetchone()
        return row[0] if row else None

    def replace(self, state, checkpoint=None, export=None):
        with closing(sqlite3.connect(self.filename)) as replacement:
            replacement.execute("PRAGMA synchronous = FULL")
            replacement.execute("PRAGMA wal_autocheckpoint = 0")
            with self.write_lock, replacement:
                replacement.execute("DELETE FROM baseline")
                replacement.execute("DELETE FROM events")
                replacement.execute("DELETE FROM checkpoint")
                replacement.execute("INSERT INTO baseline VALUES (?)", (json_text(state.initial),))
                if checkpoint is not None:
                    replacement.execute("INSERT INTO checkpoint VALUES (?)", (checkpoint,))
                # Readers see the old state until the durable commit and state swap.
                with self.lock:
                    replacement.commit()
                    previous = self.state
                    self.state = state
                    self.export_cache = export
            # Retire the old state and compact the WAL outside both request locks.
            del previous
            try:
                replacement.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            except sqlite3.Error:
                logging.exception("Could not checkpoint the published journal")

    def export(self):
        if self.export_cache is None:
            checkpoint = self.checkpoint(self.export_db)
            tail = "\n".join(self.event_rows(self.export_db)).encode("ascii")
            if checkpoint is not None and not tail:
                payload = checkpoint
            else:
                if checkpoint is None:
                    journal = json_text(self.state.initial).encode("ascii") + b"\n" + tail
                else:
                    journal = zlib.decompress(checkpoint)
                    journal = journal.rstrip(b"\n") + b"\n" + tail
                payload = zlib.compress(journal, level=1)
            self.export_cache = {
                "format": FORMAT,
                "payload": base64.b64encode(payload).decode("ascii"),
                "signature": sign(self.signing_key, payload),
            }
        return self.export_cache

    def import_state(self, document):
        if not isinstance(document, dict) or document.keys() != {"format", "payload", "signature"}:
            invalid("Expected an Exposure export document.")
        signature = document["signature"]
        format_name = document["format"]
        if (format_name not in (FORMAT, LEGACY_FORMAT) or not isinstance(document["payload"], str)
                or not isinstance(signature, str) or not HEX_DIGEST.fullmatch(signature)):
            invalid("Invalid Exposure export document.")
        try:
            payload = base64.b64decode(document["payload"], validate=True)
        except (binascii.Error, ValueError):
            invalid("Invalid Exposure export payload.")
        if not hmac.compare_digest(signature, sign(self.signing_key, payload, format_name)):
            invalid("The export signature could not be verified.")
        with self.import_lock:
            try:
                event_rows = journal_lines(payload)
                state = replay(json.loads(next(event_rows)), event_rows, format_name == LEGACY_FORMAT)
            except (Rejection, StopIteration, ValueError, zlib.error):
                invalid("Invalid Exposure export journal.")
            self.replace(state, payload, document if format_name == FORMAT else None)

    def request(self, method, raw_path, headers, body, malformed):
        try:
            url = urlsplit(raw_path)
            path = url.path
            if method == "POST" and path in ("/_test/reset", "/_test/import"):
                if malformed or body is None:
                    invalid("Expected a JSON object.")
                if path == "/_test/reset":
                    self.replace(State(body))
                else:
                    self.import_state(body)
                return 204, None
            if method == "GET":
                with self.lock:
                    if path == "/_test/export":
                        return 200, self.export()
                    actor = self.state.actor(headers.get("Authorization", ""), headers.get("X-Exposure-Token-Encoding"))
                    return self.state.get(path, url.query, actor)
            with self.write_lock, self.lock:
                actor = self.state.actor(headers.get("Authorization", ""), headers.get("X-Exposure-Token-Encoding"))
                key = headers.get("Idempotency-Key")
                if len(headers.get_all("Idempotency-Key", [])) > 1:
                    key = None
                result, recorded = self.state.submit(actor, key, path, body, malformed)
                if recorded:
                    plan = result[1].get("plan")
                    upgrades = plan["upgrades"] if plan is not None else None
                    event = [actor, key, path, body, malformed, upgrades, 2]
                    try:
                        with self.db:
                            self.db.execute("INSERT INTO events (payload) VALUES (?)", (json_text(event),))
                    except sqlite3.Error:
                        self.reload()
                        raise
                    self.export_cache = None
                return result
        except Rejection as rejection:
            return rejection.status, rejection.body


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        asset = self.server.assets.get(urlsplit(self.path).path)
        if asset is not None:
            content_type, content = asset
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            )
            self.end_headers()
            self.wfile.write(content)
            return
        self.dispatch("GET", b"")

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        raw = self.rfile.read(int(length)) if DECIMAL.fullmatch(length) else b""
        self.dispatch("POST", raw)

    def dispatch(self, method, raw):
        body = malformed = None
        if method == "POST":
            try:
                body = decode_json(raw)
            except (ValueError, RecursionError):
                malformed = hashlib.sha256(raw).hexdigest()
        try:
            if method == "GET" and self.path == "/health":
                status, payload = 200, {"status": "ok"}
            else:
                status, payload = self.server.store.request(method, self.path, self.headers, body, malformed)
            encoded = b"" if payload is None else json_text(payload).encode("ascii")
        except Exception:
            logging.exception("HTTP request failed")
            status = 500
            encoded = b'{"error":{"code":"internal_error","message":"The request could not be processed."}}'
        self.send_response(status)
        if encoded:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        if encoded:
            self.wfile.write(encoded)

    def log_request(self, code="-", size="-"):
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128

    def __init__(self, address, store):
        self.store = store
        self.assets = {
            path: (content_type, (ASSET_ROOT / filename).read_bytes())
            for path, (filename, content_type) in ASSETS.items()
        }
        super().__init__(address, Handler)


if __name__ == "__main__":
    # CPU-bound replay shares the interpreter with threads serving ordinary requests.
    sys.setswitchinterval(0.001)
    store = Store(
        os.environ.get("EXPOSURE_DB", "exposure.sqlite3"),
        os.environ.get("EXPOSURE_EXPORT_KEY_FILE"),
    )
    with Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), store) as server:
        print(server.server_port, flush=True)
        server.serve_forever()
