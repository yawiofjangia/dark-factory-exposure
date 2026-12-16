import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from functools import lru_cache


ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
SCAN_FIELDS = frozenset(("package", "version"))
REQUEST_FIELDS = {
    "release": (("package", "version"), ()),
    "advisory": (("advisory_id", "package", "ranges", "severity", "likelihood"), ()),
    "exploited": ((), ()),
    "scan": (("packages",), ()),
    "change": ((), ("criticality", "windows")),
    "token": (("token",), ("role", "team_id")),
    "plan": (("slots",), ()),
}


class Rejection(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.body = {"error": {"code": code, "message": message}}


def invalid(message):
    raise Rejection(422, "validation_failed", message)


def missing(kind):
    raise Rejection(404, "not_found", f"Unknown {kind}.")


def conflict(code, message):
    raise Rejection(409, code, message)


def fields(data, required, optional=()):
    if not isinstance(data, dict) or not set(required) <= data.keys():
        invalid("Missing fields or expected a JSON object.")
    if data.keys() - set(required) - set(optional):
        invalid("Unexpected field.")


def integer(value, name, lower, upper=None):
    if type(value) is not int or value < lower or (upper is not None and value > upper):
        invalid(f"Invalid {name}.")
    return value


def string(value, name, pattern=None):
    if not isinstance(value, str) or not value or (pattern and not pattern.fullmatch(value)):
        invalid(f"Invalid {name}.")
    return value


def array(value, name):
    if not isinstance(value, list):
        invalid(f"Invalid {name}.")
    return value


def version(value):
    return parse_version(string(value, "version"))


@lru_cache(maxsize=4096)
def parse_version(value):
    if not VERSION.fullmatch(value):
        invalid("Invalid version.")
    return tuple(map(int, value.split(".")))


@lru_cache(maxsize=4096)
def version_text(value):
    return ".".join(map(str, value))


def windows(value):
    days = [integer(day, "window", 0, 6) for day in array(value, "windows")]
    if not days or len(set(days)) != len(days):
        invalid("Expected distinct maintenance windows.")
    return days


def reset_data(body):
    fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = {role: string(body[f"{role}_token"], "token") for role in ("feed", "scanner", "ops")}
    teams = {}
    for team in array(body["teams"], "teams"):
        fields(team, ("team_id", "token"))
        team_id = string(team["team_id"], "team_id", ID)
        if team_id in teams:
            invalid("Duplicate team id.")
        teams[team_id] = string(team["token"], "token")
    if len(set(tokens.values()).union(teams.values())) != len(tokens) + len(teams):
        invalid("Duplicate token.")
    deployments = {}
    for record in array(body["deployments"], "deployments"):
        fields(record, ("deployment_id", "team_id", "criticality", "windows"))
        deployment_id = string(record["deployment_id"], "deployment_id", ID)
        team_id = string(record["team_id"], "team_id", ID)
        if deployment_id in deployments or team_id not in teams:
            invalid("Duplicate deployment id or unknown team.")
        deployments[deployment_id] = Deployment(
            deployment_id, team_id, integer(record["criticality"], "criticality", 1, 5),
            windows(record["windows"]),
        )
    owners = {token: (role, None) for role, token in tokens.items()}
    owners.update({token: ("team", team_id) for team_id, token in teams.items()})
    return owners, deployments


def validate(operation, body):
    required, optional = REQUEST_FIELDS[operation]
    fields(body, required + ("day",), optional)
    integer(body["day"], "day", 0)
    if operation == "release":
        string(body["package"], "package", PACKAGE)
        return version(body["version"])
    if operation == "advisory":
        string(body["advisory_id"], "advisory_id", ID)
        string(body["package"], "package", PACKAGE)
        integer(body["severity"], "severity", 0, 100)
        integer(body["likelihood"], "likelihood", 0, 1000)
        ranges = array(body["ranges"], "ranges")
        if not 1 <= len(ranges) <= 10:
            invalid("Expected one to ten advisory ranges.")
        parsed = []
        for row in ranges:
            fields(row, ("introduced", "fixed"))
            low = None if row["introduced"] is None else version(row["introduced"])
            high = None if row["fixed"] is None else version(row["fixed"])
            if low is not None and high is not None and low >= high:
                invalid("Expected introduced to be older than fixed.")
            parsed.append((low, high))
        return tuple(parsed)
    if operation == "scan":
        packages = {}
        for row in array(body["packages"], "packages"):
            if not isinstance(row, dict) or row.keys() != SCAN_FIELDS:
                fields(row, SCAN_FIELDS)
            package = string(row["package"], "package", PACKAGE)
            if package in packages:
                invalid("Duplicate package.")
            packages[package] = version(row["version"])
        return packages
    if operation == "change":
        if len(body) == 1:
            invalid("Expected criticality or windows.")
        if "criticality" in body:
            integer(body["criticality"], "criticality", 1, 5)
        if "windows" in body:
            windows(body["windows"])
    if operation == "token":
        string(body["token"], "token")
        if ("role" in body) == ("team_id" in body):
            invalid("Expected one of role and team_id.")
        if "role" in body:
            if body["role"] not in ("feed", "scanner"):
                invalid("Invalid role.")
            return body["role"], None
        return "team", string(body["team_id"], "team_id", ID)
    if operation == "plan":
        integer(body["slots"], "slots", 0, 1000)


@dataclass
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list
    packages: dict = field(default_factory=dict)
    exposures: dict = field(default_factory=dict)
    last_scan_day: int = None

    def view(self):
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": self.windows,
            "packages": package_view(tuple(sorted(self.packages.items()))),
            "last_scan_day": self.last_scan_day,
        }


@lru_cache(maxsize=512)
def package_view(packages):
    # Historical scan receipts share the same read-only package data when it repeats.
    return [
        {"package": package, "version": version_text(value)}
        for package, value in packages
    ]


@dataclass
class Advisory:
    advisory_id: str
    package: str
    ranges: tuple
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int = None

    def view(self):
        return {
            "advisory_id": self.advisory_id,
            "package": self.package,
            "ranges": [
                {"introduced": None if low is None else version_text(low),
                 "fixed": None if high is None else version_text(high)}
                for low, high in self.ranges
            ],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }

    def includes(self, value):
        return any(
            (low is None or low <= value) and (high is None or value < high)
            for low, high in self.ranges
        )

    def deadline(self, opened):
        if self.severity >= 90:
            return opened + 7
        if self.severity >= 70:
            return opened + 30
        if self.severity >= 40:
            return opened + 90
        return opened + 180

    def exploited(self, day):
        return self.exploited_day is not None and self.exploited_day <= day

    def weight(self, day):
        return self.severity * (10 if self.exploited(day) else 1)


def release_intervals(advisory, releases):
    """Return a union of affected half-open intervals in the sorted release list."""
    bounds = sorted(
        (0 if low is None else bisect_left(releases, low),
         len(releases) if high is None else bisect_left(releases, high))
        for low, high in advisory.ranges
    )
    merged = []
    for low, high in bounds:
        if low == high:
            continue
        if merged and low <= merged[-1][1]:
            merged[-1] = merged[-1][0], max(high, merged[-1][1])
        else:
            merged.append((low, high))
    return merged


class PlanningPackage:
    def __init__(self, releases, advisories, day):
        self.releases = releases
        self.intervals = {}
        self.weights = {}
        self.base_deltas = [0] * (len(releases) + 1)
        for advisory in advisories:
            key = advisory.advisory_id
            affected = release_intervals(advisory, releases)
            weight = advisory.weight(day)
            self.intervals[key] = affected
            self.weights[key] = weight
            for low, high in affected:
                self.base_deltas[low] += weight
                self.base_deltas[high] -= weight

    def best_upgrade(self, current, exposures, day):
        start = bisect_right(self.releases, current)
        if start == len(self.releases):
            return None
        risk_deltas = self.base_deltas.copy()
        coverage_deltas = [0] * (len(self.releases) + 1)
        current_risk = 0
        for advisory, opened in exposures:
            weight = self.weights[advisory.advisory_id]
            overdue_penalty = 4 * weight if day > advisory.deadline(opened) else 0
            current_risk += weight + overdue_penalty
            for low, high in self.intervals[advisory.advisory_id]:
                coverage_deltas[low] += 1
                coverage_deltas[high] -= 1
                risk_deltas[low] += overdue_penalty
                risk_deltas[high] -= overdue_penalty
        best = None
        risk = covering = 0
        for index in range(len(self.releases)):
            risk += risk_deltas[index]
            covering += coverage_deltas[index]
            if index >= start and covering < len(exposures):
                reduction = current_risk - risk
                if best is None or reduction > best[0]:
                    best = reduction, self.releases[index]
        return best


def make_upgrades(state, day, slots):
    if slots == 0:
        return []
    packages = {}
    candidates = []
    for deployment in state.deployments.values():
        if day % 7 not in deployment.windows:
            continue
        affected = {}
        for advisory_id, opened in deployment.exposures.items():
            advisory = state.advisories[advisory_id]
            affected.setdefault(advisory.package, []).append((advisory, opened))
        for package, exposures in affected.items():
            if package not in packages:
                packages[package] = PlanningPackage(
                    sorted(state.releases[package]), state.by_package[package], day,
                )
            best = packages[package].best_upgrade(deployment.packages[package], exposures, day)
            if best is not None:
                reduction, target = best
                candidates.append((-reduction * deployment.criticality, deployment.deployment_id,
                                   package, target))
    candidates.sort()
    return [
        {"deployment_id": deployment_id, "package": package, "version": version_text(target)}
        for _, deployment_id, package, target in candidates[:slots]
    ]
