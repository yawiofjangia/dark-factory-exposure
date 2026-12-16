import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from functools import lru_cache

from versions import ECOSYSTEMS, parse_version


ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
SCAN_FIELDS = frozenset(("package", "version"))
REQUEST_FIELDS = {
    "release": (("package", "version"), ()),
    "advisory": (("advisory_id", "package", "ranges", "severity", "likelihood"), ()),
    "exploited": ((), ()),
    "scan": (("packages",), ()),
    "change": ((), ("criticality", "windows")),
    "token": (("token",), ("role", "team_id")),
    "plan": (("slots",), ()),
    "yank": (("package", "version"), ("ecosystem",)),
    "freeze": (("deployment_id", "from", "until"), ()),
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


def version(value, ecosystem="plain"):
    text = string(value, "version")
    try:
        return parse_version(ecosystem, text)
    except ValueError:
        invalid("Invalid version.")


def package_key(row):
    ecosystem = row.get("ecosystem", "plain")
    if ecosystem not in ECOSYSTEMS:
        invalid("Invalid ecosystem.")
    return ecosystem, string(row["package"], "package", PACKAGE)


def package_fields(package):
    return {"ecosystem": package[0], "package": package[1]}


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


def validate(operation, body, revision=3):
    legacy = revision == 1
    required, optional = REQUEST_FIELDS[operation]
    if not legacy and operation in ("release", "advisory"):
        optional += ("ecosystem",)
    if revision == 3 and operation == "release":
        optional += ("requires",)
    fields(body, required + ("day",), optional)
    integer(body["day"], "day", 0)
    if operation in ("release", "yank"):
        package = package_key(body)
        released = version(body["version"], package[0])
        if operation == "yank":
            return package, released
        return package, released, release_requirements(package, body.get("requires", []))
    if operation == "advisory":
        string(body["advisory_id"], "advisory_id", ID)
        package = package_key(body)
        integer(body["severity"], "severity", 0, 100)
        integer(body["likelihood"], "likelihood", 0, 1000)
        ranges = array(body["ranges"], "ranges")
        if not 1 <= len(ranges) <= 10:
            invalid("Expected one to ten advisory ranges.")
        parsed = []
        for row in ranges:
            parsed.append(version_range(row, package[0]))
        return package, tuple(parsed)
    if operation == "scan":
        packages = {}
        for row in array(body["packages"], "packages"):
            if not isinstance(row, dict) or row.keys() != SCAN_FIELDS:
                fields(row, SCAN_FIELDS, () if legacy else ("ecosystem",))
            package = package_key(row)
            if package in packages:
                invalid("Duplicate package.")
            packages[package] = version(row["version"], package[0])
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
    if operation == "freeze":
        string(body["deployment_id"], "deployment_id", ID)
        integer(body["from"], "from", body["day"])
        integer(body["until"], "until", body["from"])


def version_range(row, ecosystem):
    fields(row, ("introduced", "fixed"))
    low = None if row["introduced"] is None else version(row["introduced"], ecosystem)
    high = None if row["fixed"] is None else version(row["fixed"], ecosystem)
    if low is not None and high is not None and low.key >= high.key:
        invalid("Expected introduced to be older than fixed.")
    return low, high


@dataclass(frozen=True)
class Requirement:
    package: tuple
    low: object
    high: object

    def holds(self, key):
        return (key is not None and (self.low is None or self.low.key <= key)
                and (self.high is None or key < self.high.key))


def release_requirements(package, value):
    rows = array(value, "requires")
    if len(rows) > 10:
        invalid("Expected at most ten release requirements.")
    requirements = {}
    for row in rows:
        fields(row, ("package", "range"))
        target = package[0], string(row["package"], "package", PACKAGE)
        if target == package or target in requirements:
            invalid("A release may require a different package at most once.")
        requirements[target] = Requirement(target, *version_range(row["range"], package[0]))
    return requirements


@dataclass
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list
    packages: dict = field(default_factory=dict)
    exposures: dict = field(default_factory=dict)
    opened_masks: dict = field(default_factory=dict)
    freezes: list = field(default_factory=list)
    last_scan_day: int = None

    def view(self, snapshot=None):
        view = self if snapshot is None else snapshot
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": view.criticality,
            "windows": view.windows,
            "packages": package_view(tuple(sorted(view.packages.items()))),
            "last_scan_day": view.last_scan_day,
        }


@lru_cache(maxsize=512)
def package_view(packages):
    # Historical scan receipts share the same read-only package data when it repeats.
    return [
        {**package_fields(package), "version": value.text}
        for package, value in packages
    ]


@dataclass
class Advisory:
    advisory_id: str
    package: tuple
    ranges: tuple
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int = None

    def view(self):
        return {
            "advisory_id": self.advisory_id,
            **package_fields(self.package),
            "ranges": [
                {"introduced": None if low is None else low.text,
                 "fixed": None if high is None else high.text}
                for low, high in self.ranges
            ],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }

    def includes(self, value):
        return any(
            (low is None or low.key <= value) and (high is None or value < high.key)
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
        (0 if low is None else bisect_left(releases, low.key),
         len(releases) if high is None else bisect_left(releases, high.key))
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

    def best_upgrade(self, current, exposures, day, allowed_targets=None):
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
            if (index >= start and covering < len(exposures)
                    and (allowed_targets is None or self.releases[index] in allowed_targets)):
                reduction = current_risk - risk
                if best is None or reduction > best[0]:
                    best = reduction, self.releases[index]
        return best


def make_upgrades(state, day, slots):
    if slots == 0:
        return []
    packages = {}
    groups = {}
    options = {}
    for deployment in state.deployments.values():
        if day % 7 not in deployment.windows or any(low <= day <= high for low, high in deployment.freezes):
            continue
        affected = {}
        for advisory_id, opened in deployment.exposures.items():
            advisory = state.advisories[advisory_id]
            affected.setdefault(advisory.package, []).append((advisory, opened))
        for package, exposures in affected.items():
            if package not in packages:
                packages[package] = PlanningPackage(
                    sorted(state.releases[package].keys() - state.yanks.get(package, set())),
                    state.by_package[package], day,
                )
            current = deployment.packages[package].key
            best = packages[package].best_upgrade(current, exposures, day)
            if best is not None:
                reduction, target = best
                deployment_id = deployment.deployment_id
                individual = deployment_id if package[0] == "plain" else None
                groups.setdefault((package, target, individual), []).append(
                    (deployment_id, reduction * deployment.criticality)
                )
                if individual is None:
                    options[deployment_id, package] = current, exposures

    ranked = sorted(groups.items(), key=lambda group: (
        -sum(reduction for _, reduction in group[1]),
        min(deployment_id for deployment_id, _ in group[1]), group[0][0],
    ))
    upgrades = []
    selected = set()
    selected_targets = {}
    for (package, target, individual), members in ranked[:slots]:
        for deployment_id, _ in sorted(members):
            upgrades.append(upgrade_item(state, deployment_id, package, target))
            selected.add((deployment_id, package))
        if individual is None:
            selected_targets.setdefault(package, set()).add(target)
    for (deployment_id, package), (current, exposures) in sorted(options.items()):
        if (deployment_id, package) not in selected and package in selected_targets:
            best = packages[package].best_upgrade(current, exposures, day, selected_targets[package])
            if best is not None:
                upgrades.append(upgrade_item(state, deployment_id, package, best[1]))
    return upgrades


def upgrade_item(state, deployment_id, package, target):
    return {
        "deployment_id": deployment_id,
        **package_fields(package),
        "version": state.releases[package][target],
    }
