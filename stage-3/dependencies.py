from bisect import bisect_left, bisect_right
from collections import OrderedDict

from domain import make_upgrades, release_intervals, upgrade_item


def top_level_paths(packages, requirements):
    edges = {
        package: tuple(target for target in requirements.get((package, version.key), ()) if target in packages)
        for package, version in packages.items()
    }
    incoming = {target for targets in edges.values() for target in targets}
    paths = {}
    for root in sorted(packages.keys() - incoming):
        stack = [root]
        visited = set()
        while stack:
            package = stack.pop()
            if package not in visited:
                visited.add(package)
                paths.setdefault(package, []).append(root[1])
                stack.extend(edges[package])
    return paths


def broken_requirements(current, upgrades, requirements):
    for source, original in current.items():
        chosen = upgrades.get(source, original)
        for target, requirement in requirements.get((source, chosen), {}).items():
            if source in upgrades or target in upgrades:
                if not requirement.holds(upgrades.get(target, current.get(target))):
                    yield source, target, requirement


class DeploymentSearch:
    def __init__(self, deployment, available, requirements):
        self.current = {package: version.key for package, version in deployment.packages.items()}
        self.profile = tuple(sorted(self.current.items()))
        self.eligible = {
            package: available[package][bisect_right(available[package], version):]
            for package, version in self.current.items()
        }
        self.requirements = requirements
        self.chosen = {}
        self.inbound = {}
        for source, current in self.current.items():
            for target, requirement in requirements.get((source, current), {}).items():
                self.inbound.setdefault(target, []).append((source, requirement))

    def first_broken(self, trial):
        for source, version in trial.items():
            for target, requirement in self.requirements.get((source, version), {}).items():
                if not requirement.holds(trial.get(target, self.current.get(target))):
                    return source, target, requirement
            for parent, requirement in self.inbound.get(source, ()):
                if parent not in trial and not requirement.holds(version):
                    return parent, source, requirement
        return None

    def close(self, package, closing_targets, remaining, shared, failed_roots):
        if package in self.chosen or (remaining == 0 and package not in shared):
            return None
        failed_versions = failed_roots.setdefault(package, set())
        if len(failed_versions) == len(self.eligible[package]):
            return None
        trial = self.chosen.copy()
        failed = set()

        def cost(item, version):
            return int(item[0] == "plain" or version not in shared.get(item, ()))

        def repair(budget):
            broken = self.first_broken(trial)
            if broken is None:
                return {item: version for item, version in trial.items() if item not in self.chosen}
            fingerprint = frozenset(trial.items())
            if fingerprint in failed:
                return None
            source, target, requirement = broken
            if source in trial:
                if target not in trial and target in self.current:
                    fixed = try_versions(target, budget, requirement.holds)
                    if fixed is not None:
                        return fixed
            else:
                # The target is already assigned. The source must change to a release
                # that accepts the selected target, or drops that requirement.
                def source_fits(version):
                    dependency = self.requirements.get((source, version), {}).get(target)
                    return dependency is None or dependency.holds(trial[target])

                fixed = try_versions(source, budget, source_fits)
                if fixed is not None:
                    return fixed
            failed.add(fingerprint)
            return None

        def try_versions(item, budget, acceptable):
            if budget == 0 and item not in shared:
                return None
            for version in self.eligible[item]:
                slots = cost(item, version)
                if slots <= budget and acceptable(version):
                    trial[item] = version
                    fixed = repair(budget - slots)
                    del trial[item]
                    if fixed is not None:
                        return fixed
            return None

        if remaining == 0:
            candidates = []
            for version in sorted(shared[package]):
                index = bisect_left(closing_targets, version)
                if (version > self.current[package] and index < len(closing_targets)
                        and closing_targets[index] == version):
                    candidates.append(version)
        else:
            start = bisect_right(closing_targets, self.current[package])
            candidates = closing_targets[start:]
        for version in candidates:
            if version not in failed_versions:
                trial[package] = version
                fixed = repair(remaining - cost(package, version))
                del trial[package]
                if fixed is not None:
                    return fixed
                failed_versions.add(version)
        return None


def outside_ranges(advisory, versions):
    start = 0
    targets = []
    for lower, upper in release_intervals(advisory, versions):
        targets.extend(versions[start:lower])
        start = upper
    targets.extend(versions[start:])
    return targets


def dependency_upgrades(state, day, slots):
    if slots == 0:
        return []
    if not state.requirements:
        return make_upgrades(state, day, slots)
    available = {
        package: sorted(versions.keys() - state.yanks.get(package, set()))
        for package, versions in state.releases.items()
    }
    searches = {}
    ranked = []
    for deployment_id, deployment in state.deployments.items():
        if (not deployment.exposures or day % 7 not in deployment.windows
                or any(low <= day <= high for low, high in deployment.freezes)):
            continue
        searches[deployment_id] = DeploymentSearch(deployment, available, state.requirements)
        for advisory_id, opened in deployment.exposures.items():
            advisory = state.advisories[advisory_id]
            penalty = 5 if day > advisory.deadline(opened) else 1
            ranked.append((-deployment.criticality * advisory.weight(day) * penalty,
                           deployment_id, advisory_id))
    ranked.sort()
    targets = {}
    targets_by_range = {}
    shared = {}
    groups = 0
    failures = OrderedDict()
    remaining = slots
    result = []
    while True:
        previous_groups = groups
        for _, deployment_id, advisory_id in ranked:
            search = searches[deployment_id]
            advisory = state.advisories[advisory_id]
            package = advisory.package
            if package in search.chosen or (remaining == 0 and package not in shared):
                continue
            if advisory_id not in targets:
                signature = package, tuple(
                    (low.key if low is not None else None, high.key if high is not None else None)
                    for low, high in advisory.ranges
                )
                if signature not in targets_by_range:
                    targets_by_range[signature] = outside_ranges(advisory, available[package])
                targets[advisory_id] = signature, targets_by_range[signature]
            signature, closing_targets = targets[advisory_id]
            # With the same installed/selected versions and shared slots, an
            # infeasible target stays infeasible as the remaining budget shrinks.
            context = search.profile, frozenset(search.chosen.items()), groups
            failed_roots, failed_ranges = failures.setdefault(context, ({}, set()))
            failures.move_to_end(context)
            if len(failures) > 128:
                failures.popitem(last=False)
            if signature in failed_ranges:
                continue
            addition = search.close(package, closing_targets, remaining, shared, failed_roots)
            if not addition:
                failed_ranges.add(signature)
                continue
            for package, version in sorted(addition.items()):
                if package[0] == "plain":
                    remaining -= 1
                else:
                    versions = shared.setdefault(package, set())
                    if version not in versions:
                        versions.add(version)
                        groups += 1
                        remaining -= 1
                result.append(upgrade_item(state, deployment_id, package, version))
            search.chosen.update(addition)
        # A release group opened on another deployment can make a previously
        # unaffordable set feasible. Walk again after adding any such groups.
        if groups == previous_groups:
            return result
