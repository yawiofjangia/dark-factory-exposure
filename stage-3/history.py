from bisect import bisect_right
from dataclasses import dataclass


@dataclass(frozen=True)
class Snapshot:
    criticality: int
    windows: list
    packages: dict
    last_scan_day: object
    opened_masks: tuple


class Timeline:
    def __init__(self):
        self.days = []
        self.snapshots = []

    def save(self, day, deployment):
        snapshot = Snapshot(
            deployment.criticality, deployment.windows, deployment.packages,
            deployment.last_scan_day, tuple(deployment.opened_masks.items()),
        )
        if self.days and self.days[-1] == day:
            self.snapshots[-1] = snapshot
        else:
            self.days.append(day)
            self.snapshots.append(snapshot)

    def at(self, day):
        return self.snapshots[bisect_right(self.days, day) - 1]


def mask_indices(mask):
    while mask:
        bit = mask & -mask
        yield bit.bit_length() - 1
        mask ^= bit


def historical_exposures(snapshot, advisories):
    return sorted(
        (advisories[index].advisory_id, opened)
        for opened, mask in snapshot.opened_masks
        for index in mask_indices(mask)
    )


def historical_summary(timelines, advisories, day):
    count = overdue = exploited = risk = 0
    # Deadlines and exploitation depend only on advisory, opening day and read day.
    flags = [advisory.exploited(day) for advisory in advisories]
    weights = [advisory.weight(day) for advisory in advisories]
    totals = {}
    for timeline in timelines.values():
        snapshot = timeline.at(day)
        for opened, mask in snapshot.opened_masks:
            key = opened, mask
            if key not in totals:
                rows = late = flagged = weight = 0
                for index in mask_indices(mask):
                    is_late = day > advisories[index].deadline(opened)
                    rows += 1
                    late += is_late
                    flagged += flags[index]
                    weight += weights[index] * (5 if is_late else 1)
                totals[key] = rows, late, flagged, weight
            rows, late, flagged, weight = totals[key]
            count += rows
            overdue += late
            exploited += flagged
            risk += snapshot.criticality * weight
    return {"day": day, "open_exposures": count, "overdue": overdue, "exploited_open": exploited, "risk": risk}
