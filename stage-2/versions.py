import re
from dataclasses import dataclass
from functools import lru_cache, total_ordering
from itertools import zip_longest


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
TRIPLE = rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
PLAIN = re.compile(TRIPLE)
WREN = re.compile(rf"{TRIPLE}(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(
    rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})(?:(a|b|rc|\.post|\.dev)({NUMBER}))?"
)
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
CRANE_RUN = re.compile(r"([^0-9]*)([0-9]*)")
HERON_SUFFIX = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
CRANE_CHARACTER = {"~": 0, ".": 124, "+": 125}
EMPTY_RUN = ((1,), 0)


@dataclass(frozen=True)
class Version:
    text: str
    key: tuple


@total_ordering
@dataclass(frozen=True)
class CranePart:
    runs: tuple

    def __lt__(self, other):
        for left, right in zip_longest(self.runs, other.runs, fillvalue=EMPTY_RUN):
            if left != right:
                return left < right
        return False


def crane_part(text):
    runs = []
    for non_digits, digits in CRANE_RUN.findall(text):
        if len(digits) > 9:
            raise ValueError("Invalid digit run.")
        characters = tuple(CRANE_CHARACTER.get(char, ord(char)) for char in non_digits)
        runs.append(((*characters, 1), int(digits or "0")))
    while runs and runs[-1] == EMPTY_RUN:
        runs.pop()
    return CranePart(tuple(runs))


@lru_cache(maxsize=8192)
def parse_version(ecosystem, text):
    if len(text) > 64:
        raise ValueError("Version is longer than 64 characters.")
    if ecosystem == "plain" and (match := PLAIN.fullmatch(text)):
        return Version(text, tuple(map(int, match.groups())))
    if ecosystem == "wren" and (match := WREN.fullmatch(text)):
        major, minor, patch, pre = match.groups()
        identifiers = []
        if pre is not None:
            for item in pre.split("."):
                if item.isdecimal():
                    if not re.fullmatch(NUMBER, item):
                        raise ValueError("Invalid numeric pre-release identifier.")
                    identifiers.append((1, int(item)))
                else:
                    identifiers.append((0, item))
        return Version(text, (int(major), int(minor), int(patch), pre is None, tuple(identifiers)))
    if ecosystem == "heron" and (match := HERON.fullmatch(text)):
        epoch, release, suffix, number = match.groups()
        components = tuple(map(int, release.split(".")))
        padded = components + (0,) * (5 - len(components))
        return Version(text, (int(epoch or "0"), padded, HERON_SUFFIX[suffix], int(number or "0")))
    if ecosystem == "crane" and (match := CRANE.fullmatch(text)):
        epoch, upstream, revision = match.groups()
        return Version(text, (int(epoch or "0"), crane_part(upstream), crane_part(revision or "0")))
    raise ValueError("Invalid version.")
