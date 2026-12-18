"""The case registry, and how a selection like "1.2.*" picks from it.

Case authors use two functions from here, `group` and `case`. See the "Writing cases" section of
README.org for the whole interface.
"""

import fnmatch
import inspect
from dataclasses import dataclass, field

GROUPS = {}  # "1" or "1.2" -> Group
CASES = {}   # "1.2.3" -> Case


@dataclass
class Group:
    """A stage ("2") or a group of cases within a stage ("2.1")."""
    id: str
    title: str
    chapter: str = ""     # guide chapter, relative to the suite's directory
    spec: str = ""        # SPEC.org sections, comma-separated: "3.2, 6.1, 6.2"
    reading: tuple = ()   # free reading: (title, url) pairs
    optional: bool = False  # fpt next leaves the group out unless it is selected by its own id

    def __str__(self):
        return self.title


@dataclass
class Case:
    id: str
    title: str
    role: str
    func: object
    spec: str = ""
    slow: bool = False
    description: str = field(default="")
    next: str = ""    # "next:" hint for a FAIL whose check brings none
    should: str = ""  # "Your program should have: ..." for a FAIL whose check brings none

    @property
    def key(self):
        return tuple(int(part) for part in self.id.split("."))

    @property
    def group_id(self):
        return ".".join(self.id.split(".")[:2])


def _unwrap(doc):
    """Docstrings are wrapped to fit the source file. Rejoin the lines but keep paragraphs."""
    paragraphs = inspect.cleandoc(doc or "").split("\n\n")
    return "\n\n".join(" ".join(paragraph.split()) for paragraph in paragraphs)


def group(group_id, title, chapter="", spec="", reading=(), optional=False):
    """Declare a stage ("2") or a group ("2.1").

    For a group, `title` names the role it tests ("Receiver: acknowledging data"), `chapter` is the
    guide chapter as a path relative to the suite's directory, `spec` lists SPEC.org sections, and
    `reading` is a list of (title, url) pairs of free material. An `optional` group is one that
    later stages don't need: `fpt next` runs it only when it is selected by its own id ("0.3",
    "0.3.2"), not as part of a stage ("0") or of everything ("*").
    """
    GROUPS[group_id] = Group(group_id, title, chapter, spec, tuple(reading), optional)


def is_optional(group_id):
    found = GROUPS.get(group_id)
    return bool(found and found.optional)


def names_group(pattern, group_id):
    """True if `pattern` selects the group by its own id or one of its cases: "0.3", "0.3.2",
    "0.3.*". A stage ("0", "0.*") or "*" doesn't count."""
    pattern = pattern.rstrip(".*")
    return pattern == group_id or pattern.startswith(group_id + ".")


def title(group_id):
    found = GROUPS.get(group_id)
    return found.title if found else ""


def case(case_id, title, role, spec="", slow=False, next="", should=""):
    """Register a case. `next` and `should` are the defaults for a FAIL whose check carries none.

    `should` completes the sentence "Your program should have: ..." from the point of view of the
    program under test, for example "answered the DATA packet with an ACK within 200 ms".
    """
    def register(func):
        if case_id in CASES:
            raise ValueError(f"case {case_id} is defined twice")
        CASES[case_id] = Case(case_id, title, role, func, spec, slow, _unwrap(func.__doc__), next, should)
        return func
    return register


def matches(case_id, pattern):
    """ "1.2.3", "1.2" (the whole group), and globs like "1.*" all work."""
    return fnmatch.fnmatchcase(case_id, pattern) or case_id.startswith(pattern.rstrip(".") + ".")


def select(patterns, exclude=(), skip_slow=False, skip_optional=False):
    """The cases the patterns select, in id order. With `skip_optional`, cases of optional groups
    are left out unless a pattern names their group (see names_group)."""
    picked = []
    for item in sorted(CASES.values(), key=lambda entry: entry.key):
        if not any(matches(item.id, pattern) for pattern in patterns):
            continue
        if (skip_optional and is_optional(item.group_id)
                and not any(names_group(pattern, item.group_id) for pattern in patterns)):
            continue
        if any(matches(item.id, pattern) for pattern in exclude):
            continue
        if skip_slow and item.slow:
            continue
        picked.append(item)
    return picked


def load_cases():
    from .cases import (s0_refresher, s1_handshake, s2_stop_and_wait,  # noqa: F401
                        s3_window, s4_loss, s5_flow, s6_pacing, s7_rate, s8_pmtu, s9_api)
