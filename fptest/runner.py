"""Runs the selected cases one at a time and collects the results."""

import os
import time
import tomllib
import traceback
from dataclasses import dataclass, field

from .harness import Context, Fail, Skip

PASS, FAIL, SKIP, ERROR = "PASS", "FAIL", "SKIP", "ERROR"


@dataclass
class Config:
    path: str
    cwd: str
    testee: dict
    cases: list
    exclude: list
    outdir: str
    startup_timeout: float = 3.0
    startup_delay: float = 0.3
    testee_memory_mb: int = 2048
    max_received_mb: int = 256


def load_config(path):
    try:
        with open(path, "rb") as source:
            raw = tomllib.load(source)
    except FileNotFoundError:
        raise SystemExit(f"fpt: no config file at {path} (see Configuration in README.org)") from None
    except tomllib.TOMLDecodeError as error:
        raise SystemExit(f"fpt: {path}: {error}") from None
    cwd = os.path.dirname(os.path.abspath(path))
    run = raw.get("run", {})
    testee = {}
    for role, argv in raw.get("testee", {}).items():
        if isinstance(argv, str):
            argv = argv.split()
        testee[role] = [str(part) for part in argv]
    return Config(
        path=path,
        cwd=cwd,
        testee=testee,
        cases=run.get("cases", ["*"]),
        exclude=run.get("exclude-cases", []),
        outdir=os.path.join(cwd, run.get("outdir", "reports")),
        startup_timeout=float(run.get("startup-timeout", 3.0)),
        startup_delay=float(run.get("startup-delay", 0.3)),
        testee_memory_mb=int(run.get("testee-memory-mb", 2048)),
        max_received_mb=int(run.get("max-received-mb", 256)),
    )


@dataclass
class Result:
    case: object
    status: str
    message: str = ""
    seconds: float = 0.0
    log: list = field(default_factory=list)
    stderr: str = ""
    next: str = ""    # the "next:" hint for a FAIL, if there is one
    should: str = ""  # completes "Your program should have: ..." for a FAIL
    source: list = field(default_factory=list)  # (path, line, function) of the failed check, innermost first


CRASH_HINT = ("the program was killed by a signal, which usually means a crash: run it by hand under a "
              "debugger or with -fsanitize=address, and look at the last packets in the log before the crash")
CRASH_SHOULD = "kept running without crashing"

CASES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases")


def failure_source(failure):
    """Where a Fail was raised, as (path, line, function) frames in the case files, innermost first.

    The innermost frame is the check that failed. When it sits in a helper, the frames after it
    lead back to the case function.
    """
    frames = traceback.extract_tb(failure.__traceback__)
    found = [(frame.filename, frame.lineno, frame.name) for frame in frames
             if os.path.dirname(os.path.abspath(frame.filename)) == CASES_DIR]
    return list(reversed(found))


def run_case(case, config):
    ctx = Context(config)
    status, message, hint, should, source = PASS, "", "", "", []
    started = time.monotonic()
    try:
        case.func(ctx)
    except Skip as skip:
        status, message = SKIP, str(skip)
    except Fail as failure:
        status, message = FAIL, str(failure)
        hint = failure.next or case.next
        should = failure.should or case.should
        source = failure_source(failure)
    except Exception:  # a bug in the suite, not in the testee
        status, message = ERROR, traceback.format_exc()
    seconds = time.monotonic() - started
    crashed = ctx.finish()
    if crashed:
        role, how = crashed
        if status == PASS:
            status, message = FAIL, f"testee {role!r} {how}"
        elif status == FAIL and how not in message:
            message += f" (testee {role!r} {how})"
        if status == FAIL:
            hint, should = CRASH_HINT, CRASH_SHOULD
    return Result(case, status, message, seconds, ctx.log_lines, ctx.testee_stderr(), hint, should, source)


def run_all(cases, config, on_result, on_start=None):
    results = []
    for case in cases:
        if on_start:
            on_start(case)
        result = run_case(case, config)
        results.append(result)
        on_result(result)
    return results
