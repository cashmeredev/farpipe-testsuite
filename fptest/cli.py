"""Command line: fpt list, fpt show, fpt run, fpt next."""

import argparse
import os
import signal
import sys
import textwrap

from . import registry, report, runner

LOG_TAIL = 30     # log lines fpt next prints without -v
STDERR_TAIL = 15  # stderr lines fpt next prints without -v


def optional_note(group_id):
    return " (optional)" if registry.is_optional(group_id) else ""


def count_text(count):
    return f"{count} case{'s' if count != 1 else ''}"


def cmd_list(args):
    cases = registry.select(args.cases or ["*"])
    if not cases:
        print(f"fpt: no case matches {' '.join(args.cases)}", file=sys.stderr)
        return 2
    per_stage = {}
    for case in cases:
        stage = case.id.split(".")[0]
        per_stage[stage] = per_stage.get(stage, 0) + 1
    last_stage = last_sub = None
    for case in cases:
        stage, sub = case.id.split(".")[0], case.group_id
        if stage != last_stage:
            print(f"\n{stage} {registry.title(stage)}  ({count_text(per_stage[stage])})")
            last_stage = stage
        if sub != last_sub:
            print(f"  {sub} {registry.title(sub)}{optional_note(sub)}  [testee: {case.role}]")
            last_sub = sub
        print(f"    {case.id:<7} {case.title}{' (slow)' if case.slow else ''}")
    print()
    if len(per_stage) > 1:
        print("per stage: " + ", ".join(f"{stage}: {count}" for stage, count in per_stage.items()))
    print(f"{count_text(len(cases))}")
    return 0


def print_group(group_id, indent=""):
    """Title, spec sections, guide chapter, and reading list of a group."""
    found = registry.GROUPS[group_id]
    print(f"{indent}{group_id}  {found.title}{optional_note(group_id)}")
    lines = []
    if spec := report.spec_text(found.spec):
        lines.append(f"spec: {spec}")
    if chapter := report.chapter_text(group_id):
        lines.append(f"guide: {chapter}")
    report.print_wrapped(lines, len(indent) + 2)
    if found.reading:
        print(f"{indent}  reading:")
        for title, url in found.reading:
            print(f"{indent}    {title}")
            print(f"{indent}      {url}")


def cmd_show(args):
    what = args.case
    case = registry.CASES.get(what)
    if case is None and what in registry.GROUPS:
        if what.count(".") == 0:  # a stage: its groups, one after the other
            print(f"{what}  {registry.title(what)}")
            for group_id in sorted((g for g in registry.GROUPS if g.startswith(what + ".")),
                                   key=lambda g: tuple(int(part) for part in g.split("."))):
                print()
                print_group(group_id, "  ")
            return 0
        print_group(what)
        cases = registry.select([what])
        print(f"  cases: {cases[0].id} to {cases[-1].id}" if cases else "  cases: none")
        if registry.is_optional(what):
            print(f"  optional: fpt next runs this group only when it is named, as in: fpt next {what}")
        return 0
    if case is None:
        print(f"fpt: no case or group {what}", file=sys.stderr)
        return 2
    print(f"{case.id}  {case.title}")
    print(f"testee role: {case.role}" + (" (slow)" if case.slow else ""))
    lines = []
    if spec := report.spec_text(case.spec):
        lines.append(f"spec: {spec}")
    lines.append(f"test: {report.shown_path(case.func.__code__.co_filename)}:{case.func.__code__.co_firstlineno}")
    report.print_wrapped(lines, 0)
    print()
    for paragraph in case.description.split("\n\n"):
        print(textwrap.fill(paragraph, 88))
    if case.group_id in registry.GROUPS:
        print()
        print_group(case.group_id)
    return 0


def progress(text):
    """A status line on the terminal that the next one replaces. Nothing when stderr isn't a terminal."""
    if sys.stderr.isatty():
        print(f"\r\033[K{text}"[:120], end="", file=sys.stderr, flush=True)


def running_note(case):
    return " (slow, may take up to a minute)" if case.slow else ""


def cmd_run(args):
    config = runner.load_config(args.config)
    patterns = args.cases or config.cases
    cases = registry.select(patterns, config.exclude, args.skip_slow)
    if not cases:
        print(f"fpt: no case matches {' '.join(patterns)}", file=sys.stderr)
        return 2
    terminal = report.Terminal(args.verbose)
    print(f"farpipe-testsuite: {len(cases)} cases, config {config.path}")

    def started(case):
        progress(f"running {case.id}{running_note(case)}")

    def finished(result):
        progress("")
        terminal.result(result)

    results = runner.run_all(cases, config, finished, started)
    path = None if args.no_report else report.write_reports(results, config.outdir)
    terminal.summary(results, path)
    return 1 if any(result.status in (runner.FAIL, runner.ERROR) for result in results) else 0


def cmd_next(args):
    config = runner.load_config(args.config)
    patterns = args.cases or config.cases
    cases = registry.select(patterns, config.exclude, args.skip_slow, skip_optional=True)
    left_out = sorted({case.group_id for case in registry.select(patterns, config.exclude, args.skip_slow)}
                      - {case.group_id for case in cases}, key=lambda g: tuple(int(p) for p in g.split(".")))
    if not cases:
        print(f"fpt: no case matches {' '.join(patterns)}"
              + (f" (optional groups run only when named: fpt next {left_out[0]})" if left_out else ""),
              file=sys.stderr)
        return 2
    note = ""
    if left_out:
        note = (f"Optional group{'s' if len(left_out) > 1 else ''} left out: "
                + ", ".join(f"{g} {registry.title(g)}" for g in left_out)
                + f"; run {'them' if len(left_out) > 1 else 'it'} with: fpt next {' '.join(left_out)}")
    passed, skipped = [], []
    for case in cases:
        progress(f"{len(passed)} passed, running {case.id} {case.title}{running_note(case)}")
        result = runner.run_case(case, config)
        if result.status == runner.PASS:
            passed.append(case)
            continue
        if result.status == runner.SKIP:
            skipped.append(case)
            continue
        progress("")
        print(summary_line(passed, skipped, cases, case))
        if note:
            print(note)
        print()
        print(f"{case.id}  {report.paint(result.status, result.status)}  {case.title}  [testee: {case.role}]")
        report.print_wrapped(report.failure_details(result), 2)
        found = registry.GROUPS.get(case.group_id)
        if result.status == runner.FAIL and found and found.reading:
            print(f"  reading: fpt show {case.group_id}")
        print_log(result, args.verbose)
        return 1
    progress("")
    print(summary_line(passed, skipped, cases, None))
    if note:
        print(note)
    return 0


def summary_line(passed, skipped, cases, failed):
    """One line: how many cases passed before the failing one, or in all."""
    if failed is None:
        text = (f"All {len(cases)} selected cases pass." if not skipped
                else f"{len(passed)} of the {len(cases)} selected cases pass.")
    elif not passed:
        text = f"The first selected case, {failed.id}, fails." if failed is cases[0] else ""
        text = text or f"No case passed before {failed.id}."
    else:
        span = f"{passed[0].id}" if len(passed) == 1 else f"{passed[0].id} to {passed[-1].id}"
        text = f"{len(passed)} case{'s' if len(passed) != 1 else ''} passed ({span}), then {failed.id} fails."
    if skipped:
        roles = ", ".join(sorted({case.role for case in skipped}))
        text += f" {len(skipped)} skipped (testee role not configured: {roles})."
    return text


def print_log(result, verbose):
    """The log of the failed case from the program's point of view, and what it wrote to stderr.
    Without -v only the end of each."""
    if result.log:
        lines = result.log if verbose else result.log[-LOG_TAIL:]
        left = len(result.log) - len(lines)
        print("\n  log (times since the case started):" + (f" last {len(lines)} lines, -v for all {len(result.log)}"
                                                        if left else ""))
        for line in lines:
            print(f"  | {line}")
    if result.stderr:
        lines = result.stderr.splitlines()
        shown = lines if verbose else lines[-STDERR_TAIL:]
        print("\n  your program's stderr:" + (f" last {len(shown)} lines, -v for all" if len(shown) < len(lines) else ""))
        for line in shown:
            print(f"  ! {line}")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="fpt", description="Conformance tests for farpipe implementations.")
    commands = parser.add_subparsers(dest="command", required=True)

    listing = commands.add_parser("list", help="list cases")
    listing.add_argument("cases", nargs="*", help='what to list, e.g. 1.2.3, 1.2, or "1.*" (default: everything)')
    listing.set_defaults(func=cmd_list)

    show = commands.add_parser("show", help="describe a case, a group (spec, guide, reading), or a stage")
    show.add_argument("case", help="a case like 2.1.3, a group like 2.1, or a stage like 2")
    show.set_defaults(func=cmd_show)

    run = commands.add_parser("run", help="run cases against the testee")
    run.add_argument("cases", nargs="*", help="what to run (default: whatever the config selects)")
    run.add_argument("-c", "--config", default="fptest.toml", help="config file (default: ./fptest.toml)")
    run.add_argument("-v", "--verbose", action="store_true", help="print the log for failed cases")
    run.add_argument("--skip-slow", action="store_true", help="skip cases that take several seconds")
    run.add_argument("--no-report", action="store_true", help="don't write report files")
    run.set_defaults(func=cmd_run)

    step = commands.add_parser("next", help="run cases in order and show only the first one that fails")
    step.add_argument("cases", nargs="*", help="what to run (default: whatever the config selects)")
    step.add_argument("-c", "--config", default="fptest.toml", help="config file (default: ./fptest.toml)")
    step.add_argument("-v", "--verbose", action="store_true", help="print the whole log, not only its end")
    step.add_argument("--skip-slow", action="store_true", help="skip cases that take several seconds")
    step.set_defaults(func=cmd_next)

    args = parser.parse_args(argv)
    # The suite's own sends must never end fpt: with SIGPIPE ignored, a send to a connection the
    # testee has closed fails with BrokenPipeError, which the case reports.
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    registry.load_cases()
    try:
        status = args.func(args)
        sys.stdout.flush()
    except BrokenPipeError:
        # Our own stdout went away, as in "fpt list | head": stop quietly. Point stdout at
        # /dev/null so the interpreter's final flush doesn't fail a second time.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141
    return status
