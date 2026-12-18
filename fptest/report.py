"""Terminal output and the report files (index.html, report.json)."""

import html
import json
import os
import re
import sys
import textwrap
import time

from . import registry
from .runner import ERROR, FAIL, PASS, SKIP

SUITE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WIDTH = 100

COLORS = {PASS: "32", FAIL: "31", SKIP: "33", ERROR: "35"}


def paint(text, status):
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return text
    return f"\033[{COLORS[status]}m{text}\033[0m"


def shown_path(path):
    """An absolute path, with the home directory written as ~ so it is short and can be opened."""
    path = os.path.abspath(path)
    home = os.path.expanduser("~")
    if home not in ("", "/") and path.startswith(home + os.sep):
        return "~" + path[len(home):]
    return path


_SPEC_TITLES = None


def spec_titles():
    """Section number -> title, read from the headings of SPEC.org."""
    global _SPEC_TITLES
    if _SPEC_TITLES is None:
        _SPEC_TITLES = {}
        try:
            with open(os.path.join(SUITE_DIR, "SPEC.org")) as spec:
                for line in spec:
                    found = re.match(r"\*+ (\d+(?:\.\d+)*)\.? (.+)", line)
                    if found:
                        _SPEC_TITLES[found.group(1)] = found.group(2).strip()
        except OSError:
            pass
    return _SPEC_TITLES


def spec_text(spec):
    """ "3.2, 6.2" -> "3.2 ACK; 6.2 When an ACK is sent (SPEC.org)", or "" for no sections."""
    numbers = [number.strip() for number in spec.split(",") if number.strip()]
    if not numbers:
        return ""
    titles = spec_titles()
    return "; ".join(f"{number} {titles.get(number, '')}".rstrip() for number in numbers) + " (SPEC.org)"


def chapter_text(group_id):
    """The guide chapter of a group, as a path the reader can open, or ""."""
    found = registry.GROUPS.get(group_id)
    if not found or not found.chapter:
        return ""
    path = os.path.join(SUITE_DIR, found.chapter)
    return shown_path(path) + ("" if os.path.exists(path) else " (not written yet)")


def source_text(result):
    """Where the failed check is: "file:line in function", and the case's own line if different."""
    if not result.source:
        return ""
    path, line, function = result.source[0]
    text = f"{shown_path(path)}:{line} in {function}()"
    case_name = result.case.func.__name__
    outer = [frame for frame in result.source[1:] if frame[2] == case_name]
    if function != case_name and outer:
        text += f", reached from line {outer[0][1]} in the case, {case_name}()"
    return text


def should_text(should):
    should = should.strip()
    if not should:
        return ""
    return f"Your program should have: {should}" + ("" if should.endswith(".") else ".")


def failure_details(result):
    """The lines that explain a FAIL: message, what the program should have done, the next step,
    the failed check in the test source, the spec sections, and the guide chapter."""
    lines = result.message.splitlines() or [""]
    out = [lines[0]] + lines[1:]
    if result.status != FAIL:
        return out
    if result.should:
        out.append(should_text(result.should))
    if result.next:
        out.append(f"next: {result.next}")
    if source := source_text(result):
        out.append(f"test: {source}")
    if spec := spec_text(result.case.spec):
        out.append(f"spec: {spec}")
    if chapter := chapter_text(result.case.group_id):
        out.append(f"guide: {chapter}")
    return out


def print_wrapped(lines, indent):
    """Print lines indented, long ones wrapped with a hanging indent under their label."""
    for line in lines:
        label = re.match(r"(next|test|spec|guide|reading): |Your program should have: ", line)
        hang = " " * (indent + (len(label.group(0)) if label else 2))
        if len(line) + indent <= WIDTH or line.startswith("guide: "):  # a path stays on one line
            print(" " * indent + line)
            continue
        print(textwrap.fill(line, WIDTH, initial_indent=" " * indent, subsequent_indent=hang,
                            break_long_words=False, break_on_hyphens=False))


class Terminal:
    """Prints results as they come in, under group headings."""

    def __init__(self, verbose):
        self.verbose = verbose
        self.last_group = None

    def heading(self, case):
        stage, sub = case.id.split(".")[0], ".".join(case.id.split(".")[:2])
        if self.last_group is None or self.last_group.split(".")[0] != stage:
            print(f"\n{stage} {registry.title(stage)}")
        if self.last_group != sub:
            print(f"  {sub} {registry.title(sub)}{' (optional)' if registry.is_optional(sub) else ''}")
        self.last_group = sub

    def result(self, result):
        self.heading(result.case)
        slow = " (slow)" if result.case.slow else ""
        print(f"    {result.case.id:<7} {paint(result.status, result.status):<5}  "
              f"{result.case.title}{slow}  [{result.seconds * 1000:.0f} ms]")
        if result.status in (FAIL, ERROR):
            print_wrapped(failure_details(result), 12)
        if result.status in (FAIL, ERROR) and self.verbose:
            for line in result.log:
                print(f"            | {line}")
            for line in result.stderr.splitlines():
                print(f"            ! {line}")

    def summary(self, results, report_path):
        counts = {status: sum(1 for result in results if result.status == status) for status in COLORS}
        parts = [paint(f"{counts[status]} {status}", status) for status in COLORS if counts[status]]
        print(f"\n{len(results)} cases: {', '.join(parts) if parts else 'nothing ran'}")
        skipped_roles = sorted({result.case.role for result in results if result.status == SKIP})
        if skipped_roles:
            print(f"skipped (testee role not configured): {', '.join(skipped_roles)}")
        if report_path:
            print(f"report: {report_path}")


PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>farpipe-testsuite report</title>
<style>
  :root {{ color-scheme: light dark; --line: #8884; --dim: #888; }}
  body {{ font: 15px/1.45 system-ui, sans-serif; max-width: 62rem; margin: 2rem auto; padding: 0 1rem; }}
  h1 {{ font-size: 1.3rem; margin-bottom: .2rem; }}
  h2 {{ font-size: 1.05rem; margin: 2rem 0 .3rem; }}
  h3 {{ font-size: .95rem; margin: 1rem 0 .3rem; color: var(--dim); font-weight: 600; }}
  .meta {{ color: var(--dim); }}
  details {{ border-top: 1px solid var(--line); }}
  summary {{ display: grid; grid-template-columns: 4.5rem 4rem 1fr 5rem; gap: .5rem; padding: .3rem 0;
            cursor: pointer; list-style: none; }}
  summary::-webkit-details-marker {{ display: none; }}
  .id, .time {{ font-family: ui-monospace, monospace; font-size: .85rem; }}
  .time {{ text-align: right; color: var(--dim); }}
  .status {{ font-weight: 700; font-size: .8rem; letter-spacing: .03em; }}
  .PASS {{ color: #2a9d4b; }} .FAIL {{ color: #d1343f; }} .SKIP {{ color: #b8860b; }} .ERROR {{ color: #9b4dca; }}
  .body {{ padding: .2rem 0 1rem 5rem; }}
  .body p {{ margin: .4rem 0; white-space: pre-wrap; }}
  .label {{ color: var(--dim); font-size: .8rem; text-transform: uppercase; letter-spacing: .05em; margin-top: .8rem; }}
  pre {{ font: 12.5px/1.4 ui-monospace, monospace; overflow-x: auto; margin: .3rem 0; padding: .5rem .7rem;
        border: 1px solid var(--line); border-radius: 4px; }}
  .message {{ color: #d1343f; white-space: pre-wrap; }}
</style>
</head>
<body>
<h1>farpipe-testsuite report</h1>
<p class="meta">{when} &middot; {total} cases &middot; {counts}</p>
{sections}
</body>
</html>
"""


def group_html(group_id):
    """Spec sections, guide chapter, and reading list of a group, for the HTML report."""
    found = registry.GROUPS.get(group_id)
    if not found:
        return ""
    parts = []
    if found.spec:
        parts.append(html.escape(spec_text(found.spec)))
    if chapter := chapter_text(group_id):
        parts.append("guide: " + html.escape(chapter))
    for title, url in found.reading:
        parts.append(f'<a href="{html.escape(url)}">{html.escape(title)}</a>')
    return f'<p class="meta">{" &middot; ".join(parts)}</p>' if parts else ""


def write_reports(results, outdir):
    os.makedirs(outdir, exist_ok=True)
    when = time.strftime("%Y-%m-%d %H:%M:%S")

    with open(os.path.join(outdir, "report.json"), "w") as out:
        json.dump({
            "generated": when,
            "cases": [{
                "id": result.case.id,
                "title": result.case.title,
                "role": result.case.role,
                "status": result.status,
                "message": result.message,
                "next": result.next if result.status == FAIL else "",
                "should": should_text(result.should) if result.status == FAIL else "",
                "source": source_text(result) if result.status == FAIL else "",
                "milliseconds": round(result.seconds * 1000),
                "log": result.log,
                "stderr": result.stderr,
            } for result in results],
        }, out, indent=1)

    sections = []
    last_stage = last_sub = None
    for result in results:
        case = result.case
        stage, sub = case.id.split(".")[0], ".".join(case.id.split(".")[:2])
        if stage != last_stage:
            sections.append(f"<h2>{stage} {html.escape(registry.title(stage))}</h2>")
            last_stage = stage
        if sub != last_sub:
            optional = " (optional)" if registry.is_optional(sub) else ""
            sections.append(f"<h3>{sub} {html.escape(registry.title(sub))}{optional}</h3>")
            sections.append(group_html(sub))
            last_sub = sub
        body = [f"<p>{html.escape(case.description)}</p>"]
        meta = [f"testee role: {html.escape(case.role)}"]
        if case.spec:
            meta.insert(0, html.escape(spec_text(case.spec)))
        body.append(f'<p class="meta">{" &middot; ".join(meta)}</p>')
        if result.message:
            body.append(f'<div class="label">Result</div><p class="message">{html.escape(result.message)}</p>')
        if result.status == FAIL:
            for label, text in (("What your program should have done", should_text(result.should)),
                                ("Next step", result.next),
                                ("Test source", source_text(result)),
                                ("Guide", chapter_text(case.group_id))):
                if text:
                    body.append(f'<div class="label">{label}</div><p>{html.escape(text)}</p>')
        if result.log:
            body.append('<div class="label">Log, from your program\'s point of view</div>'
                        f"<pre>{html.escape(chr(10).join(result.log))}</pre>")
        if result.stderr:
            body.append(f'<div class="label">Testee stderr</div><pre>{html.escape(result.stderr)}</pre>')
        opened = " open" if result.status in (FAIL, ERROR) else ""
        sections.append(
            f"<details{opened}><summary><span class=\"id\">{case.id}</span>"
            f"<span class=\"status {result.status}\">{result.status}</span>"
            f"<span>{html.escape(case.title)}</span>"
            f"<span class=\"time\">{result.seconds * 1000:.0f} ms</span></summary>"
            f"<div class=\"body\">{''.join(body)}</div></details>")

    counts = ", ".join(f'<span class="{status}">{count} {status}</span>'
                       for status in COLORS
                       if (count := sum(1 for result in results if result.status == status)))
    path = os.path.join(outdir, "index.html")
    with open(path, "w") as out:
        out.write(PAGE.format(when=when, total=len(results), counts=counts, sections="\n".join(sections)))
    return path
