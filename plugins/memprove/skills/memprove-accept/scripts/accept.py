#!/usr/bin/env python3
"""The files and the runs of an independent acceptance (the memprove-accept skill).

Usage:
  accept.py new [--repo DIR]     make the acceptance directory of a task; print its path
  accept.py list DIR             print the behaviours for the working agent: number, what holds and
                                 the task's words, not how they are observed
  accept.py contract DIR         check behaviors.md and checks/, then write contract.json
  accept.py run DIR              run the checks with `memprove verify` on a clean copy of the work;
                                 print what to send back to the working agent, or the report
  accept.py report DIR           print report.md

The acceptance directory is ${XDG_STATE_HOME:-~/.local/state}/memprove/accept/<repo>/<time>/,
outside the repository: task.md (the task, word for word), behaviors.md (what must hold, each
with the words of the task it comes from), checks/ (one POSIX shell script per behaviour, and
an optional setup.sh), contract.json (memprove verify's contract), report.md (for the person)
and meta.json (the runs). Python 3.9 or later, standard library only. Exit codes of `run`:
0 every behaviour holds, 1 one does not, 4 a person decides, 3 the run could not be done,
2 a usage error.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

SCHEMA = "memprove.accept.v1"
CONTRACT_SCHEMA = "memprove.verify.contract.v1"
MAX_SEND_BACKS = 2
CHECK_TIMEOUT_SECS = 300
SETUP_TIMEOUT_SECS = 900
TAIL_LINES = 20
MAX_BEHAVIOURS = 30
MIN_HIDDEN_LINE = 12
PATH_MARK = "<check>"
LEFT_OUT = "[a line of the check, left out]"

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
EXIT_ERROR = 3
EXIT_PERSON = 4

HEADING = re.compile(r"^##\s+(B[0-9]{1,3})\s*[:.\u2013\u2014-]\s*(\S.*?)\s*$")
FROM_TASK = re.compile(r"^\s*(?:[-*]\s+)?From the task:\s*(\S.*?)\s*$", re.IGNORECASE)
OBSERVE = re.compile(r"^\s*(?:[-*]\s+)?How it is observed:\s*(\S.*?)\s*$", re.IGNORECASE)
QUOTES = "\"'`\u201c\u201d\u2018\u2019"
TRACEBACK_FRAME = re.compile(r'^\s*File "[^"]*", line [0-9]+')


class Failure(Exception):
    """A run that cannot be done; the message says why."""

    def __init__(self, message, code=EXIT_ERROR):
        super().__init__(message)
        self.code = code


def state_root():
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return Path(base) / "memprove" / "accept"


def git(args, cwd):
    done = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise Failure(f"git {' '.join(args)} failed in {cwd}: {done.stderr.strip()}")
    return done.stdout.strip()


def repo_root(start):
    return Path(git(["rev-parse", "--show-toplevel"], start)).resolve()


def repo_key(root):
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", root.name).strip("-") or "repo"
    return f"{name}-{hashlib.sha256(str(root).encode()).hexdigest()[:8]}"


def load_meta(directory):
    path = directory / "meta.json"
    try:
        meta = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Failure(f"{directory} is not an acceptance directory (meta.json: {error})") from error
    if meta.get("schema") != SCHEMA:
        raise Failure(f"{path}: schema is not {SCHEMA}")
    return meta


def save_meta(directory, meta):
    path = directory / "meta.json"
    path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def cmd_new(args):
    start = Path(option(args, "--repo") or os.getcwd())
    root = repo_root(start)
    git(["rev-parse", "--verify", "HEAD"], root)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    parent = state_root() / repo_key(root)
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory = parent / stamp
    number = 1
    while directory.exists():
        number += 1
        directory = parent / f"{stamp}-{number}"
    (directory / "checks").mkdir(parents=True, mode=0o700)
    os.chmod(directory, 0o700)
    meta = {
        "schema": SCHEMA,
        "repository": str(root),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "send_backs": 0,
        "runs": [],
    }
    save_meta(directory, meta)
    print(directory)
    print(f"next: write the task, word for word, to {directory / 'task.md'}")
    return EXIT_PASS


def read_task(directory):
    path = directory / "task.md"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise Failure(f"no task: {path} ({error.strerror})") from error
    if not text.strip():
        raise Failure(f"no task: {path} is empty")
    return text


def squash(text):
    return " ".join(text.replace("\u2019", "'").replace("\u2018", "'").split()).lower()


def quote_found(quote, task):
    """Whether every part of quote (parts split by an ellipsis) is in task, in order."""
    haystack = squash(task)
    at = 0
    parts = [squash(part.strip(QUOTES + " ")) for part in re.split(r"\.\.\.|\u2026", quote)]
    parts = [part for part in parts if part]
    if not parts:
        return False
    for part in parts:
        found = haystack.find(part, at)
        if found < 0:
            return False
        at = found + len(part)
    return True


def parse_behaviours(text, task):
    """The behaviours of behaviors.md, and the problems found."""
    behaviours, problems = [], []
    current = None
    for number, line in enumerate(text.splitlines(), 1):
        heading = HEADING.match(line)
        if heading:
            current = {"id": heading.group(1), "title": heading.group(2), "quote": None,
                       "observe": None, "line": number}
            behaviours.append(current)
            continue
        if line.startswith("## "):
            problems.append(f"behaviors.md:{number}: a behaviour heading is `## B<n>: <what holds>`")
            current = None
            continue
        if current is None:
            continue
        source = FROM_TASK.match(line)
        if source and current["quote"] is None:
            current["quote"] = source.group(1).strip()
        observe = OBSERVE.match(line)
        if observe and current["observe"] is None:
            current["observe"] = observe.group(1).strip()
    if not behaviours:
        problems.append("behaviors.md has no behaviour (`## B1: <what holds>`)")
    if len(behaviours) > MAX_BEHAVIOURS:
        problems.append(f"behaviors.md has {len(behaviours)} behaviours; at most {MAX_BEHAVIOURS}")
    seen = set()
    for behaviour in behaviours:
        where = f"behaviors.md:{behaviour['line']}: {behaviour['id']}"
        if behaviour["id"] in seen:
            problems.append(f"{where} is used twice")
        seen.add(behaviour["id"])
        if not behaviour["quote"]:
            problems.append(f"{where} has no `From the task:` line")
        elif not quote_found(behaviour["quote"], task):
            problems.append(f"{where}: its `From the task:` words are not in task.md as written")
    return behaviours, problems


def script_of(directory, behaviour):
    return directory / "checks" / f"{behaviour['id'].lower()}.sh"


def syntax_problem(path):
    done = subprocess.run(["/bin/sh", "-n", str(path)], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        return done.stderr.strip() or "sh -n failed"
    return None


def cmd_contract(args):
    directory = acceptance_dir(args)
    load_meta(directory)
    task = read_task(directory)
    try:
        text = (directory / "behaviors.md").read_text(encoding="utf-8")
    except OSError as error:
        raise Failure(f"no behaviors.md in {directory} ({error.strerror})") from error
    behaviours, problems = parse_behaviours(text, task)
    for behaviour in behaviours:
        script = script_of(directory, behaviour)
        if not script.is_file() or not script.read_text(encoding="utf-8").strip():
            problems.append(f"{behaviour['id']}: no check checks/{script.name}")
            continue
        problem = syntax_problem(script)
        if problem:
            problems.append(f"checks/{script.name}: {problem}")
    setup = directory / "checks" / "setup.sh"
    if setup.is_file():
        problem = syntax_problem(setup)
        if problem:
            problems.append(f"checks/setup.sh: {problem}")
    if problems:
        print("memprove accept: the contract was not written")
        for problem in problems:
            print(f"  {problem}")
        return EXIT_ERROR
    contract = {
        "schema": CONTRACT_SCHEMA,
        "checks": [
            {"name": behaviour["id"].lower(), "argv": ["/bin/sh", str(script_of(directory, behaviour))],
             "timeout_secs": CHECK_TIMEOUT_SECS}
            for behaviour in behaviours
        ],
        "setup": [{"argv": ["/bin/sh", str(setup)], "timeout_secs": SETUP_TIMEOUT_SECS}]
        if setup.is_file() else [],
        "protected": [],
        "skip_markers": False,
    }
    (directory / "contract.json").write_text(json.dumps(contract, indent=2) + "\n", encoding="utf-8")
    print(f"memprove accept: contract written, {len(behaviours)} checks"
          f"{', with setup' if setup.is_file() else ''}")
    return EXIT_PASS


def find_memprove():
    named = os.environ.get("MEMPROVE_BIN")
    if named:
        return named
    found = shutil.which("memprove")
    if found:
        return found
    home = Path.home() / ".memprove" / "bin" / "memprove"
    if home.is_file():
        return str(home)
    raise Failure("memprove is not installed: https://memprove.dev/docs/guide/install-upgrade-and-backup/")


def hidden_lines(directory):
    """The lines of every check script that are long enough to be telling."""
    lines = set()
    for script in sorted((directory / "checks").glob("**/*")):
        if not script.is_file():
            continue
        try:
            text = script.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for line in text.splitlines():
            line = line.strip()
            if len(line) >= MIN_HIDDEN_LINE:
                lines.add(line)
    return lines


def redact_paths(text, directory):
    """text with every path into the acceptance directory replaced by <check>."""
    roots = {str(directory), os.path.realpath(directory)}
    home = os.path.expanduser("~")
    roots |= {"~" + root[len(home):] for root in list(roots) if home and root.startswith(home + os.sep)}
    for root in sorted(roots, key=len, reverse=True):
        text = re.sub(re.escape(root) + r"[^\s'\"`:;,()\[\]]*", PATH_MARK, text)
    return text


def redact_output(lines, directory, hidden):
    """A check's output lines without its paths and without any line of a check script: a line that
    holds a whole line of a check, and the source lines a Python traceback quotes."""
    kept = []
    in_frame = None
    for line in lines:
        line = redact_paths(line, directory)
        indent = len(line) - len(line.lstrip())
        if in_frame is not None and indent > in_frame:
            kept.append(LEFT_OUT)
            continue
        frame = TRACEBACK_FRAME.match(line)
        in_frame = indent if frame else None
        secret = line.lstrip().startswith("#!") or any(hidden_line in line for hidden_line in hidden)
        kept.append(LEFT_OUT if secret else line)
    return kept


def tail(run_dir, log):
    lines = []
    for extension in ("out", "err"):
        path = run_dir / f"{log}.{extension}"
        try:
            lines += path.read_bytes().decode("utf-8", "replace").rstrip().splitlines()
        except OSError:
            continue
    return [line for line in lines if line.strip()][-TAIL_LINES:]


def ended(result):
    kind = result.get("ended")
    if kind == "exited":
        code = result.get("exit_code")
        return "passed" if code == 0 else f"exited with code {code}"
    if kind == "timed_out":
        return f"ran past its limit of {result.get('timeout_secs')} s"
    if kind == "signal":
        return f"was ended by signal {result.get('signal')}"
    return f"could not be started: {result.get('error') or 'unknown'}"


def verify(directory, root):
    memprove = find_memprove()
    contract = directory / "contract.json"
    if not contract.is_file():
        raise Failure("no contract.json yet: the checker writes the checks first (step 5 of the skill)")
    done = subprocess.run([memprove, "verify", "run", "--contract", str(contract), "--format", "json"],
                          cwd=root, capture_output=True, text=True, check=False)
    if done.returncode not in (0, 1, 4):
        raise Failure(f"memprove verify run exited with code {done.returncode}: {done.stderr.strip()}")
    try:
        receipt = json.loads(done.stdout)
    except ValueError as error:
        raise Failure(f"memprove verify run printed no receipt: {error}") from error
    common = Path(git(["rev-parse", "--git-common-dir"], root))
    if not common.is_absolute():
        common = root / common
    run_dir = common.resolve() / "memprove-verify" / "runs" / receipt["run_id"]
    return receipt, run_dir


def outcomes(behaviours, receipt, run_dir):
    """Each behaviour with how its check ended and the end of its output; setup failures first."""
    candidate = receipt.get("candidate") or {}
    results = {check["name"]: check for check in candidate.get("checks", [])}
    setup_failed = [step for step in candidate.get("setup", []) if ended(step) != "passed"]
    rows = []
    for behaviour in behaviours:
        result = results.get(behaviour["id"].lower())
        if result is None:
            rows.append({**behaviour, "holds": False, "ended": "not run: the setup failed", "tail": []})
        else:
            holds = ended(result) == "passed"
            rows.append({**behaviour, "holds": holds, "ended": ended(result),
                         "tail": [] if holds else tail(run_dir, result["log"])})
    setup = [{"ended": ended(step), "tail": tail(run_dir, step["log"])} for step in setup_failed]
    return rows, setup


def feedback(rows, setup, meta, directory, note):
    hidden = hidden_lines(directory)
    failed = [row for row in rows if not row["holds"]]
    if setup:
        what = (f"The acceptance setup failed on a clean copy of your work, so none of the {len(rows)} "
                "behaviours was checked. Fix the work so that it builds")
    else:
        what = (f"{len(failed)} of {len(rows)} behaviours do not hold on a clean copy of your work. Fix the "
                "work so that they hold")
    lines = [
        f"memprove accept: send back {meta['send_backs']} of {MAX_SEND_BACKS}",
        f"{what}, then run the same `accept.py run` command again.",
        "The checks are kept out of your view on purpose: do not look for them, and do not change "
        "tests or this list to get a pass. If you are sure a behaviour below is not what the task "
        "asks, stop and tell the person instead.",
    ]
    if note:
        lines.append(note)
    if setup:
        lines += ["", "The acceptance setup failed before any check ran:"]
        for step in setup:
            lines.append(f"  result: {redact_paths(step['ended'], directory)}")
            lines += ["  output (last lines):"]
            lines += [f"    {line}" for line in redact_output(step["tail"], directory, hidden)]
    for row in failed:
        lines += ["", f"{row['id']}: {row['title']}", f"  result: {redact_paths(row['ended'], directory)}"]
        if row["tail"]:
            lines += ["  output (last lines):"]
            lines += [f"    {line}" for line in redact_output(row["tail"], directory, hidden)]
    return "\n".join(lines) + "\n"


def report(rows, setup, meta, receipt, run_dir, task, verdict_line):
    title = first_sentence(task)
    held = sum(1 for row in rows if row["holds"])
    runs = len(meta["runs"])
    lines = [
        "# Acceptance report",
        "",
        f"Task: {title}",
        "",
        f"Result: {verdict_line}",
        "",
        f"{held} of {len(rows)} behaviours hold. Runs: {runs}; sent back to the working agent "
        f"{meta['send_backs']} time{'s' if meta['send_backs'] != 1 else ''} (at most {MAX_SEND_BACKS}).",
        f"Verified: the working tree of {meta['repository']}, tree {receipt['candidate']['tree'][:12]}, "
        f"by `memprove verify` on a clean copy.",
        f"Receipt: `memprove verify show {run_dir}`",
        "",
        "| # | Behaviour | From the task | Result |",
        "|---|---|---|---|",
    ]
    for row in rows:
        result = "holds" if row["holds"] else f"does not hold ({row['ended']})"
        quote = unquote(row["quote"] or "")
        lines.append(f"| {row['id']} | {cell(row['title'])} | \u201c{cell(quote)}\u201d | {result} |")
    if setup:
        lines += ["", "## The setup failed", ""]
        for step in setup:
            lines += [f"It {step['ended']}. The end of its output:", "", "```"] + step["tail"] + ["```"]
    failed = [row for row in rows if not row["holds"] and row["tail"]]
    if failed:
        lines += ["", "## What was observed where a behaviour does not hold"]
        for row in failed:
            lines += ["", f"### {row['id']}: {row['title']}", "", f"Its check {row['ended']}. The end of "
                      "its output:", "", "```"] + row["tail"] + ["```"]
    lines += [
        "",
        "## What this shows and what it does not",
        "",
        "- A separate checker listed the behaviours from the task's own words before the work started, "
        "and wrote the checks after it, through the program's public interface. The working agent was "
        "given the list before it started, not the checks or their inputs; those are kept outside the "
        "repository, where it could have read them on disk.",
        "- A behaviour the task does not state is not checked. A check can be wrong: where a behaviour "
        "does not hold, read its line in the task before changing the work.",
        "",
    ]
    return "\n".join(lines)


def unquote(text):
    """text without one pair of quotation marks around it."""
    pairs = {'"': '"', "'": "'", "\u201c": "\u201d", "\u2018": "\u2019"}
    text = text.strip()
    if len(text) >= 2 and text[0] in pairs and text[-1] == pairs[text[0]]:
        return text[1:-1].strip()
    return text


def first_sentence(task):
    """The task's first sentence, on one line, at most 200 characters."""
    text = " ".join(line.strip().lstrip("#").strip() for line in task.splitlines() if line.strip())
    match = re.match(r"(.+?[.!?])(\s|$)", text)
    sentence = match.group(1) if match else text
    return sentence if len(sentence) <= 200 else sentence[:199].rstrip() + "\u2026"


def cell(text):
    return text.replace("|", "\\|").replace("\n", " ")


def cmd_run(args):
    directory = acceptance_dir(args)
    meta = load_meta(directory)
    root = Path(meta["repository"])
    task = read_task(directory)
    behaviours = read_behaviours(directory, task)
    receipt, run_dir = verify(directory, root)
    rows, setup = outcomes(behaviours, receipt, run_dir)
    tree = receipt["candidate"]["tree"]
    previous = meta["runs"][-1] if meta["runs"] else None
    meta["runs"].append({
        "run_id": receipt["run_id"],
        "verdict": receipt["verdict"],
        "tree": tree,
        "failed": [row["id"] for row in rows if not row["holds"]],
        "receipt": str(run_dir / "receipt.json"),
    })
    verdict = receipt["verdict"]
    held = sum(1 for row in rows if row["holds"])
    if verdict == "fail":
        unchanged = previous is not None and previous["tree"] == tree and previous["verdict"] == "fail"
        if meta["send_backs"] < MAX_SEND_BACKS or unchanged:
            note = None
            if unchanged:
                note = "The work has not changed since the last run, so this does not count as a send-back."
            else:
                meta["send_backs"] += 1
            text = feedback(rows, setup, meta, directory, note)
            (directory / "feedback.md").write_text(text, encoding="utf-8")
            report_text = report(rows, setup, meta, receipt, run_dir, task,
                                 f"not yet: {len(rows) - held} of {len(rows)} behaviours do not hold")
            (directory / "report.md").write_text(report_text, encoding="utf-8")
            save_meta(directory, meta)
            sys.stdout.write(text)
            return EXIT_FAIL
        first = (f"memprove accept: fail, {len(rows) - held} of {len(rows)} behaviours do not hold "
                 f"after {MAX_SEND_BACKS} send-backs")
        line = f"fail: {len(rows) - held} of {len(rows)} behaviours do not hold"
        code = EXIT_FAIL
    elif verdict == "pass":
        first = f"memprove accept: pass, all {len(rows)} behaviours hold"
        line = f"pass: all {len(rows)} behaviours hold"
        code = EXIT_PASS
    else:
        reasons = "; ".join(receipt.get("reasons", [])) or "memprove verify left the verdict to a person"
        first = f"memprove accept: a person decides ({reasons})"
        line = f"a person decides: {reasons}"
        code = EXIT_PERSON
    report_text = report(rows, setup, meta, receipt, run_dir, task, line)
    (directory / "report.md").write_text(report_text, encoding="utf-8")
    save_meta(directory, meta)
    print(first)
    print(f"report: {directory / 'report.md'}")
    print()
    sys.stdout.write(report_text)
    return code


def read_behaviours(directory, task):
    try:
        text = (directory / "behaviors.md").read_text(encoding="utf-8")
    except OSError as error:
        raise Failure(f"no behaviors.md in {directory}: the checker writes it first") from error
    behaviours, problems = parse_behaviours(text, task)
    if problems:
        raise Failure("behaviors.md is not valid; the checker fixes it: " + "; ".join(problems))
    return behaviours


def cmd_list(args):
    directory = acceptance_dir(args)
    load_meta(directory)
    behaviours = read_behaviours(directory, read_task(directory))
    lines = [
        f"memprove accept: {len(behaviours)} behaviours must hold when the task is done",
        "The checker wrote them from the task's words. Its checks, and the inputs they use, are kept "
        "from you; do not look for them.",
    ]
    for behaviour in behaviours:
        lines += ["", f"{behaviour['id']}: {behaviour['title']}",
                  f"  From the task: \u201c{unquote(behaviour['quote'])}\u201d"]
    sys.stdout.write("\n".join(lines) + "\n")
    return EXIT_PASS


def cmd_report(args):
    directory = acceptance_dir(args)
    path = directory / "report.md"
    try:
        sys.stdout.write(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise Failure(f"no report yet: {path} ({error.strerror})") from error
    return EXIT_PASS


def option(args, name):
    if name in args:
        index = args.index(name)
        if index + 1 >= len(args):
            raise Failure(f"{name} needs a value", EXIT_USAGE)
        value = args[index + 1]
        del args[index:index + 2]
        return value
    return None


def acceptance_dir(args):
    if len(args) != 1:
        raise Failure("name the acceptance directory, as `accept.py new` printed it", EXIT_USAGE)
    return Path(args[0]).expanduser().resolve()


COMMANDS = {"new": cmd_new, "list": cmd_list, "contract": cmd_contract, "run": cmd_run, "report": cmd_report}


def main(argv):
    if len(argv) < 2 or argv[1] not in COMMANDS:
        sys.stderr.write(__doc__)
        return EXIT_USAGE
    try:
        return COMMANDS[argv[1]](list(argv[2:]))
    except Failure as failure:
        print(f"memprove accept: {failure}", file=sys.stderr)
        return failure.code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
