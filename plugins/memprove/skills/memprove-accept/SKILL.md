---
name: memprove-accept
description: Independent acceptance of a coding task. Before the work, a separate checker subagent lists the behaviours the task asks for, and you get that list; after the work, the checker writes its own behaviour checks outside the repository, memprove verify runs them on a clean copy of the work, what fails comes back to you to fix (at most twice), and the person gets a plain-language report. Use only when the user asks for an independent acceptance or an independent check of a task, or types /memprove:memprove-accept.
---

# Independent acceptance of a task

You do the task. A separate checker, this plugin's `acceptance-checker` subagent, decides from
the task's own words what has to hold when it is done, and checks it from the outside after you
finish. You get its list of behaviours before you start, as the definition of done. You do not
get its checks or the inputs they use: those are kept in a directory outside the repository, and
you could read them on disk, but do not. Checks written from the task, not from your work, are
the point of this skill. After the checks run you get back only what does not hold; the person
gets a report that says, behaviour by behaviour, whether it holds and which words of the task it
comes from.

## Rules

- Until step 7, never open, list, search or print anything in the acceptance directory but
  `task.md` (`behaviors.md`, `checks/`, `contract.json`), or the receipts and logs of an
  acceptance run under `.git/memprove-verify/`. Work only from what the helper prints: the list
  of step 3 and the results of step 6.
- Never edit `task.md`, `behaviors.md`, `checks/` or `contract.json`, and do not change the
  repository's tests only to make a behaviour hold.
- Do not commit or push unless the user asks. Nothing in this skill sends anything anywhere.
- If your sandbox blocks a command (a write under `~/.local/state`, a command outside the
  repository), ask the user to approve it or to run it; do not work around it.

## 1. Check what is needed

```bash
git rev-parse --show-toplevel
memprove verify --help
python3 --version
```

- A Git repository with at least one commit; run every later step from the directory the first
  command prints.
- memprove 0.3.0 or later: the first line of `memprove verify --help` starts with
  `memprove verify:`. If memprove is missing or older, stop and tell the user that this skill
  needs it, installed as https://memprove.dev/docs/guide/install-upgrade-and-backup/ describes.
- Python 3.9 or later, for the helper script.
- The `acceptance-checker` subagent (listed as `memprove:acceptance-checker`). It comes with this
  plugin in Claude Code. If your agent tool does not offer it, stop and tell the user that this
  skill needs Claude Code with the memprove plugin.

The helper is `scripts/accept.py` in this skill's folder:
`python3 "${CLAUDE_SKILL_DIR}/scripts/accept.py"`. If that variable is empty, use the base
directory this skill was loaded from.

## 2. Start: the task, word for word

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/accept.py" new
```

It prints the acceptance directory; below it is `ACCEPT_DIR`. Write the task to
`ACCEPT_DIR/task.md` with your file-writing tool: the user's own words as they gave them (the
text after `/memprove:memprove-accept`, or their request in this conversation, with any
correction they made since), not your summary of them.

## 3. Plan: the checker lists the behaviours

Start the `acceptance-checker` subagent with this prompt, filled in:

```text
Mode: plan
Acceptance directory: <ACCEPT_DIR>
Repository: <the repository root>
Helper: python3 <this skill's folder>/scripts/accept.py
```

It answers with one line, `Wrote <n> behaviours.` Then print the list:

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/accept.py" list "ACCEPT_DIR"
```

It prints each behaviour's number, what has to hold and the task's words it comes from; how the
checker will observe it stays with the checker. If it exits 3, the list is not valid: start the
checker again in mode `plan`, with the problem in the prompt.

## 4. Do the work

Do the task as you would without this skill, with the repository's own tests and checks, and
with the list of step 3 as what done means. Do not mention the acceptance in code, tests or
commit messages.

## 5. Checks: when you consider the work done

Start the subagent again, with `Mode: checks` and the same three lines. It reads the task, its
behaviours and the repository's public interface, writes its checks into the acceptance
directory, and answers `Wrote <n> checks.`

## 6. Run the checks

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/accept.py" run "ACCEPT_DIR"
```

It runs `memprove verify run --contract ACCEPT_DIR/contract.json` on a clean copy of the working
tree (every tracked file as it is on disk and every new file Git does not ignore) and prints one
of these first lines:

- `memprove accept: send back <k> of 2` (exit 1): the behaviours that do not hold, each with its
  result and the end of its output. Fix the work, then run this step again; do not repeat step 5,
  the checks stay as they are. If you are sure a behaviour is not what the task asks, do not bend
  the work to it: stop and tell the user which behaviour and why.
- `memprove accept: pass` (exit 0), `memprove accept: fail, ... after 2 send-backs` (exit 1) or
  `memprove accept: a person decides` (exit 4): the acceptance is over and the report follows.
  Go to step 7.
- `memprove accept: <problem>` on standard error (exit 3): the run could not be done. A problem
  with `behaviors.md` or the contract is the checker's: start it again in mode `checks`, with the
  problem in the prompt. Anything else (memprove missing, `git` failing): tell the user.

## 7. Report

Show the user the report as printed (it is also `ACCEPT_DIR/report.md`): the result, the table of
behaviours with the task's words for each, and the `memprove verify show` command of the receipt.
Add a sentence on what you changed after each send-back. Do not reword the results. From here on
you may read the behaviours and the checks, for instance when the user asks why one failed.
