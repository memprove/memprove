# Independent acceptance

The memprove plugin's `memprove-accept` skill has a coding agent's work checked by a second agent that never sees
how the work was done. Before the work starts, the checker lists, from the task's own words, the behaviours a person
would try by hand to accept it. After the work, it writes a check for each one through the program's public
interface. `memprove verify` runs the checks on a clean copy of the work; what fails goes back to the working agent,
at most twice; and the person gets a report that says, behaviour by behaviour, whether it holds and which words of
the task it comes from.

The working agent is shown the list of behaviours before it starts, as the definition of done, like a test plan
given to a developer. The checks, and the inputs and values they use, are kept in a directory outside the repository,
and the working agent is not told them, like held-out test cases. It is a skill and a subagent of Claude Code, with a
helper script; the runs are ordinary `memprove verify` runs with receipts.

## Use it

Install the plugin (`/plugin install memprove --marketplace memprove/memprove`, see `plugins/memprove/README.md`),
then give the task with the skill:

```text
/memprove:memprove-accept Add a --currency CODE option to `ledgerlite balance` ...
```

or say "do this with an independent acceptance" in your request. It needs memprove 0.3.0 or later, Python 3.9 or
later and Git; nothing is sent anywhere, and the two runs of the checker are the only model calls besides the working
agent's own.

## How a run goes

1. **Start.** `accept.py new` makes the acceptance directory; the agent writes the task into it, word for word.
2. **Plan.** The `acceptance-checker` subagent reads the task, and only the task, and writes `behaviors.md`: each
   behaviour states one thing that can be observed from outside the code, and quotes the words of the task it comes
   from. It answers with a count; `accept.py list` then prints, for the working agent, each behaviour's number,
   heading and quoted words, and leaves out how it is observed.
3. **Work.** The working agent does the task as it would without the skill, with that list as what done means.
4. **Checks.** When the agent considers the work done, the checker reads the task, its behaviours and the
   repository's public interface (the README and docs, `--help`, argument definitions, routes, exported signatures)
   and writes one POSIX shell script per behaviour. It reads code only to find how to call it, never to decide what a
   result should be, and does not run the checks against the work. `accept.py contract` refuses a behaviour whose
   quoted words are not in the task, a behaviour without a script, and a script `sh -n` rejects.
5. **Run.** `accept.py run` runs `memprove verify run --contract <dir>/contract.json` in the repository: the
   working tree as it stands is copied to a temporary directory and the checks run there, one per behaviour.
6. **Send back.** When a behaviour does not hold, the agent gets the behaviours that failed, each with how its check
   ended and the last 20 lines of its output, fixes the work and runs step 5 again; the checks stay as they are. A
   run on a working tree that has not changed does not count. After two send-backs the run ends.
7. **Report.** On a pass, on the third failure, or when `memprove verify` leaves the verdict to a person, the helper
   writes the report and the agent shows it.

## The acceptance directory

`${XDG_STATE_HOME:-~/.local/state}/memprove/accept/<repository>-<hash>/<time>/`, mode 0700, outside every
repository:

| file | what it holds |
|---|---|
| `task.md` | the task as the person gave it |
| `behaviors.md` | the behaviours: `## B1: <what holds>`, `From the task: "<the task's words>"`, `How it is observed: ...` |
| `checks/` | `b1.sh`, `b2.sh`, ... one per behaviour, and `setup.sh` when the work needs a build first |
| `contract.json` | the `memprove verify` contract `accept.py contract` writes |
| `feedback.md` | the last send-back, as the working agent read it |
| `report.md` | the report for the person |
| `meta.json` | the repository and each run: its `memprove verify` run id, verdict, tree and the behaviours that failed |

The contract has a check per behaviour, `["/bin/sh", "<dir>/checks/b<n>.sh"]` with a limit of 300 seconds, and
`setup.sh` as its setup command with 900 seconds. It protects no path and looks for no skip marker
(`"protected": []`, `"skip_markers": false`): the checks do not use the repository's tests, and guarding those is the
job of the repository's own `.memprove/verify.json`.

## What the working agent is told

Only what the helper prints. Before the work, `accept.py list`: each behaviour's number, its heading (what holds, in
the task's terms) and the words of the task it quotes. Not the `How it is observed:` line, the checks, or the inputs
and expected values they use; the checker is told to keep those out of the heading. On a send-back: each failing
behaviour's number and description, how its check ended
(`exited with code 1`, `ran past its limit of 300 s`) and the last 20 lines of its standard output and standard
error. Every path into the acceptance directory in that output is replaced by `<check>`; a line that holds a whole
line of 12 characters or more of a check script, a line that starts with `#!`, and the source lines a Python
traceback quotes are replaced by `[a line of the check, left out]`. The checker is told to print what it ran, what it
expected and what it observed, and never its own text; the replacement is the net under that rule, and shorter lines
of a script that prints itself (`fi`, `exit 1`) still pass it.

The report shows everything: each behaviour, the task's words it comes from, the result, the output of each check
that failed, and the receipt.

## Receipts

Each run is a `memprove verify` run, so it has a receipt under `<git common dir>/memprove-verify/runs/` and
`memprove verify show` prints it, with the contract's path in the acceptance directory (`contract.source` is `file`
in `--format json`). The helper reads the receipt from `memprove verify run --format json`, so the agent never sees
the summary `run` prints, which names the scripts.

## How independent it is

- The checker has its own context: it starts from the task, not from the working agent's reasoning, and its list is
  written before the work begins.
- The working agent knows what will be checked (the list) but not how (the checks and their inputs). Knowing the
  list lets it aim at what the person asked for; not knowing the checks keeps it from fitting the work to them.
- The checks are not in the repository, and the working agent is not told them. **It could read them on disk**; the
  skill tells it not to, and nothing stops it.
- A `memprove policy` rule such as `deny Read(~/.local/state/memprove/accept/**)` would also refuse the checker:
  `memprove policy hook` decides a subagent's calls as it decides the working agent's. Claude Code says in the hook's
  input when a call comes from a subagent (`agent_id`, `agent_type`), but the policy does not read that yet, so the
  skill sets no rule.

## Limits

- Claude Code only: the checker is a Claude Code subagent. In Codex and Cursor the skill stops and says so.
- Behaviours a script can observe: commands, files, HTTP on a local port. Nothing with a browser yet.
- A check can be wrong. When the working agent is sure a behaviour is not what the task asks, it stops and tells the
  person instead of bending the work to it; the report says which behaviour failed and quotes the task.
- A behaviour the task does not state is not checked, and a task that says little gets few checks.
- The checks run with your permissions, on the clean copy, like the working agent's own commands.
- Tested with scripted checker output on a fixture (3 tasks, a correct and a defective implementation of each, the
  defects passing the repository's own tests); not yet in a real Claude Code session.
