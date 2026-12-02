# memprove plugin for coding agents

Two skills. `memprove-setup` sets memprove up in the repository you are in
with a single sentence to your coding agent; `memprove-accept`, with the
`acceptance-checker` subagent, has a task checked independently in Claude
Code ([below](#independent-acceptance-memprove-accept)).

## Set up: `memprove-setup`

A single sentence to your coding agent:

> Set up memprove in this repository.

The agent then runs memprove's own commands: `memprove init` for the memory,
`memprove eval init` for the evals, `memprove policy init` for the tool rules
when the installed release has `memprove policy`, and `memprove doctor`. It
reports which files changed and what is left for you to do. The skill holds no
code of its own: every change comes from memprove's commands, and each is safe
to run again.

You install memprove yourself, as described at
https://memprove.dev/docs/guide/install-upgrade-and-backup/. When memprove is
missing or older than 0.2.0, the agent stops, tells you so and points you to
that page, and leaves the install to you.

The agent does not commit, push, change your shell profile, write Claude
Code's allow rules or run an evaluation with a real agent (which would spend
API credits) unless you ask it to.

## Independent acceptance: `memprove-accept`

Give a task with the skill, in Claude Code:

```text
/memprove:memprove-accept <the task>
```

Before the work, the plugin's `acceptance-checker` subagent lists the
behaviours the task asks for, each quoting the task's words. After the
work, it writes a check for each one through the program's public
interface, in a directory outside the repository
(`~/.local/state/memprove/accept/`), and `memprove verify` runs them on a
clean copy of the working tree. The working agent gets back only the
behaviours that do not hold, at most twice; you get a report, behaviour by
behaviour. The agent is shown the list of behaviours before it starts, as
the definition of done; it is not given the checks or their inputs, but
could read them on disk.
It needs memprove 0.3.0 or later and Python 3.9 or later, calls no model
besides the two agents and sends nothing anywhere. It works in Claude Code
only; `docs/acceptance.md` in the repository has the details.

## Install

Claude Code:

```
/plugin install memprove --marketplace memprove/memprove
```

or, in two steps, `/plugin marketplace add memprove/memprove` and
`/plugin install memprove@memprove`. From a shell:
`claude plugin marketplace add memprove/memprove`, then
`claude plugin install memprove@memprove`. The skill is
`/memprove:memprove-setup`, and Claude Code also picks it on its own when you
ask for memprove.

Codex:

```bash
codex plugin marketplace add memprove/memprove
codex plugin add memprove@memprove
```

Codex reads the same `.claude-plugin/marketplace.json`; the skill is
`memprove:memprove-setup`.

Cursor reads `.cursor-plugin/marketplace.json`: import
`https://github.com/memprove/memprove` as a plugin repository, or copy
`skills/memprove-setup/` into `~/.cursor/skills/`.

Any other agent that reads `SKILL.md` files (the Agent Skills format) can use
the folder `skills/memprove-setup/` as it is. An agent that can fetch a web
page needs no install at all:

> Set up memprove in this repository by following
> https://raw.githubusercontent.com/memprove/memprove/main/plugins/memprove/skills/memprove-setup/SKILL.md

## Updates

The plugin's `version` in `plugin.json` follows memprove's releases, and
`claude plugin update memprove@memprove` (or
`codex plugin marketplace upgrade`) brings the skill up to date. The skill
works with memprove 0.2.0 and later and checks for `memprove policy` before it
uses it.

## Licence

Apache License, Version 2.0, as the rest of the repository.
