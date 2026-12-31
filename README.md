<!-- markdownlint-disable MD033 MD041 -->
<p align="center">
  <img src="assets/logo-pixel.png" alt="dani pixel baby logo" width="320">
</p>
<!-- markdownlint-enable MD033 MD041 -->

# dani

A Rust coding-agent harness for OpenCode Go, Claude and Antigravity.

## Status

Provider and model selection work. Each provider has its own view and model
picker:

- Claude uses a Claude Code-style bottom status bar and model sheet.
- OpenCode Go uses an OpenCode-style top prompt with model/mode/effort status.
- Antigravity uses a top prompt and a "Switch Model" panel with search and an
  effort slider.

Chat streams from the selected provider using the credentials already on disk.
Assistant replies render as markdown (headings, lists, tables, code blocks) via
`ratatui-markdown`. Links are underlined and open with Ctrl+click in terminals
that support OSC 8 hyperlinks.

Local `bash`, `read_file` and `write_file` tools are available, gated by the
permission mode. Memory and MCP are the next steps.

## Run

```bash
cargo run
```

List the known providers and models:

```bash
cargo run -- --list-models
```

Start with a provider and model directly:

```bash
cargo run -- --provider claude --model claude-sonnet-5-6
```

Type to test the input. `Esc` or `Ctrl-C` interrupts a response while it is
streaming; use `/quit` to exit.

## Keys

| Key | Action |
| --- | --- |
| `Enter` | Send the current input |
| `Ctrl+V` / `Alt+V` | Paste an image (or text) from the system clipboard |
| Drag and drop | Drop image files (PNG, JPEG, GIF, WebP) into the terminal to attach them |
| `!<command>` | Run a shell command directly, without the model, which sees the command and its output with your next message |
| `Shift+Enter` or `Ctrl+J` | Insert a newline (`Shift+Enter` needs a terminal with extended key support: kitty keyboard protocol or xterm modifyOtherKeys) |
| `Left` / `Right` | Move the input cursor one character |
| `Up` / `Down` | Move the input cursor one line |
| `Home` / `End` | Move the input cursor to the start / end of the current line |
| `Alt+G` / `Ctrl+Enter` / `Ctrl+End` / clicking the Jump to bottom pill | Jump to the bottom of the transcript (`Ctrl+Enter` needs a terminal with extended key support: kitty keyboard protocol or xterm modifyOtherKeys; `Alt+G` and clicking always work) |
| `Ctrl+Home` | Jump to the top of the transcript |
| `Delete` | Delete the character after the input cursor |
| `Ctrl+W` / `Alt+Backspace` / `Ctrl+Backspace` | Delete the word before the input cursor, stopping at a newline (`Ctrl+Backspace` works where the terminal reports it distinctly, such as the kitty keyboard protocol; xterm with modifyOtherKeys and many other terminals send the same byte as `Ctrl+H` for it, so use `Ctrl+W` or `Alt+Backspace` there) |
| `Alt+Enter` (or `Enter` while dani is working) | Queue the message; it is sent when the current turn ends, or right away if dani is idle |
| `Ctrl+O` | Switch provider |
| `PageUp` / `PageDown` | Scroll the transcript by a page |
| `Ctrl+Up` / `Ctrl+Down` | Scroll the transcript by one line |
| `Alt+W` / `Alt+S` | Scroll the transcript up / down (3 lines) |
| Mouse wheel | Scroll the transcript |
| Mouse drag | Select text and copy it on release; hold at the top or bottom edge to scroll (hold `Shift` for the terminal's own selection) |
| Double / triple click | Copy a word / a line (Claude and Antigravity views) |
| `Shift+Tab` | Switch agent mode for the current provider |
| `Ctrl+P` | Open the command palette |
| `/model` | Open the current provider's model picker (every provider's models in unified provider mode) |
| `/model p/m` | Select a provider/model directly |
| `/provider id` | Select a provider's default model |
| `/mode` | Cycle the provider agent mode |
| `/effort` | Cycle effort through low, medium, high and xhigh |
| `/compact [@model] [instructions]` | Replace the history with a summary written by any provider's model; without arguments, pick the model and add instructions in a popup |
| `/review [base]` | Security review of this branch's changes ([guardrails](#security-guardrails-for-coding-agents)) |
| `/guard [on\|off]` | Show or switch the security guardrails |
| `/theme` | Open the Claude theme picker |
| `/sessions` | Switch to another session or a new one; `Ctrl+D` twice deletes one |
| `/settings` | Task settings (default models per agent, auto squash merge, worktree cleanup) in `~/.config/dani/config.toml`, and the OpenRouter API key in `~/.config/dani/credentials.toml` (`OPENROUTER_API_KEY` overrides it), and [unified provider mode](#unified-provider-mode) |
| Click the mic | Start or stop [voice input](#voice-input) |
| `/commands` | Open the command palette |
| `/help` | Show commands |
| `Esc` / `Ctrl-C` | Interrupt the current response (clears input when idle) |

Example direct selection: `/model claude/claude-sonnet-5-6`.

> **Ptyxis note:** Ptyxis reserves `Ctrl+Shift+Tab` for "previous tab", so that
> key never reaches dani. `Ctrl+O` is the supported shortcut. To also free
> Ctrl+Shift+Tab for dani:

```bash
dconf write /org/gnome/Ptyxis/Shortcuts/move-previous-tab "'<Control>Page_Up'"
```

Inside a model picker:

| Key | Action |
| --- | --- |
| `Up` / `Down` | Navigate |
| `Left` / `Right` | Change effort |
| `Enter` | Select and save |
| `s` | Select for this session only |
| `Esc` | Cancel |
| Typing | Filter models in OpenCode Go and Antigravity pickers |

## Unified provider mode

Off by default; switch it on under `/settings` → Interface (saved as `unified_providers` in `config.toml`). Every model is then shown in the Claude Code view, without the logo, and `/model` (or `Ctrl+O`) opens one list of all providers' models, named `anthropic/…`, `antigravity/…` (Claude through Antigravity), `gemini/…` and `opencode-go/…`. Choosing a model chooses its provider, and the permission level (plan, ask, auto) carries over.

Type to filter: words match in any order and ignore `-`, `.`, `/` and spaces; better matches come first, then newer versions. `Enter` saves the pick, `Tab` uses it for this session only, `Ctrl+U` clears the filter.

## Chat

Type a message and press `Enter`. The prompt sits at the bottom in every
provider view, responses stream into the transcript in chunks, and an animated
spinner shows while the model is generating.

The Claude view follows Claude Code: it uses the terminal's own background, folds
tool calls into lines such as `Ran 3 shell commands · 1 failed`, shows edits as
diffs, and keeps a spinner with the elapsed time and tokens above the input.

| Provider | Credential source |
| --- | --- |
| OpenCode Go | `~/.local/share/opencode/auth.json` → `opencode-go.key` |
| Claude | installed `claude` CLI (existing Claude Code login) |
| Antigravity | installed `agy` CLI (existing Antigravity login) |

Provider errors are shown in the transcript. A Claude `429` means the
subscription quota is currently exhausted. If `agy` reports an auth error,
re-authenticate the Antigravity CLI.

## Voice input

A small mic sits at the right of the prompt in every provider view. A red
slash means that no OpenRouter key is set (`/settings` or `OPENROUTER_API_KEY`).
With one, click the mic to listen and click again to stop: recording ends at
once, and the words still being transcribed follow a moment later (`⋯`) without
ever sending the message. A green mic with pulsing waves shows that dani is
listening, and the transcript appears in the prompt as you speak, after anything
already typed.

To send by voice, pause, say "enter" and stop talking. The message goes out
about two seconds later, without the word. Speaking again, typing, any other
key (`Esc` only cancels) or a click on the mic calls it off. "Enter" inside a
sentence is ordinary text. While dani is working the message is queued, as with
the `Enter` key. A very short "enter" that the service does not pick up at all
cannot send; say it again, or press `Enter`.

Listening also stops when a picker, popup, approval or question takes over the
prompt.

- **Needs:** `arecord` (`alsa-utils`) or, failing that, `pw-record`
  (`pipewire`), and a key with access to OpenRouter's
  [Realtime alpha](https://openrouter.ai/docs/guides/overview/multimodal/realtime).
- **Privacy and cost:** the microphone is recorded only while listening, and the
  audio goes through OpenRouter to ElevenLabs (`elevenlabs/scribe-v3-live`),
  billed by session time, silence included.
- **Session limit:** OpenRouter ends a realtime session after 30 minutes. dani
  then shows a notice and stops listening; the words already shown stay. Click
  the mic to go on.
- **Proxies:** the realtime connection does not use `HTTPS_PROXY`.

## Tools

dani exposes eleven tools to the model: `bash` (run a shell command),
`read_file`, `write_file`, `edit_file` (replace text in a file; the
`old_string` must be unique unless `replace_all` is true), `glob` (find files
by pattern, newest first), `grep` (regex search of file contents, optionally
filtered by a glob), `search_web` (Exa web search), `fetch_web` (fetch a
page and convert HTML to Markdown), `load_skill` (load a cybersecurity
playbook from the skill library by name, or search it by keywords or tags),
`security_scan` (offline [security rules](#security-rules)), and `ask_user`
(ask you multiple-choice
questions). `read_file` returns long files in pages,
continued with `offset` and `limit` (in lines). `glob` and `grep` respect `.gitignore`. The
model can ask for several calls in one reply (OpenCode Go through native
function calling, the others through consecutive `<tool_call>` blocks). dani
runs them in order, returns all the results together, and continues the turn.
The `claude` CLI is started without its own tools or your MCP servers, so these
are the only tools Claude sees.

Which tools run without asking depends on the current permission mode:

| Mode | `read_file` | `write_file` / `edit_file` | `bash` |
| --- | --- | --- | --- |
| `auto` | auto | auto | auto |
| `manual` | auto | ask | ask |
| `acceptEdits` | auto | auto | ask |
| `plan` | auto | blocked | blocked |

`glob`, `grep`, `search_web`, `fetch_web` and `load_skill` are read-only and
run in every
mode. `search_web` calls the Exa API when `EXA_API_KEY` is set and falls back to
Exa's anonymous hosted endpoint otherwise.

When a call needs approval, a "Permission required" panel appears; press
`y`/`Enter` to approve or `n`/`Esc` to deny. The Claude panel lists the options
instead: pick one with `Up`/`Down` and `Enter`, or press `1` or `2`. Denials are returned to the model so
it can adjust. There is no limit on tool rounds; interrupt a turn to stop it.

> [!caution]
> `auto` mode runs arbitrary shell commands and writes files without asking.
> Only use it where that is safe.

## Questions

With `ask_user` the model can stop and ask 1 to 4 questions, each with a few
options, one or several answers, and a free-text choice. It works in every mode.
The question looks and behaves like the one in the current provider's own CLI:

| Provider | Style | Several answers | Free text | `Esc` |
| --- | --- | --- | --- | --- |
| Claude | "Ask" sheet with tabs and a Submit review | `Space` | type on the last row | declines and ends the turn |
| OpenCode Go | panel with tabs and a Confirm review | `Enter` | `Enter` on the last row | dismisses and ends the turn |
| Antigravity | numbered "Question 1/2" list | `Space` | `Enter` on "Write-in..." | skips that question |

`Ctrl+O` still switches provider while a question is open. The question changes
style and keeps the answers given so far.

## Agents and tasks

The model can hand work to agents that run in the background while you keep
chatting. It works the same with every provider. Just ask:

```text
Fix these four bugs. Use a coder, and have a reviewer check each fix.
```

When a task needs research or a plan before coding, ask for a `planner` first: it reads
the relevant code, checks current docs and alternatives, and returns a concrete
implementation plan a `coder` can follow. For example, "use a planner to plan the
migration, then a coder to implement it and a reviewer to check it".

Each task passes through its agents in order. Coders, reviewers, general
workers, planners and cyber agents run in parallel per provider: up to ten
coders, ten reviewers, ten general workers, five planners and five cyber agents
on OpenCode Go; three coders and three reviewers on Antigravity; and one of
each on Claude. On providers other than OpenCode Go, general workers, planners
and cyber agents run one task at a time. The coder can start on the second bug
while a reviewer checks the first. Any other agents run one task at a time and
take the next as soon as they hand one over. A rejected task goes back to the
coder ahead of new work; after two rounds it is marked "needs you". When a task
ends, the main agent is told and lets you know.

| Agent | Work | Tools | Own branch |
| --- | --- | --- | --- |
| `general` | research and other work in the current folder | all | no |
| `planner` | plans how to implement a task by researching the repo, docs and alternatives | no `write_file` or `edit_file` | no |
| `coder` | writes code | all | yes |
| `reviewer` | reviews the previous step | no `write_file` or `edit_file` | uses the coder's |
| `cyber` | audits the security of the app, its dependencies, network and system | cyber tools | uses the coder's, if any |
| `cyber-source` | audits source code offline, the `source-audit` scenario | cyber tools without web access and worker management; repository read-only, writes only under `.dani/cyber/` | uses the coder's, if any |
| `cyber-worker` | tests one assigned shard of a cyber engagement and records evidence | cyber tools without `validate_finding` and worker management | uses the coder's, if any |
| `cyber-triager` | tries to refute candidate findings before they are validated | read-only and offline: no `bash`, `write_file`, `edit_file` or web tools; includes `triage_save` | uses the coder's, if any |
| `cyber-validator` | replays findings' PoCs and negative controls to validate them | no `bash`, `write_file` or `edit_file`; includes `validate_finding` | uses the coder's, if any |

To run a white-box source audit, put `scenario = "source-audit"` in the engagement template (it implies `mode = "source"`), import it with `dani cyber import` and use the `cyber-source` agent. Its commands run only in a container with no network and need `[approval] allow` rules. A `cyber-validator` step after it reviews findings that cannot be reproduced by a script.

Before replay, candidates are triaged: the cyber lead starts a `cyber-triager` with `triage_findings` (with `diff_base` when only a diff is under review), which records `refuted`, `needs-validation` or `cannot-determine` with a reason. Nothing is deleted: refuted candidates are listed in the report, verdict history is kept in `triage.jsonl`, and `dani cyber requeue <id> --reason <why>` sends a refuted, undetermined or off-scope candidate to validation anyway. Two optional passes, off by default, are `cyber_dual_run` and `cyber_second_look` under `[layers]` (or `DANI_CYBER_DUAL_RUN=1` and `DANI_CYBER_SECOND_LOOK=1`); they count against the review cap and the eight-worker limit.

To test a running app, put `scenario = "deployed-app"` in the engagement template (it implies `mode = "blackbox"`; `greybox` also works), list the hosts, ports and optional `target_urls` in `[scope]`, import it and use the `cyber` agent. The `deployed-app` skill covers endpoint discovery, fingerprinting, port and database exposure checks, per-endpoint coverage, PoC scripts and validation with a negative control. Probes go through the scope gate and rate governor; `max_host_time` limits the time spent on each host.

A `cyber` lead can split an engagement into up to eight parallel `cyber-worker`
tasks, one per non-overlapping shard (vulnerability class and endpoint group).
Workers count against the cyber limits above, run each command in their own
sandbox container and share the engagement ledger, where they claim coverage
cells before testing them. Each has a time budget (10 minutes by default, at most
an hour) and a network request budget (100 by default). The lead frees its slot
while it waits, is resumed with their reports, marks duplicate findings and
validates the rest. Workers cannot start agents, and they stop when their lead
ends.

Any agent can run on any model of any provider, whichever the main chat uses.
Name it when you ask, as in "have DeepSeek on OpenCode write it and Opus review
it". `Ctrl+O` still switches only the main chat. Agents without a model of their
own start on the one the main chat uses.

- By default the harness gives each coding task its own git worktree under
  `~/dev/worktrees/<project>/` on a conventional branch such as `fix/login`
  (`type/slug`, from the task title's first word), and agents commit with
  Conventional Commits (`type(scope): summary`) without pushing, merging or
  switching branches. They start from the last commit, so uncommitted edits are
  not included. A project's `AGENTS.md` overrides these defaults. dani never
  merges them by default: use `git merge`, then `git worktree remove` when you
  are done. `/settings` can enable automatic squash merge after the reviewer
  approves and worktree cleanup once the PR is merged; merged PRs are checked
  when the task ends and periodically while dani is open. The task runner reads
  `[tasks]` from `config.toml` and reloads it when the file changes; if it
  cannot, it keeps the last good values and says so in `runner.log`.
  Outside a git repository, agents work directly in the folder.
- Agents follow the permission mode of the main chat unless their definition
  sets `permission:`. Their approvals show up in the usual prompt, with the
  agent's name, once you stop typing. Leaving out the two file tools does not
  stop `planner` or `reviewer` from changing files through `bash`.
- Agents can ask you questions the same way. The task shows "needs answer" and
  goes on once you reply; if you decline, the agent carries on without it. A
  waiting agent still counts as working.
- Ask for finished tasks to be deleted to clear them from the panel. Their
  branches stay, and so does a worktree with uncommitted changes; a clean one is
  removed. A task that another has yet to build on is kept.
- Up to 54 agents work at once: on OpenCode Go ten coders, ten reviewers, ten
  general workers, five planners and five cyber agents; on Antigravity three
  coders, three reviewers and one of each other role; and on Claude one of each
  role. Any other agents work on one task at a time. Unfinished tasks keep
  running after you quit.

### Sessions

Every run of `dani` is a new session with its own chat and task list. Sessions
that had a prompt, command or task are saved in
`~/.config/dani/sessions/<folder>/<title>-<id>.json` (`XDG_CONFIG_HOME` is
respected). Images are not saved.

`/sessions` lists those of every project. Opening one restores its chat, tasks
and model, and moves dani to its folder. A session can be open in only one dani
at a time.

`dani sessions`, or `dani agents`, watches all of them full screen: `Up` / `Down`
or `k` / `j` select, `Enter` opens, `Left` toggles a sidebar, `Ctrl+D` twice
deletes and `q` quits. To work in a folder of either name, pass `./sessions`.
Open, current and busy sessions cannot be deleted; git branches and worktrees
are kept.

### Task panel

The panel on the right lists every task. It appears with the first task when the
terminal has 110 columns or more; a narrower one shows counts at the bottom.

| Key | Action |
| --- | --- |
| `Ctrl+T` or `/agents` | show the panel, move to it, hide it |
| `Up` / `Down` or `k` / `j`, `Enter` | pick a task and open it |
| `Up` / `Down` or `Shift+K` / `Shift+J` | scroll an open task; the letters only while the message is empty |
| `Esc` | back to the list, then back to the chat |
| `Tab` | switch between the agents of an open task |
| `Ctrl+X` | stop the task |
| `R` | restart the selected step; in the list, the step the task failed or stopped at |
| `S` | stop the running step and keep its work; in the list, stop the task |

With a task open, what you type goes to its agent. The mouse works too: click a
task, `‹ All tasks` or `×`.

`R` and `S` work only while the panel has the keys and, in an open task, while
the message is empty. Nothing happens until you press `Enter`; `Esc` cancels,
and typing on instead cancels and keeps both letters. A restart keeps the
earlier steps, their reports, the branch and the worktree, which is rebuilt
from the branch if it is gone. `Left` and `Right` choose the model for it,
including Claude, which a task never falls back to on its own.

#### Runner log

The task runner of each session records requests and their results, state
changes, retries, model fallbacks and provider errors in
`~/.local/state/dani/sessions/<id>/runner.log` (under `XDG_STATE_HOME` when it
is set). At 1 MiB it moves to `runner.log.1`, replacing the one before. It never
holds prompts, messages, reports, tool arguments or answers, and credentials
are redacted. An idle runner from another build of dani is replaced when dani
connects to it; a busy one is kept until its tasks finish.

### Your own agents

Put a Markdown file in `~/.config/dani/agents/` or, for one project, in
`.dani/agents/`. The file name is the agent's name, and a name in use replaces
that agent. Every setting is optional:

```markdown
---
description: reviews with a second opinion from another model
provider: opencode-go
model: deepseek-v4.1-flash
effort: high
tools: read_file, grep, glob
worktree: false
review: true
---

Look for concurrency bugs first.
```

`provider` and `model` only set the default, which a request can override.
`worktree: true` gives it a branch, and `review: true` lets it send tasks back.
`profile: cyber` (or `cyber-*`) turns on the cyber profile: sandboxed `bash`, the
scope gate, approval rules and cyber tools; a new cyber agent without `tools:`
gets the cyber toolset matching its profile. `sandbox:` overrides `[sandbox]
runtime` for that agent (`auto`, `podman`, `docker` or `host`), and
`permission:` sets its permission mode (`auto`, `manual`, `acceptEdits` or
`plan`), mapped to each provider and taking precedence over the main chat's
mode; `acceptEdits` maps to `ask` on OpenCode Go and Antigravity. Omitted
settings inherit from the agent being replaced. Project-local `.dani/agents/`
files are repository content: they may only set `permission: plan` and cannot
set `sandbox: host` (use a user agent or config for those).

## Provider modes

| Provider | Modes |
| --- | --- |
| Claude | `auto`, `manual`, `acceptEdits`, `plan` |
| OpenCode Go | `build`, `ask`, `plan` |
| Antigravity | `agent`, `ask`, `plan` |

Claude starts in `auto` (matching `permissions.defaultMode` in `settings.json`)
and cycles `auto` → `manual` → `acceptEdits` → `plan`. The mode indicator mirrors
Claude Code: `⏵⏵` for `auto`/`acceptEdits`, `⏸` for `manual`/`plan`, with the
same amber, gray, violet and teal colours.

## Status bar

The Claude status bar follows `~/.claude/statusline-command.sh`: path in bright
cyan, model in bright yellow, effort in bright magenta, context in bright green,
and the 5h/7d rate limits in bright blue. Context and rate-limit values fill in
after a Claude response; other providers show the segments they can measure.

The path currently defaults to `~/`; `dani .` will use the current directory
later.

The OpenCode Go footer mirrors the OpenCode TUI: context tokens and their share
of the model's window next to the session's cost, e.g. `1.2K (12%) · $0.0031`.
OpenCode Go runs on a subscription, so it reports `cost: 0` and the equivalent
list price in `opencode.list_cost`; dani shows that price so the figure still
tracks usage. Both reset with `/clear`.

## Config

The selected provider and model are saved to:

```text
~/.config/dani/config.toml
```

Example:

```toml
provider = "claude"
model = "claude-sonnet-5-6"
theme = "dark"
worktrees = "~/dev/worktrees" # where agents get their git worktrees

[tasks] # edited in /settings
default_general = "claude/claude-opus-5-6" # unset uses the provider default
default_coder = "opencode-go/deepseek-v4.1-flash"
auto_squash_merge = false # merge with squash after the reviewer approves
auto_clean_worktree = false # remove the worktree once the PR is merged

[sandbox] # cyber commands run in a container
runtime = "auto" # auto (Podman, then Docker), podman, docker or host
image = "localhost/dani-cyber:latest" # see Cyber helpers for the build command

[egress] # privacy filter before content is sent to a model provider
enabled = true
raw_opt_in = false # explicit reads of excluded files: true sends raw after a warning
max_file_bytes = 32768
max_call_bytes = 131072
extra_exclude = ["private/", "*.secret"] # extra path prefixes, suffixes or globs

[layers] # independent layer switches, per-hour review cap and model fallback
pattern_rules = true # advisory security rule notes on edits
llm_diff_review = true # reviewer steps and LLM diff review payloads
commit_review = true # commit review and secret feedback on edits/commits
push_review = true # push review and secret feedback on `git push`
cyber_reviews = true # reviews of cyber-profile work
cyber_workers = true # background agent steps with a cyber profile
cyber_dual_run = false # second independent pass per cyber worker shard
cyber_second_look = false # one more worker for classes not yet found
deterministic_only = false # force deterministic-only mode
max_reviews_per_hour = 20 # reviews per rolling hour; <= 0 disables review layers
fallback_model = "opencode-go/deepseek-v4.1-flash" # or "none" to disable fallback
```

Themes for Claude: `auto`, `dark`, `light`, `dark-colorblind`,
`light-colorblind`, `dark-ansi` and `light-ansi`, chosen with `/theme`.

## Privacy egress filter

Before source or target content is sent to a model provider (main chat, sub-agents, review passes), `src/egress.rs` filters it. Files that hold secrets by convention are left out of review payloads and grep results: `.env*`, `.npmrc`, `.netrc`, `.pgpass`, `credentials*`, private keys, SSH keys, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, encrypted/opaque content (age, PGP, Ansible Vault, git-crypt) and binary/non-text files. Generated, vendored and lock files are left out of review payloads too. Template names (`.j2`, `.erb`, `.tmpl`, `.tpl`) are classified by the file they stand for, so `.env.j2` and `env.j2` are excluded.

Excluded files are reported by count and name only (`[egress filter] excluded N file(s) from model egress: ...`), never by content. Content that is sent is redacted with the secret scanner (T19) and capped at `max_file_bytes` per file and `max_call_bytes` per call, with an explicit `[truncated N bytes]` marker. Local engagement files (findings, evidence, audit outputs, usage log) stay raw; only model egress is filtered.

When the operator explicitly requests a file's content with `read_file`, it is never silently dropped: the tool result carries a warning and detected secrets are redacted. Setting `raw_opt_in = true` (or `DANI_EGRESS_RAW_OPT_IN=1`) sends the raw content after a warning instead.

Settings come from `[egress]` in `~/.config/dani/config.toml`, then the environment: `DANI_EGRESS=0|1`, `DANI_EGRESS_RAW_OPT_IN=0|1`, `DANI_EGRESS_MAX_FILE_BYTES`, `DANI_EGRESS_MAX_CALL_BYTES` (invalid or non-positive values are ignored). The trusted engagement directory may hold an `egress.toml` (host-owned; it may loosen defaults). Project-local `.dani/cyber/egress.toml` is untrusted repository content: it can only tighten filters and budgets and add `extra_exclude` patterns, never disable filtering or opt in to raw content.

## Layer switches, review caps and deterministic-only mode

Each review layer has an independent switch in `[layers]` and an environment override:

| Config key | Environment override | What it controls |
| --- | --- | --- |
| `pattern_rules` | `DANI_DISABLE_PATTERN_RULES=1` | Advisory security rule notes on files the model edits (T18) |
| `llm_diff_review` | `DANI_DISABLE_LLM_DIFF_REVIEW=1` | Reviewer steps and LLM diff review payloads |
| `commit_review` | `DANI_DISABLE_COMMIT_REVIEW=1` | Commit review and secret feedback on edits/commits (T19) |
| `push_review` | `DANI_DISABLE_PUSH_REVIEW=1` | Push review and secret feedback on `git push` |
| `cyber_reviews` | `DANI_DISABLE_CYBER_REVIEWS=1` | Reviews of cyber-profile work |
| `cyber_workers` | `DANI_DISABLE_CYBER_WORKERS=1` | Background agent steps with a cyber profile |
| `cyber_dual_run` | `DANI_CYBER_DUAL_RUN=1` | Second independent pass per cyber worker shard (off by default) |
| `cyber_second_look` | `DANI_CYBER_SECOND_LOOK=1` | One more worker for vulnerability classes not yet found (off by default) |
| `deterministic_only` | `DANI_DETERMINISTIC_ONLY=1` | Force deterministic-only mode |
| `max_reviews_per_hour` | `DANI_MAX_REVIEWS_PER_HOUR=<n>` | Reviews per rolling hour (default `20`) |
| `fallback_model` | `DANI_FALLBACK_MODEL=<provider>/<id>` | Fallback model for failed reviewer/worker steps, or `none` |

`DANI_DISABLE_LLM_REVIEWS=1` turns off the diff, commit, push and cyber review layers together. The existing T15 global kill switch (`dani cyber stop` / `<state>/STOP`) stops every layer as well.

Review caps count reviews, not tokens or cost. A non-numeric value is ignored (the default applies); `0` or less disables the review layers. A review past the cap is skipped cleanly without a message and without affecting normal work; the task continues and ends normally. Reviewer and worker failure can optionally retry on the configured `fallback_model` (or the built-in chain when unset), logging the reason; fallback only changes the model of the same step and never widens scope, approvals or permissions.

**Deterministic-only mode** applies when no model credentials are configured, every LLM layer is off, or `deterministic_only` is set. It skips every LLM-dependent layer (diff/commit/push review, cyber reviews and cyber workers) while deterministic pattern rules and T19 secret feedback keep running (unless their own switch says otherwise). The deterministic features keep running without a model or network: offline security rules (`dani cyber scan`, `security_scan`), the secret scanner (`dani cyber secrets`, `secret_scan`), git baseline checks (T17) and reports. The user is told once, clearly, that LLM diff/commit reviews and cyber workers are skipped; deterministic features never fail or silently disappear.

## Security guardrails for coding agents

Opt-in, advisory checks for ordinary (non-cyber) chats and task agents. Nothing is blocked, no file is edited and no history is rewritten. Opt in with a `[guardrails]` table in `~/.config/dani/config.toml`, a `.dani/guardrails.toml` in the project, `--guardrails`, `/guard on` or `DANI_GUARDRAILS=1`.

```toml
# In .dani/guardrails.toml the keys are top level, without the table header.
[guardrails]
enabled = true              # default once the table or file exists
pattern_warnings = true     # default on: rule and secret notes after write_file/edit_file
commit_secret_scan = true   # default on: secrets in what git commit/push sends (file, line, kind only)
diff_review = false         # default off: model review of the changes at the end of a turn
push_review = false         # default off: the same review after a commit or push
model = "opencode-go/glm-5.3"  # default: the chat's model
max_reviews_per_hour = 20   # never above [layers]; 0 disables model reviews
max_tool_calls = 30         # per review
max_diff_bytes = 131072
max_review_secs = 300       # per model tried
exclude_paths = ["vendor/", ".snap"]  # path prefixes or suffixes
```

Later sources win: user config, project file, `DANI_GUARDRAILS`, then the session switch (`--guardrails`, `--no-guardrails`, `/guard on|off`). The project file is read on every use, so edits apply without a restart. It is part of the repository, so a repository you open can turn model reviews on or the guardrails off; the environment variable and the session switch override it. The `[layers]` switches and the `STOP` kill switch apply too. `/guard` shows what is on and why, and every warning names its check and source.

The review covers what changed since the chat's first file change or shell command, or since the branch point of a task worktree. In a shared checkout it can include another agent's concurrent edits. A recall pass seeded with rule and secret hits is followed by a refutation pass, both read-only, inside the repository and filtered by `[egress]`. Without credentials only the deterministic hits are shown, and a failed or capped review is covered by a later one. Run it on demand with `/review [base]` or `dani security-review [--project <dir>] [--base <rev>]`. Model usage goes to `~/.local/state/dani/cyber/guardrails-usage.jsonl`, never into the project.

## Usage accounting and cost

`src/accounting.rs` appends a local-only usage log beside the T15 audit log at `.dani/cyber/<engagement-id>/runs/usage.jsonl` (or `.dani/cyber/runs/usage.jsonl`). Each entry records the provider/model, prompt/completion/cached tokens when the provider reports them, tool calls, fallback reasons and an estimated USD cost from the bundled model-price table (`catalog::pricing` for OpenCode Go, bundled prices for Claude and Antigravity, and a generic fallback price for unknown models). The log is owner-only, never truncated, and never uploaded; there is no telemetry. Summarize it with:

```bash
dani cyber usage [--project <dir>] [--json]
```

## Security rules

`dani cyber scan [paths] [--project <dir>] [--severity <level>] [--json]`, and
the `security_scan` tool, run deterministic rules with no model and no network:
injection and web sinks, crypto and TLS misuse, secrets, server, container and
infrastructure configuration, and GitHub Actions workflows. Every hit is a
`suspected` candidate to verify. In cyber chats, files the model writes or edits
also get advisory notes.

Preference rules (TLS 1.3, larger keys, post-quantum algorithms) are
informational. Set their severity, or turn them off, in your config:

```toml
[rules]
policy_severity = "low" # info (default), low, medium, high, critical or off
```

A project can add rules, never disable or downgrade built-in ones, in
`.dani/cyber/rules.toml`. The file is untrusted repository content.

```toml
guidance = "Money moves through src/pay/."

[[rule]]
id = "no-raw-query"
substring = "raw_query(" # or pattern = '<Rust regex>'
severity = "high"
explanation = "raw_query skips tenant filtering."
remediation = "Use query()." # optional
include = ["src/**/*.rs"] # optional globs
exclude = ["**/tests/**"] # optional globs
```

## Cyber engagement scope

Cyber profiles enforce authorized scope at the tool and network layer. The
authoritative scope lives in host-owned state outside the project and outside
every sandbox mount:

```text
$XDG_STATE_HOME/dani/cyber/engagements/<project-id>/engagement.toml
# default: ~/.local/state/dani/cyber/engagements/<project-id>/engagement.toml
```

The project id is derived from the canonical project path (for example
`myapp-0123456789abcdef`). Project-local `.dani/cyber/engagement.toml` or
`.dani/cyber/<id>/engagement.toml` files are only explicit import templates:
they are never loaded automatically and carry no authority until imported.
`dani cyber import [--project <dir>] [--template <file>]` validates a template
and copies it host-side into the trusted state directory with private
permissions; `dani cyber show [--project <dir>]` prints the trusted path and
mode. Re-import after editing a template. Without a trusted engagement, cyber
runs closed (fail closed); an invalid trusted file is an error.

The template format:

```toml
id = "acme-web"         # optional
name = "ACME web app"   # optional
mode = "blackbox"       # source, blackbox or greybox

[scope]
allowed_hosts = ["app.example.com", "*.example.com", "203.0.113.10", "10.0.0.0/8", "2001:db8::/32"]
allowed_domains = ["example.com"]          # apex and any subdomain
excluded_hosts = ["staging.example.com", "*.internal.example.com", "10.0.0.5", "10.9.0.0/16"]
ports = [80, 443, "8000-8100"]             # default: [80, 443]
paths = ["/api/*", "/login"]               # empty = any path
methods = ["GET", "POST"]                  # empty = any method
max_rate = 5.0                             # requests/sec per host
max_concurrency = 4                        # requests per host
max_time = "1h30m"                         # seconds or s/m/h/d duration
max_host_time = "30m"                      # per host, from its first request
target_urls = ["https://app.example.com/"] # in-scope starting points
```

- `source` mode has no network scope at all: `[scope]` fields are rejected and
  `bash` runs with `--network=none`; `fetch_web` and `search_web` are blocked.
- Project-local `.dani/cyber/` is writable working state only: findings,
  coverage, notes, evidence, PoCs and run logs (`findings.jsonl`,
  `coverage.jsonl`, `notes.md`, `evidence/`, `pocs/`, `runs/`). It has no scope
  semantics and is safe for the sandbox to write; T5's engagement state lives
  there, while scope control stays host-side.
- The trusted scope is loaded once per chat into an in-memory `Scope` and
  pinned for the chat's lifetime: every network check, egress-gate decision and
  sandbox network policy uses that immutable copy. Editing files mid-chat does
  not widen the active guard; start a new chat or `/clear` after re-importing
  to pick up a new trusted file.
- `blackbox` and `greybox` require at least one allowed host or domain. Every
  exclusion wins over allows, for hostnames and for resolved IPs.
- Host rules accept exact names, `*.suffix` wildcards (subdomains only),
  IP literals and IPv4/IPv6 CIDRs. Matching is case-insensitive, ignores one
  trailing dot, canonicalizes IPv4-mapped IPv6 and rejects bare wildcards,
  ports in host entries and non-ASCII names (use punycode).
- Paths are canonicalized before matching (percent-decoding up to 4 layers,
  dot-segment resolution, duplicate-slash collapsing); `*` matches any
  characters including `/`. Query strings and fragments are ignored.
- `fetch_web` and `search_web` are checked per target and every redirect hop
  is re-validated. DNS is resolved once, every address must pass, and the
  validated addresses are pinned for the connection (no rebinding).
- Trusted engagements are keyed by the canonical project path, so each git
  worktree has its own project id and fails closed until a template is
  imported for that worktree path (`dani cyber import --project <worktree>`).
- IP policy: unspecified, multicast, broadcast, NAT64, 6to4, Teredo and other
  reserved targets are always denied. Loopback, private, link-local, CGNAT,
  unique-local and benchmarking ranges are denied unless an IP or CIDR rule in
  `allowed_hosts` covers them. Cloud metadata IPs (`169.254.169.254`,
  `fd00:ec2::254`, `100.100.100.200`) are denied unless that exact IP literal
  is listed in `allowed_hosts`.
- The sandbox never mounts the trusted scope directory; mounting a project
  folder that overlaps the trusted state directory is refused. The workspace
  (`/workspace`) and `/engagement` remain writable for code and working data
  because control files live outside both mounts, so a sandboxed command
  cannot change scope regardless of renames or symlinks inside `.dani/cyber`.
  Existing project-local `engagement.toml` templates are also mounted
  read-only over both views as extra protection.
- `write_file` and `edit_file` refuse to modify trusted state files or
  project-local engagement templates, resolving symlink aliases. Cyber
  `bash` in host mode is refused while a trusted engagement is loaded; host
  mode is only the T1 fallback for closed chats and has no container isolation.
- Targeted `bash` inside the sandbox still runs with `--network=none`; the
  only way out is the scope-enforcing egress proxy, exposed inside the
  container over a read-only mounted Unix socket and pointed to by the proxy
  environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` on
  `127.0.0.1:3128`). Forwarded proxy connections carry exactly one checked
  request (with validated `Content-Length` or chunked body framing;
  `Expect: 100-continue` is answered with `100 Continue` and stripped before
  forwarding); pipelined bytes are never relayed. Tools that ignore the proxy
  variables cannot connect anywhere.
- **Cyber skills:** built-in Markdown playbooks in `assets/cyber/skills/`
  cover vulnerability classes, stacks, tool syntax, scenario playbooks,
  negative controls, CVSS and report templates, and are embedded in the
  binary. `load_skill` loads one by name or searches by tags/keywords; cyber
  prompts include a compact index of the library. Project skills in
  `<project>/.dani/skills/*.md` and user skills in
  `~/.config/dani/skills/*.md` replace built-ins of the same name, inheriting
  omitted fields (built-in, then user, then project).

CLI flags override the config for that run. The picker writes the new selection
back to the config.

## Cyber helpers

The `cyber/` crate builds small helpers that ship in the sandbox image. Build the image from the dani source folder:

```bash
podman build -t localhost/dani-cyber:latest -f assets/cyber/Containerfile .
```

| Binary | Does |
| --- | --- |
| `dani-cyber-http <url>` | Headers, TLS certificate and technology hints |
| `dani-cyber-discover <url>` | Same-origin crawl, robots, sitemap, OpenAPI, scripts and source maps |
| `dani-cyber-ports <host> --ports 22,80` | TCP reachability and passive banners |
| `dani-cyber-db <host> --port 6379` | Unauthenticated posture of Redis, PostgreSQL, MySQL, MongoDB or Memcached |
| `dani-cyber-load <url> --confirm-load` | Bounded load and rate-limit check (at most 50 requests per second, 10 parallel, 60 seconds) |
| `dani-cyber-poc <file.json>` | Run or replay request-based PoCs and capture evidence |
| `dani-cyber-cvss <vector>` | CVSS 3.0, 3.1 and 4.0 scores |
| `dani-cyber-report --format sarif` | Export the findings ledger to Markdown or SARIF 2.1.0 |

Every helper takes `--json`. Exit codes are 0 for success, 1 for a failed check or operation and 2 for a refusal. On the host, network helpers need a trusted blackbox or greybox engagement and obey its scope, budgets and kill switch. In the sandbox they only use the egress gate.

A PoC file lists requests with expectations, for example `{"requests":[{"url":"http://127.0.0.1:8080/admin","expect":{"status":200}}]}`.

## Layout

| Path | Purpose |
| --- | --- |
| `AGENTS.md` | Project guide and conventions, loaded into every chat and agent; overrides the harness defaults |
| `src/main.rs` | Terminal lifecycle, event loop and CLI flags |
| `src/app.rs` | App state, key handling, commands, provider/mode switching |
| `src/conversation.rs` | One chat with a model: history, streaming, tool rounds |
| `src/agents.rs` | Built-in agents and the ones from Markdown files |
| `src/sandbox.rs` | Container runtime detection and sandboxed command execution for cyber profiles |
| `src/scope.rs` | Engagement scope file parsing and host, CIDR, port, path and method matching |
| `src/netguard.rs` | Network gate: URL and DNS-pinned checks, redirect re-validation, IP policy and egress proxy |
| `src/skills.rs` | Cyber skill library: embedded `assets/cyber/skills/**` playbooks, `load_skill`, prompt hints and overrides |
| `src/tasks.rs` | Task board: steps, scheduling, reviews and notices |
| `src/tasks/restart.rs` | Restarting and stopping one step of a task |
| `src/runlog.rs` | The task runner's redacted event log, `runner.log` |
| `src/workspace.rs` | Git branch and worktree of each coding task |
| `src/sidebar.rs` | Task panel: list and detail views |
| `src/sessions.rs` | Session files: saving, listing, deleting |
| `src/session_picker.rs` | The current session and the `/sessions` popup |
| `src/viewer.rs` | The `dani sessions` screen |
| `src/process.rs` | Child processes that stop with everything they started |
| `src/herdr.rs` | Herdr pane state and release reporting |
| `src/ui.rs` | Provider-specific chat views, pickers and command palette |
| `src/llm.rs` | Streaming clients for OpenCode Go, Claude and Antigravity |
| `src/claude_view.rs` | Claude Code-style transcript, spinner and approval sheet |
| `src/question.rs` | Questions from the model: answers and per-provider keys |
| `src/question_view.rs` | Questions drawn in each provider's style |
| `src/tools.rs` | Local bash/read/write tools and permission-mode gating |
| `src/theme.rs` | Claude, OpenCode and Antigravity colour themes |
| `src/input.rs` | Raw key and bracketed-paste parser |
| `src/selection.rs` | Mouse text selection and copying to the clipboard |
| `src/images.rs` | Image attachment loader, clipboard reader, and base64 encoder |
| `src/logo.rs` | Half-block renderer for the pixel logo |
| `src/catalog.rs` | Providers and model catalog |
| `src/auth.rs` | Existing on-disk auth detection |
| `src/config.rs` | Config load/save |
| `assets/logo.png` | Original logo |
| `assets/logo-pixel.png` | Pixel version used in the README |
| `assets/logo.pixels` | 64x64 palette-indexed pixels for the TUI |
| `assets/logo.palette` | 64-colour RGB palette |
