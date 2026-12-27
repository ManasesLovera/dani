# AGENTS.md

Instructions for agents working in this repository. dani loads this file into
the system prompt of the main chat and every sub-agent. Project conventions
here override the harness defaults where they differ.

## Project

**dani** is a terminal coding-agent harness written in Rust. It talks to three
AI providers — OpenCode Go, Claude, and Antigravity — and offers each one a
native-feeling chat view, background sub-agents, and a tool set
(`bash`, `read_file`, `write_file`, `edit_file`, `glob`, `grep`, `search_web`,
`fetch_web`, `ask_user`, `spawn_agent`, `create_tasks`).

### Technologies

- Rust (edition 2024), crate `dani` (library and binary) and workspace member `dani-cyber`
- `ratatui` + `crossterm` for the TUI and raw terminal input
- `clap` for CLI flags
- `serde` / `serde_json` / `toml` for provider payloads and config
- `reqwest` (blocking, rustls) for provider HTTP calls
- `ignore`, `regex`, `html2md`, `ratatui-markdown`, `unicode-width`, `jiff`

## Commands

```bash
cargo build          # build
cargo test           # run all tests (tests live beside the code in #[cfg(test)] modules)
cargo run -- <dir>   # run the TUI in <dir>
cargo run -- --list-models
cargo run -- security-review [--project <dir>] [--base <rev>] # advisory model review of a diff
cargo run -- cyber import [--project <dir>] [--template <file>]  # install trusted engagement scope
cargo run -- cyber show [--project <dir>]                        # show trusted engagement path and mode
cargo run -- cyber scan [paths] [--severity <level>] [--json]    # offline security rules
cargo run -- cyber requeue <id> --reason <why> [--project <dir>]  # send a triaged candidate to validation
cargo run -- cyber secrets [paths] [--changes|--push|--history [range]] [--include-tests] [--json]  # offline secret scan
```

**Coder sub-agents only:** run cargo commands with `CARGO_BUILD_JOBS=2` (for
example `CARGO_BUILD_JOBS=2 cargo test`) to keep memory use low. Parallel builds
have driven the user's 16 GiB machine into memory pressure, and systemd-oomd
killed the terminal running dani.

Cyber engagement scope is trusted host state at
`$XDG_STATE_HOME/dani/cyber/engagements/<project-id>/engagement.toml` (default
`~/.local/state/dani/cyber/...`), keyed by the canonical project path and
installed only through `dani cyber import`. Project-local `.dani/cyber/` is
writable working data (findings, coverage, evidence; T5) or an explicit import
template, never authoritative.

Do not reformat unrelated files; keep diffs minimal.

## Folder structure

| Path | Purpose |
| --- | --- |
| `src/main.rs` | terminal lifecycle, event loop, CLI flags, terminal capability setup |
| `src/lib.rs` | the `dani` library: module list shared by the binary and `cyber/` |
| `cyber/` | `dani-cyber` crate: the `dani-cyber-*` sandbox helpers; all their network access goes through `cyber/src/net.rs` |
| `src/app.rs` | `App` state, `handle_key` key handling, commands, provider/mode switching |
| `src/conversation.rs` | one chat with a model: history, streaming, tool rounds, system prompt |
| `src/agents.rs` | built-in agents (`general`, `planner`, `coder`, `reviewer`, `cyber`, `cyber-source`, `cyber-worker`, `cyber-triager`, `cyber-validator`) and `.dani/agents/*.md` files |
| `src/baseline.rs` | read-only git snapshots, diffs, commit ranges, reviewed-SHA ledger and file classification |
| `src/sandbox.rs` | container runtime detection (Podman then Docker) and sandboxed commands for cyber profiles |
| `src/scope.rs` | engagement scope parsing (`engagement.toml`) and host, CIDR, port, path and method matching |
| `src/finding.rs` | evidence-bound finding schema and `evidence/`/`pocs/` file checks |
| `src/triage.rs` | candidate triage: refutation verdicts, anchoring, operator requeue and the replay gate |
| `src/validate.rs` | `validate_finding`: sandboxed PoC and negative-control replay |
| `src/rules.rs` | deterministic security rules (`assets/cyber/rules/`), project additions in `.dani/cyber/rules.toml`, `security_scan` tool |
| `src/secrets.rs` | secret scanner (`assets/cyber/secrets.toml`, additions in `.dani/cyber/secrets.toml`), redaction, `secret_scan` tool |
| `src/guardrails.rs` | opt-in advisory guardrails for coding chats: edit warnings, diff review and commit/push secret notes (T23) |
| `src/netguard.rs` | network gate: URL and DNS-pinned checks, redirect re-validation, IP policy and egress proxy |
| `src/skills.rs` | cyber skill library: embedded `assets/cyber/skills/**` playbooks, `load_skill`, prompt hints and user/project overrides |
| `src/suppression.rs` | inline suppression annotations, `suppressions.jsonl` registry and accepted-risk state (T22) |
| `src/guidance.rs` | additive project/user guidance loading, symlink/escape refusal, cap and untrusted framing (T22) |
| `src/tasks.rs` | background task board: steps, scheduling, reviews, notices |
| `src/tasks/workers.rs` | parallel cyber workers: shards, budgets, parking and resuming the lead |
| `src/tasks/restart.rs` | restarting and stopping one step of a task |
| `src/runlog.rs` | the task runner's redacted event log, `runner.log` |
| `src/workspace.rs` | git worktree and branch per coding task |
| `src/sidebar.rs` | task panel: list and detail views |
| `src/sessions.rs` | session files: saving, listing, deleting |
| `src/session_picker.rs` | the current session and the `/sessions` popup |
| `src/viewer.rs` | the `dani sessions` screen |
| `src/process.rs` | child processes that stop with their parent |
| `src/herdr.rs` | Herdr pane state reporting when dani runs inside Herdr |
| `src/ui.rs` | shared chat layout, `draw_transcript`, pickers, command palette |
| `src/claude_view.rs` | Claude Code-style transcript, spinner and approval sheet |
| `src/llm.rs` | streaming clients for OpenCode Go, Claude and Antigravity |
| `src/question.rs`, `src/question_view.rs` | model-asked questions and their per-provider rendering |
| `src/tools.rs` | tool schemas, parsing, execution, permission-mode gating |
| `src/theme.rs` | Claude, OpenCode and Antigravity colour themes |
| `src/input.rs` | raw key / mouse / bracketed-paste parser |
| `src/selection.rs` | mouse text selection and clipboard copy |
| `src/images.rs` | image attachments, clipboard reader, base64 |
| `src/catalog.rs` | providers and model catalog |
| `src/auth.rs`, `src/config.rs` | auth detection and config load/save |
| `src/markdown.rs` | markdown rendering and link regions |

## Conventions

- **All three providers share the same behaviour.** Provider-specific layout
  lives in `ui.rs` (`draw_claude_chat`, `draw_opencode_chat`,
  `draw_antigravity_chat`, `*_picker`) and `claude_view.rs`; shared features go
  through `App` state and `draw_transcript` so every provider gets them.
- **Keybindings** are handled in `App::handle_key` (`src/app.rs`) and in the
  per-popup handlers (`handle_slash_key`, `handle_picker_key`, ...). Raw bytes
  are parsed into `KeyEvent`s in `src/input.rs`. Ctrl+Enter only arrives
  distinctly because `main.rs` enables the kitty keyboard protocol; Alt+G
  (ESC + `g`) and clicking the Jump to bottom pill need no extended keys.
- **Tests**: `cargo test`. Add tests in the `#[cfg(test)]` module next to the
  code you change. `cargo build` must stay clean.
- Prefer minimal, idiomatic changes; match the style of the surrounding code.
- Don't mention internal message `[tags]` unless asked.

### Language

- **The user may talk to the main chat in English or Spanish.** Spanish input
  is addressed to the main chat only; the main chat may answer the user in the
  language they used. This is the only layer allowed to use the user's
  language.
- **Every prompt or instruction sent to a sub-agent must be written in
  English**, even when the user's message was in Spanish. This applies to
  `planner`, `coder`, `reviewer`, `general`, `cyber`, `cyber-source`, `cyber-worker`, `cyber-triager`, `cyber-validator`, any task spawned with
  `spawn_agent` or `create_tasks`, and any follow-up sent with
  `message_agent`. Sub-agents understand Spanish input, but they must never be
  addressed in Spanish.
- **Everything underneath happens in English**: sub-agent reports, task
  titles, branch names, commit messages, PR titles and bodies, code comments,
  docs and notices that sub-agents produce. Sub-agents always write all of
  their output in English.

### Git workflow

This workflow is specific to dani and is not the harness default.

For all tasks in this repository, the coder opens a pull request when the work
is ready, then spawns a review agent. The review agent loops with a coder on
all review findings until they are resolved, and the pull request is
squash-merged into the default branch (`main`) when ready.

- **PR body formatting**: never hard-wrap paragraphs or bullet text in GitHub
  PR bodies. Write each paragraph and each bullet on a single line, and use
  newlines only where Markdown structure requires them (blank lines between
  blocks, headings, list items, tables, code blocks, fenced code). Hard-wrapped
  lines look bad in the rendered PR body.
