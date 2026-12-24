# AGENTS.md

Instructions for agents working in this repository. dani loads this file into
the system prompt of the main chat and every sub-agent.

## Project

**dani** is a terminal coding-agent harness written in Rust. It talks to three
AI providers — OpenCode Go, Claude, and Antigravity — and offers each one a
native-feeling chat view, background sub-agents, and a tool set
(`bash`, `read_file`, `write_file`, `edit_file`, `glob`, `grep`, `search_web`,
`fetch_web`, `ask_user`, `spawn_agent`, `create_tasks`).

### Technologies

- Rust (edition 2024), binary crate `dani`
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
```

Do not reformat unrelated files; keep diffs minimal.

## Folder structure

| Path | Purpose |
| --- | --- |
| `src/main.rs` | terminal lifecycle, event loop, CLI flags, terminal capability setup |
| `src/app.rs` | `App` state, `handle_key` key handling, commands, provider/mode switching |
| `src/conversation.rs` | one chat with a model: history, streaming, tool rounds, system prompt |
| `src/agents.rs` | built-in agents (`general`, `coder`, `reviewer`) and `.dani/agents/*.md` files |
| `src/tasks.rs` | background task board: steps, scheduling, reviews, notices |
| `src/workspace.rs` | git worktree and branch per coding task |
| `src/sidebar.rs` | task panel: list and detail views |
| `src/process.rs` | child processes that stop with their parent |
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
  distinctly because `main.rs` enables the kitty keyboard protocol.
- **Tests**: `cargo test`. Add tests in the `#[cfg(test)]` module next to the
  code you change. `cargo build` must stay clean.
- Prefer minimal, idiomatic changes; match the style of the surrounding code.
- Don't mention internal message `[tags]` unless asked.

## Git workflow

- Every coding task runs in its **own git worktree** created from the last
  commit, so the user's checkout and uncommitted edits are untouched. Worktrees
  live under `~/dev/worktrees/<project>/<branch>`.
- **Branch names are conventional**: `type/slug` where `type` is a Conventional
  Commits type (`feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `style`,
  `chore`, `ci`) and `slug` is a short lowercase description, e.g.
  `feat/jump-to-bottom` or `fix/login-timeout`. The first word of the task title
  selects the type (e.g. "Fix ..." → `fix/...`, "Add ..." → `feat/...`).
- **Commits follow Conventional Commits**: `type(scope): summary` — e.g.
  `feat(tui): add jump to bottom`, `fix(tasks): retry failed review`. Use the
  imperative mood, lowercase summary, no trailing period; body optional.
- Commits must be made **on the task's own branch** in its worktree. Never push,
  merge, rebase onto, or switch branches; dani never merges for you — the user
  reviews and merges.
