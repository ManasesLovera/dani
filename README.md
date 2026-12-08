<p align="center">
  <img src="assets/logo-pixel.png" alt="dani pixel baby logo" width="320">
</p>

# dani

A Rust coding-agent harness for OpenCode Go, Claude and Antigravity.

## Status

Provider and model selection work. The startup splash renders a pixel version of
the logo, the header shows the active provider/model, and `/model` opens a picker.
Inference, tools, memory and MCP are the next steps.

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
cargo run -- --provider claude --model claude-sonnet-4-6
```

Press any key to leave the splash. Type to test the input, and press `Esc` or
`Ctrl-C` to quit.

## Controls

| Key | Action |
| --- | --- |
| Any key on splash | Enter the chat shell |
| `Enter` | Send the current input |
| `/model` | Open the provider/model picker |
| `/model provider/model` | Select directly, for example `/model claude/claude-sonnet-4-6` |
| `/provider id` | Select a provider's default model |
| `/help` | Show commands |
| `/quit` | Quit |
| `Esc` / `Ctrl-C` | Quit |

## Config

The selected provider and model are saved to:

```text
~/.config/dani/config.toml
```

Example:

```toml
provider = "claude"
model = "claude-sonnet-4-6"
```

CLI flags override the config for that run. The picker writes the new selection
back to the config.

## Layout

| Path | Purpose |
| --- | --- |
| `src/main.rs` | Terminal lifecycle, event loop and CLI flags |
| `src/app.rs` | App state, key handling, commands and picker |
| `src/ui.rs` | Splash, chat and model-picker rendering |
| `src/logo.rs` | Half-block renderer for the pixel logo |
| `src/catalog.rs` | Providers and model catalog |
| `src/auth.rs` | Existing on-disk auth detection |
| `src/config.rs` | Config load/save |
| `assets/logo.png` | Original logo |
| `assets/logo-pixel.png` | Pixel version used in the README |
| `assets/logo.pixels` | 64x64 palette-indexed pixels for the TUI |
| `assets/logo.palette` | 64-colour RGB palette |
