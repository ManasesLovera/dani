<p align="center">
  <img src="assets/logo-pixel.png" alt="dani pixel baby logo" width="320">
</p>

# dani

A Rust coding-agent harness for OpenCode Go, Claude and Antigravity.

## Status

Early TUI shell. The startup splash renders a pixel version of the logo. Model
providers, tools, memory and MCP are the next steps.

## Run

```bash
cargo run
```

Press any key to leave the splash. Type to test the input, and press `Esc` or
`Ctrl-C` to quit.

## Controls

| Key | Action |
| --- | --- |
| Any key on splash | Enter the chat shell |
| `Enter` | Send the current input |
| `Backspace` | Delete the last character |
| `Esc` / `Ctrl-C` | Quit |

## Layout

| Path | Purpose |
| --- | --- |
| `src/main.rs` | Terminal lifecycle and event loop |
| `src/app.rs` | App state and key handling |
| `src/ui.rs` | Splash and chat rendering |
| `src/logo.rs` | Half-block renderer for the pixel logo |
| `assets/logo.png` | Original logo |
| `assets/logo-pixel.png` | Pixel version used in the README |
| `assets/logo.pixels` | 64x64 palette-indexed pixels for the TUI |
| `assets/logo.palette` | 24-colour RGB palette |
