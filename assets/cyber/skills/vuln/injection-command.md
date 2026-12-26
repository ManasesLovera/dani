---
name: injection-command
description: OS command, argument, code-eval and unsafe deserialization injection
category: vuln
tags: injection, command-injection, rce, code-eval, deserialization, argument-injection, owasp-a03
triggers: command injection, os command, rce, exec, system, eval, deserialization, shell, argument injection
---

# Command, code and deserialization injection

Goal: prove untrusted input reaches an interpreter or process launcher as code or flags.

Checklist:
- Source: `Command::new` with shell (`sh -c`, `shell=True`, `exec`, `child_process.exec`), string concatenation into argv, `eval`/`Function`, template engines, `pickle`/`yaml.load`/`node-serialize`/Java `ObjectInputStream`, unsafe `innerHTML`-like sinks outside JS.
- Argument injection: even without a shell, input starting with `-` can reach flags (`--output`, `--config`, `-o`); check allowlists and `--` separators.
- Black box: send metacharacters (`;`, `|`, `&&`, `$()`, backticks, newlines, quotes) and observe errors, timing or a file written in a temp path on the target you own.
- Blind checks: short `sleep` or a unique marker printed in the response; use only on authorised targets and keep delays minimal.
- Deserialization: identify format and gadget surface; in source, confirm attacker-controlled data reaches the deserializer. Avoid public exploit chains in production; prove with a local copy or a harmless type/marker.
- Never deploy reverse shells, miners or file exfiltration; prove RCE with a benign command such as `id` or a temp marker file and clean it up.

Evidence:
- Positive: controlled output or repeatable timing from the injected command, with the exact payload and input field.
- Negative control: the same literal string quoted or sent as a non-executed value does not run, and a non-injected input shows normal behaviour.
- Store raw request/response or command output; record where the marker would be executed (container/host/user) and privileges.

Common false positives:
- Reflected payload evaluated only in your own browser; that is XSS, not server RCE.
- A timing spike from load or retries; repeat the control before claiming.
- `eval` of data that is not attacker-controlled; show the full taint path.

Severity: remote code execution on the server is critical; limited argument injection (e.g. reading a file) is high. State required authentication and whether code runs in a sandbox.
