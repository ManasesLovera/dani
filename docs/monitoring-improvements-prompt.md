# Prompt: monitoring, logging and step control in dani

Improve dani so that failures in spawning, modifying and restarting agents are
visible, logged and recoverable, and add restart and stop keys to the task view.
Read `AGENTS.md` first.

## Observed problems

From an ironpipe session on 2026-12-27:

- Two `edit_task` calls to restart a failed review step were never answered.
  The history showed only `Not run.`, and the model claimed it had restarted
  the task.
- The likely cause, inferred because nothing logged it, is an old task runner
  that could not parse the request. `src/runner.rs` replies `bad request` with
  `id: 0`, so `poll_runner` in `src/app.rs` never matches it to
  `remote_pending`.
- Every `runner.log` was empty.
- A review step failed after three models ran out of credits or quota, while
  Claude was still usable but is excluded from `FALLBACK_MODELS` by design.
- A `git worktree` failure put the whole `Updating files: N%` progress stream
  into the error text and left a locked, partial worktree.

## Errors and recovery

- Reply to a bad request with its real id, and clear `remote_pending` on any
  error.
- Compare protocol and build versions when connecting to a runner. Restart an
  idle old runner; for a busy one, refuse unsupported calls with a clear error.
- Time out unanswered runner calls, and say why a call did not run.
- Always give `spawn_agent`, `create_tasks`, `edit_task`, `set_task_model`,
  `message_agent`, `stop_task` and restarts an explicit success or error result.
- Strip progress output from git errors, and clean up or report a partial
  worktree.

## Logging and monitoring

- Write timestamped entries to `runner.log` for every board request and its
  result, state change, retry, model fallback, provider error, parse failure,
  and runner start and stop. Include the task id, step, agent and model.
- Never log credentials, tokens or prompt contents. Redact provider errors and
  limit the log size with rotation.
- Show the last error of a failed step in the task view.

## Restart and stop keys in the task view

The task view is the panel opened with `Ctrl+T`.

- `R` restarts the selected step. In an open task, `Tab` selects the step. For
  example, when the planner or general step and the coder are done and the
  reviewer failed, `R` on the reviewer reruns only from there.
- Keep the earlier steps, their reports, the branch and the worktree. Rebuild a
  missing worktree from the task branch, or explain why that is impossible.
- `S` stops the running step and keeps its work.
- In the task list, where no step is selected, `R` restarts from the failed or
  stopped step and `S` stops the task.
- The keys work only while the task view has focus. In an open task they apply
  only while the message box is empty, so typing is not captured.
- Show a confirmation or error message after each key press, and list the keys
  in the panel and in `README.md`.

## Acceptance criteria

- A test shows that an unparseable request produces a visible error and leaves
  no pending call.
- A test covers connecting to a runner with a different protocol version.
- Tests cover `R` and `S` in the list and in an open task, with an empty and a
  non-empty message, and without task view focus.
- A test shows that restarting a failed reviewer does not rerun earlier steps.
- A failed restart can be diagnosed from `runner.log` alone.
