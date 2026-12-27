//! Restarting and stopping one step of a task, keeping the work before it.

use super::*;

/// A model a restart can use, and why the step failed on it before.
pub struct RestartChoice {
    pub model: &'static ModelInfo,
    pub failed: Option<String>,
}

/// A model given as `provider/id`, or any name `set_task_model` accepts.
fn parse_model(query: &str, main: ProviderId) -> Result<&'static ModelInfo, String> {
    query
        .split_once('/')
        .and_then(|(provider, id)| catalog::find_model(ProviderId::from_slug(provider)?, id))
        .map_or_else(|| catalog::resolve(query, main), Ok)
}

impl Board {
    /// The step a restart of task `id` would run from; with none named, the
    /// one it is at.
    pub fn restart_target(&self, id: usize, step: Option<usize>) -> Result<usize, String> {
        let task = self.task(id).ok_or_else(|| format!("there is no task {id}"))?;
        let at = step.unwrap_or(task.current);
        if at >= task.steps.len() {
            return Err(format!("task {id} has no step {}", at + 1));
        }
        if matches!(task.state, State::Running | State::Queued) {
            return Err(format!("task {id} is running or queued; stop it first with S"));
        }
        if self.cleanup_in_progress(id)
            || self.pending_merge.iter().chain(&self.pending_check).any(|(task, _)| *task == id)
            || self.auto_jobs.iter().any(|job| matches!(job, AutoJob::Merge { task, .. } if *task == id))
        {
            return Err(format!("task {id} has a merge or cleanup in progress; try again in a moment"));
        }
        if task.worker.is_some() {
            return Err(format!("task {id} is a cyber worker; its lead manages it"));
        }
        if at > task.current {
            return Err(format!("task {id} has not reached step {} yet", at + 1));
        }
        if task.state == State::Done && step.is_none() {
            return Err(format!("task {id} is done; open it and select the step to run again"));
        }
        Ok(at)
    }

    /// The signed-in models a restart of this step could use.
    pub fn restart_models(
        &self,
        id: usize,
        step: usize,
        main: Option<&Conversation>,
    ) -> Vec<RestartChoice> {
        let Some(step) = self.task(id).and_then(|task| task.steps.get(step)) else {
            return Vec::new();
        };
        let current = step
            .current_model()
            .and_then(|(provider, model)| catalog::find_model(provider, model));
        let main = main.and_then(|main| catalog::find_model(main.provider, main.model));
        let defaults = [ProviderId::Claude, ProviderId::OpencodeGo, ProviderId::Antigravity]
            .into_iter()
            .filter_map(catalog::agent_default_model);
        let fallbacks =
            FALLBACK_MODELS.iter().filter_map(|(provider, id)| catalog::find_model(*provider, id));
        let mut choices: Vec<RestartChoice> = Vec::new();
        for model in [current, step.origin, main].into_iter().flatten().chain(defaults).chain(fallbacks)
        {
            let same = |other: &ModelInfo| other.provider == model.provider && other.id == model.id;
            if !(self.ready)(model.provider) || choices.iter().any(|choice| same(choice.model)) {
                continue;
            }
            let failed = step
                .failed
                .iter()
                .find(|failed| failed.provider == model.provider && failed.model == model.id)
                .map(|failed| failed.reason.clone());
            choices.push(RestartChoice { model, failed });
        }
        choices
    }

    /// Runs an ended task again from `step`. Earlier steps, their reports, the
    /// branch and the pull request stay.
    pub fn restart(
        &mut self,
        id: usize,
        step: Option<usize>,
        model: Option<&str>,
        main: &Conversation,
    ) -> Result<String, String> {
        // Check everything first, so a refusal changes nothing.
        let at = self.restart_target(id, step)?;
        let index = self.index(id).ok_or_else(|| format!("there is no task {id}"))?;
        let model = model.map(|query| parse_model(query, main.provider)).transpose()?;
        let task = &self.tasks[index];
        match model {
            Some(model) if !(self.ready)(model.provider) => {
                return Err(format!(
                    "{} needs {}, and the user is not signed in to it",
                    model.id,
                    model.provider.label()
                ));
            }
            Some(_) => {}
            None => self.check_ready(task.steps[at].model())?,
        }
        if main.mode() == "plan" && task.steps[at..].iter().any(|step| step.def.worktree) {
            return Err("plan mode does not allow changes; switch mode first".to_string());
        }
        if let Some(space) = &task.workspace
            && (!space.root.exists() || !space.cwd.exists())
        {
            if !workspace::available(&main.cwd) {
                return Err(format!(
                    "its worktree in {} is gone and {} is not a git repository to rebuild it",
                    space.root.display(),
                    main.path
                ));
            }
            if !self.auto_merged.contains(&id) {
                workspace::check_restorable(&main.cwd, space)?;
            }
        }

        self.pending_merge.retain(|(task, _)| *task != id);
        self.pending_check.retain(|(task, _)| *task != id);
        let task = &mut self.tasks[index];
        let interrupted =
            at == task.current && matches!(task.state, State::Failed | State::Stopped);
        let target = &mut task.steps[at];
        if let Some(model) = model {
            target.worker = worker_with_model(&target.worker, model);
            target.def.model = Some(model);
            if let Some(chat) = &mut target.chat {
                if let Some(role) = &mut chat.agent {
                    role.name = target.worker.clone();
                }
                chat.switch_model(model);
            }
        }
        let unusable = target.last_error.as_ref().is_some_and(|error| error.fresh);
        if unusable {
            target.chat = None;
        } else if let Some(chat) = &mut target.chat
            && chat.failure.is_some()
        {
            chat.discard_failed_reply();
        }
        target.failed.clear();
        target.retries = 0;
        target.retry_at = None;
        target.slot_provider = None;
        target.last_error = None;
        for step in &mut task.steps[at..] {
            step.report = None;
            step.review = None;
        }
        task.current = at;
        task.state = State::Queued;
        task.phase = Phase::Idle;
        task.note.clear();
        task.rounds = 0;
        task.asked_verdict = false;
        task.urgent = true;
        task.ended = None;
        task.review_approved = false;
        task.awaiting_workers = false;
        task.outbox = (interrupted && task.seen()).then(|| {
            format!(
                "{}\n\nYour last run of this step ended early. Check what is already done, then \
                 finish the step.",
                task.briefing()
            )
        });

        let step = &task.steps[at];
        let mut text = format!(
            "Restarting task {id} at step {} ({}) on {}",
            at + 1,
            step.worker,
            step.model().map_or("the main chat's model", |model| model.id)
        );
        if let Some(space) = &task.workspace {
            text.push_str(&format!(", branch {}", space.branch));
        }
        text.push('.');
        if let Some(other) = self.waits_for(&self.tasks[index]) {
            text.push_str(&format!(" It starts once task {other} is done."));
        }
        self.log_changes();
        Ok(text)
    }

    /// Stops task `id` if it is still at `step`, keeping its work.
    pub fn stop_step(&mut self, id: usize, step: usize) -> Result<String, String> {
        let task = self.task(id).ok_or_else(|| format!("there is no task {id}"))?;
        if task.current != step {
            return Err(format!(
                "task {id} has moved on to step {} ({}); nothing was stopped",
                task.current + 1,
                task.step().worker
            ));
        }
        let done = self.stop(id);
        self.log_changes();
        done
    }
}
