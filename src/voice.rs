//! Voice input: records the microphone with `arecord` or `pw-record`, streams
//! it to OpenRouter Realtime (ElevenLabs Scribe, its native protocol) and
//! writes the transcript into the prompt.
//!
//! Protocol: <https://openrouter.ai/docs/guides/overview/multimodal/realtime>
//! and <https://elevenlabs.io/docs/api-reference/speech-to-text/v-1-speech-to-text-realtime>.

use std::io::{self, ErrorKind, Read};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use serde_json::{Value, json};
use tungstenite::client::IntoClientRequest;
use tungstenite::http::{HeaderValue, header::AUTHORIZATION};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{HandshakeError, Message, WebSocket};

use crate::app::{App, Screen};
use crate::input_box::Input;
use crate::{auth, images, llm, process};

/// A pause of this long ends a segment, so an "enter" said after one arrives
/// as a segment of its own.
const URL: &str = "wss://openrouter.ai/api/alpha/realtime?model=elevenlabs/scribe-v3-live\
    &audio_format=pcm_16000&commit_strategy=vad&vad_silence_threshold_secs=0.8";
const SAMPLE_RATE: u32 = 16_000;
/// 100 ms of 16-bit mono audio.
const CHUNK: usize = SAMPLE_RATE as usize / 10 * 2;
/// How long after "enter" the message goes out, unless cancelled.
const SEND_DELAY: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const AUDIO_TIMEOUT: Duration = Duration::from_secs(5);
const PING_EVERY: Duration = Duration::from_secs(5);
const SILENT_SERVER: Duration = Duration::from_secs(20);
/// OpenRouter may answer a commit of under 0.3 s of audio with nothing and hold
/// the audio for the next one, so commits are padded with this much silence.
const MIN_PADDING: usize = SAMPLE_RATE as usize; // 0.5 s
/// Scribe starts transcribing after about this much audio.
const MIN_SESSION: usize = SAMPLE_RATE as usize * 4; // 2 s
/// The longest wait for the answer to a commit.
const COMMIT_TIMEOUT: Duration = Duration::from_secs(3);
/// After stopping, an answer this long ago with none since was the last.
const QUIET: Duration = Duration::from_millis(700);

/// What the recorder writes: raw signed 16-bit little-endian mono to stdout.
const RECORDERS: [(&str, &[&str]); 2] = [
    ("arecord", &["-q", "-t", "raw", "-f", "S16_LE", "-r", "16000", "-c", "1"]),
    ("pw-record", &["--raw", "--format", "s16", "--rate", "16000", "--channels", "1", "-"]),
];

#[derive(Debug, PartialEq)]
enum Event {
    /// The words of the current segment so far; they may still change.
    Partial(String),
    /// The segment is over, which takes a pause.
    Final(String),
    /// A commit was refused or found too little speech; stays in the session.
    Warning,
    Failed(String),
}

type Audio = Result<Vec<u8>, String>;

/// Listening, from the click that starts it, then the wait for the last words.
pub struct Voice {
    recorder: Option<process::Group>,
    stop: Arc<AtomicBool>,
    events: Receiver<Event>,
    dictation: Dictation,
    /// When the message goes out after a spoken "enter".
    send_at: Option<Instant>,
    /// Stopped: only the words still being transcribed are awaited.
    finishing: bool,
}

impl Voice {
    fn start(key: String) -> Result<Self, String> {
        let (recorder, audio) = record()?;
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, events) = channel();
        let stopped = stop.clone();
        thread::spawn(move || run_session(URL, &key, &audio, &tx, &stopped));
        Ok(Self::new(Some(recorder), stop, events))
    }

    fn new(recorder: Option<process::Group>, stop: Arc<AtomicBool>, events: Receiver<Event>) -> Self {
        Self { recorder, stop, events, dictation: Dictation::default(), send_at: None, finishing: false }
    }

    /// True until the mic is clicked off.
    pub fn listening(&self) -> bool {
        !self.finishing
    }

    /// Stops recording at once. The session thread sends what is left and ends;
    /// nothing heard from here on sends the message.
    fn stop(&mut self) {
        self.finishing = true;
        self.send_at = None;
        self.stop.store(true, Ordering::Relaxed);
        if let Some(mut recorder) = self.recorder.take() {
            recorder.kill();
            let _ = recorder.wait();
        }
    }

    /// Listening with no microphone or server behind it.
    #[cfg(test)]
    pub fn idle() -> Self {
        Self::new(None, Arc::default(), channel().1)
    }

    /// Seconds left before a spoken "enter" sends, rounded up.
    pub fn sending_in(&self) -> Option<u64> {
        let left = self.send_at?.saturating_duration_since(Instant::now());
        Some(left.as_millis().div_ceil(1000) as u64)
    }
}

impl Drop for Voice {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts the first recorder that is installed.
fn record() -> Result<(process::Group, Receiver<Audio>), String> {
    for (program, args) in RECORDERS {
        let mut command = Command::new(program);
        command.args(args);
        match capture(command) {
            Ok(started) => return Ok(started),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(format!("{program}: {err}")),
        }
    }
    Err("install arecord (alsa-utils) or pw-record (pipewire)".to_string())
}

/// Runs a recorder and reads its audio on a thread of its own.
fn capture(mut command: Command) -> io::Result<(process::Group, Receiver<Audio>)> {
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut recorder = process::spawn(&mut command)?;
    let stdout = recorder.stdout.take();
    let stderr = recorder.stderr.take();
    let (tx, rx) = channel();
    thread::spawn(move || {
        if let Some(mut stdout) = stdout {
            let mut chunk = vec![0; CHUNK];
            let mut filled = 0;
            loop {
                match stdout.read(&mut chunk[filled..]) {
                    Ok(0) => break,
                    Ok(count) => filled += count,
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
                if filled == CHUNK {
                    if tx.send(Ok(chunk.clone())).is_err() {
                        return;
                    }
                    filled = 0;
                }
            }
            // The end of the last word, in whole samples.
            if filled > 1 {
                let _ = tx.send(Ok(chunk[..filled & !1].to_vec()));
            }
        }
        let mut why = String::new();
        if let Some(stderr) = stderr {
            let _ = stderr.take(512).read_to_string(&mut why);
        }
        let why = why.lines().next().unwrap_or("the recorder stopped");
        let _ = tx.send(Err(format!("microphone: {why}")));
    });
    Ok((recorder, rx))
}

fn run_session(
    url: &str,
    key: &str,
    audio: &Receiver<Audio>,
    events: &Sender<Event>,
    stop: &AtomicBool,
) {
    if let Err(err) = session(url, key, audio, events, stop) {
        // The text can come from the server, so make sure the key is not in it.
        let err = err.replace(key, "***").chars().take(160).collect();
        let _ = events.send(Event::Failed(err));
    }
    llm::wake();
}

type Socket = WebSocket<MaybeTlsStream<TcpStream>>;

fn connect(url: &str, key: &str) -> Result<Socket, String> {
    let failed = |err: &dyn std::fmt::Display| format!("cannot reach OpenRouter: {err}");
    let mut request = url.into_client_request().map_err(|err| failed(&err))?;
    let mut bearer = HeaderValue::from_str(&format!("Bearer {key}"))
        .map_err(|_| "the OpenRouter key has invalid characters".to_string())?;
    bearer.set_sensitive(true);
    request.headers_mut().insert(AUTHORIZATION, bearer);

    let uri = request.uri();
    let host = uri.host().unwrap_or_default();
    let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("ws") { 80 } else { 443 });
    let mut stream = Err(io::Error::from(ErrorKind::AddrNotAvailable));
    for address in (host, port).to_socket_addrs().map_err(|err| failed(&err))? {
        stream = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT);
        if stream.is_ok() {
            break;
        }
    }
    let stream = stream.map_err(|err| failed(&err))?;
    stream.set_read_timeout(Some(CONNECT_TIMEOUT)).map_err(|err| failed(&err))?;
    stream.set_write_timeout(Some(CONNECT_TIMEOUT)).map_err(|err| failed(&err))?;
    // Shares the socket, to shorten its read timeout once TLS owns it.
    let control = stream.try_clone().map_err(|err| failed(&err))?;

    let (socket, _) = tungstenite::client_tls(request, stream).map_err(|err| match err {
        HandshakeError::Failure(tungstenite::Error::Http(response)) => {
            refusal(response.status().as_u16())
        }
        HandshakeError::Failure(err) => failed(&err),
        HandshakeError::Interrupted(_) => failed(&"timed out"),
    })?;
    control.set_read_timeout(Some(Duration::from_millis(20))).map_err(|err| failed(&err))?;
    Ok(socket)
}

fn refusal(status: u16) -> String {
    match status {
        401 => "OpenRouter rejected the key (HTTP 401); check /settings".to_string(),
        402 => "not enough OpenRouter credit (HTTP 402)".to_string(),
        403 => "no Realtime alpha access for this key (HTTP 403)".to_string(),
        429 => "OpenRouter rate limit reached (HTTP 429)".to_string(),
        status => format!("OpenRouter refused the connection (HTTP {status})"),
    }
}

fn lost(err: tungstenite::Error) -> String {
    format!("connection lost: {err}")
}

fn send_audio(socket: &mut Socket, audio: &[u8], commit: bool) -> Result<(), String> {
    let message = json!({
        "message_type": "input_audio_chunk",
        "audio_base_64": images::encode_base64(audio),
        "commit": commit,
        "sample_rate": SAMPLE_RATE,
    });
    socket.send(Message::text(message.to_string())).map_err(lost)
}

/// Commits the current segment, with enough silence for it to be transcribed.
fn commit(socket: &mut Socket, sent: &mut usize) -> Result<(), String> {
    let silence = vec![0; MIN_SESSION.saturating_sub(*sent).max(MIN_PADDING)];
    *sent += silence.len();
    send_audio(socket, &silence, true)
}

fn session(
    url: &str,
    key: &str,
    audio: &Receiver<Audio>,
    events: &Sender<Event>,
    stop: &AtomicBool,
) -> Result<(), String> {
    let mut socket = connect(url, key)?;
    let (mut heard, mut pinged, mut recorded) = (Instant::now(), Instant::now(), Instant::now());
    let mut sent = 0;
    // The unanswered follow-up commit of an empty segment: when it went, and
    // whether nothing has been said since, so its answer may end the segment.
    let mut retried: Option<(Instant, bool)> = None;
    // Set once stopped: when the last commit went, and its latest answer.
    let mut stopped: Option<(Instant, Option<Instant>)> = None;
    let forward = |event| {
        let open = events.send(event).is_ok();
        llm::wake();
        open
    };

    loop {
        if let Some((since, answered)) = stopped {
            if since.elapsed() > COMMIT_TIMEOUT || answered.is_some_and(|at| at.elapsed() > QUIET) {
                break;
            }
        } else if stop.load(Ordering::Relaxed) {
            // The recorder is gone; send what it had written.
            while let Ok(Ok(chunk)) = audio.recv_timeout(Duration::from_secs(1)) {
                sent += chunk.len();
                send_audio(&mut socket, &chunk, false)?;
            }
            commit(&mut socket, &mut sent)?;
            stopped = Some((Instant::now(), None));
        } else {
            for chunk in audio.try_iter() {
                match chunk {
                    Ok(chunk) => {
                        recorded = Instant::now();
                        sent += chunk.len();
                        send_audio(&mut socket, &chunk, false)?;
                    }
                    // Stopping kills the recorder, which is no failure.
                    Err(_) if stop.load(Ordering::Relaxed) => {}
                    Err(why) => return Err(why),
                }
            }
            if recorded.elapsed() > AUDIO_TIMEOUT {
                return Err("no audio from the microphone".to_string());
            }
            if pinged.elapsed() > PING_EVERY {
                pinged = Instant::now();
                socket.send(Message::Ping(Default::default())).map_err(lost)?;
            }
        }
        if let Some((at, quiet)) = retried
            && at.elapsed() > COMMIT_TIMEOUT
        {
            retried = None;
            if quiet && !forward(Event::Final(String::new())) {
                break;
            }
        }
        match socket.read() {
            Ok(message) => {
                heard = Instant::now();
                match message {
                    Message::Text(text) => {
                        let Some(mut event) = parse(&text)? else { continue };
                        match &event {
                            Event::Partial(said) if !said.trim().is_empty() => {
                                if let Some((_, quiet)) = &mut retried {
                                    *quiet = false;
                                }
                            }
                            Event::Final(said) => {
                                let empty = said.trim().is_empty();
                                if let Some((_, answered)) = &mut stopped {
                                    *answered = Some(Instant::now());
                                } else if empty && retried.is_none() {
                                    // A short word may be held back: ask once more.
                                    commit(&mut socket, &mut sent)?;
                                    retried = Some((Instant::now(), true));
                                    continue;
                                }
                                // An empty answer must not end newer speech.
                                if retried.take().is_some_and(|(_, quiet)| empty && !quiet) {
                                    continue;
                                }
                            }
                            // The warning is the answer: no need to wait.
                            Event::Warning => match retried.take() {
                                Some((_, true)) => event = Event::Final(String::new()),
                                _ => continue,
                            },
                            _ => {}
                        }
                        if !forward(event) {
                            break;
                        }
                    }
                    // Nothing more is coming, which is fine once stopped.
                    Message::Close(_) if stopped.is_some_and(|(_, at)| at.is_some()) => break,
                    Message::Close(frame) => {
                        let reason = frame.map(|frame| frame.reason.to_string()).unwrap_or_default();
                        return Err(format!("OpenRouter closed the session {reason}"));
                    }
                    _ => {}
                }
            }
            Err(tungstenite::Error::Io(err))
                if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(err) => return Err(lost(err)),
        }
        if heard.elapsed() > SILENT_SERVER {
            return Err("connection lost: OpenRouter stopped answering".to_string());
        }
    }
    let _ = socket.close(None);
    let _ = socket.flush();
    Ok(())
}

/// Reads a server message; unknown ones are skipped.
fn parse(message: &str) -> Result<Option<Event>, String> {
    let value: Value =
        serde_json::from_str(message).map_err(|_| "unreadable reply from OpenRouter".to_string())?;
    // A commit too soon or with too little speech is only a warning.
    if matches!(
        value["message_type"].as_str(),
        Some("commit_throttled" | "insufficient_audio_activity")
    ) {
        return Ok(Some(Event::Warning));
    }
    // Scribe sends `"error": "…"`, OpenRouter `"error": {"message": "…"}`.
    if let Some(error) = value.get("error").filter(|error| !error.is_null()) {
        let text = error.as_str().or_else(|| error.get("message")?.as_str());
        return Err(text.unwrap_or("OpenRouter reported an error").to_string());
    }
    let text = || value["text"].as_str().unwrap_or_default().to_string();
    Ok(match value["message_type"].as_str() {
        Some("partial_transcript") => Some(Event::Partial(text())),
        Some("committed_transcript") => Some(Event::Final(text())),
        _ => None,
    })
}

/// True when a whole segment is the word "enter": said after a pause and
/// followed by one. Inside a sentence it is ordinary text.
fn is_send_command(segment: &str) -> bool {
    let letters = segment.chars().filter(|ch| ch.is_alphanumeric());
    letters.flat_map(char::to_lowercase).eq("enter".chars())
}

/// Where the segment being spoken sits in the prompt.
#[derive(Default)]
struct Dictation {
    shown: Option<(usize, String)>,
    /// Words of this segment the user has since edited, which are now theirs.
    kept: usize,
}

impl Dictation {
    /// Replaces the shown words of the segment with `transcript`.
    fn show(&mut self, input: &mut Input, transcript: &str) {
        if let Some((start, text)) = &self.shown
            && input.as_str().get(*start..*start + text.len()) != Some(text.as_str())
        {
            self.kept += text.split_whitespace().count();
            self.shown = None;
        }
        let words: Vec<&str> = transcript.split_whitespace().skip(self.kept).collect();
        let range = match &self.shown {
            Some((start, text)) => *start..*start + text.len(),
            None if words.is_empty() => return,
            None => input.cursor()..input.cursor(),
        };
        let mut text = words.join(" ");
        if range.start == 0 {
            // Speech must never turn the prompt into a shell or slash command.
            text = text.trim_start_matches(['!', '/']).to_string();
        }
        if !text.is_empty() {
            let before = input.as_str()[..range.start].chars().next_back();
            if before.is_some_and(|ch| !ch.is_whitespace()) {
                text.insert(0, ' ');
            }
            let after = input.as_str()[range.end..].chars().next();
            if after.is_some_and(|ch| !ch.is_whitespace()) {
                text.push(' ');
            }
        }
        let start = range.start;
        input.replace(range, &text);
        self.shown = (!text.is_empty()).then_some((start, text));
    }

    /// Ends the segment. True when it was the send command, which is removed.
    fn finish(&mut self, input: &mut Input, transcript: &str) -> bool {
        let command = if transcript.trim().is_empty() {
            // Nothing came back for it: what is shown is all there is.
            self.shown.as_ref().is_some_and(|(start, text)| {
                input.as_str().get(*start..*start + text.len()) == Some(text.as_str())
                    && is_send_command(text)
            })
        } else {
            self.show(input, transcript);
            is_send_command(transcript)
        };
        let command = command && self.kept == 0;
        if command {
            self.show(input, "");
        }
        *self = Self::default();
        command
    }
}

impl App {
    /// The mic was clicked.
    pub fn toggle_voice(&mut self) {
        if self.voice.as_ref().is_some_and(Voice::listening) {
            self.stop_voice();
            return;
        }
        // A click while the last words are awaited starts afresh.
        self.voice = None;
        if self.prompt_hidden() {
            return;
        }
        let Some(key) = auth::openrouter_key().filter(|_| self.voice_ready) else {
            self.set_notice("Could not listen: no OpenRouter key; set one in /settings".to_string());
            return;
        };
        match Voice::start(key) {
            Ok(voice) => self.voice = Some(voice),
            Err(err) => self.set_notice(format!("Could not listen: {err}")),
        }
    }

    fn stop_voice(&mut self) {
        self.cancel_voice_send();
        if let Some(voice) = &mut self.voice {
            voice.stop();
        }
    }

    /// True while something other than the prompt takes the screen or the keys.
    fn prompt_hidden(&self) -> bool {
        self.screen != Screen::Chat
            || self.open_question().is_some()
            || self.approval().is_some()
            || self.settings.is_some()
            || self.sessions.is_some()
            || self.theme_picker.is_some()
            || self.picker.is_some()
            || self.commands.is_some()
            || self.compact.is_some()
    }

    /// Calls off a pending send. True if there was one.
    pub fn cancel_voice_send(&mut self) -> bool {
        let pending = self.voice.as_mut().and_then(|voice| voice.send_at.take()).is_some();
        if pending {
            self.set_notice("Send cancelled".to_string());
        }
        pending
    }

    pub fn poll_voice(&mut self) {
        self.poll_voice_at(Instant::now());
    }

    fn poll_voice_at(&mut self, now: Instant) {
        // No mic to see or click, so do not keep recording.
        if self.voice.as_ref().is_some_and(Voice::listening) && self.prompt_hidden() {
            self.stop_voice();
            self.set_notice("Voice input stopped".to_string());
        }
        let Some(mut voice) = self.voice.take() else {
            return;
        };
        loop {
            let event = match voice.events.try_recv() {
                Ok(event) => event,
                // The session is over, and with it the wait for the last words.
                Err(TryRecvError::Disconnected) if voice.finishing => return,
                Err(_) => break,
            };
            match event {
                Event::Partial(text) => {
                    if text.chars().any(char::is_alphanumeric) && voice.send_at.take().is_some() {
                        self.set_notice("Send cancelled".to_string());
                    }
                    voice.dictation.show(&mut self.input, &text);
                }
                Event::Final(text) => {
                    if voice.dictation.finish(&mut self.input, &text) {
                        let draft = !self.input.trim().is_empty() || !self.attachments.is_empty();
                        if voice.listening() && draft {
                            voice.send_at = Some(now + SEND_DELAY);
                            self.set_notice("Sending… speak, type or Esc to cancel".to_string());
                        }
                    } else if text.chars().any(char::is_alphanumeric) {
                        voice.send_at = None;
                    }
                }
                Event::Warning => {}
                Event::Failed(err) => {
                    self.set_notice(format!("Could not transcribe: {err}"));
                    // Dropping `voice` stops the recorder.
                    return;
                }
            }
            self.slash_selected = 0;
        }
        let send = voice.send_at.is_some_and(|at| now >= at);
        if send {
            voice.send_at = None;
        }
        self.voice = Some(voice);
        if send {
            // In the task list Enter opens a task; the prompt is what was meant.
            if self.displayed().is_none() {
                self.sidebar.focused = false;
            }
            self.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;
    use crate::question::Prompt;

    /// An app that listens to a channel instead of a microphone and server.
    fn listening(typed: &str) -> (App, Sender<Event>) {
        let mut app = App::new();
        app.screen = Screen::Chat;
        app.input = typed.into();
        let (tx, rx) = channel();
        app.voice = Some(Voice::new(None, Arc::default(), rx));
        (app, tx)
    }

    fn hear(app: &mut App, tx: &Sender<Event>, event: Event, now: Instant) {
        tx.send(event).unwrap();
        app.poll_voice_at(now);
    }

    fn partial(text: &str) -> Event {
        Event::Partial(text.to_string())
    }

    fn done(text: &str) -> Event {
        Event::Final(text.to_string())
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn pending(app: &App) -> bool {
        app.voice.as_ref().is_some_and(|voice| voice.send_at.is_some())
    }

    /// An app with "/help" typed and "enter" just said; sending runs the
    /// command, which adds to the transcript without calling a model.
    fn about_to_send(now: Instant) -> (App, Sender<Event>) {
        let (mut app, tx) = listening("/help");
        hear(&mut app, &tx, done("Enter."), now);
        assert!(pending(&app));
        (app, tx)
    }

    #[test]
    fn only_a_segment_that_is_just_enter_is_the_send_command() {
        for said in ["enter", "Enter.", " ENTER! ", "Enter..."] {
            assert!(is_send_command(said), "{said}");
        }
        for said in ["press enter", "enter the room", "center", "entered", "enter enter", ""] {
            assert!(!is_send_command(said), "{said}");
        }
    }

    #[test]
    fn speech_appears_live_after_what_was_typed() {
        let (mut app, tx) = listening("fix");
        let now = Instant::now();
        hear(&mut app, &tx, partial("the"), now);
        assert_eq!(app.input, "fix the");
        hear(&mut app, &tx, partial("the tests"), now);
        assert_eq!(app.input, "fix the tests");
        hear(&mut app, &tx, done("The tests."), now);
        hear(&mut app, &tx, partial("Then"), now);
        assert_eq!(app.input, "fix The tests. Then");
        assert_eq!(app.input.cursor(), app.input.len());
    }

    #[test]
    fn enter_in_a_sentence_is_text() {
        let (mut app, tx) = listening("");
        hear(&mut app, &tx, done("Press enter to continue."), Instant::now());
        assert_eq!(app.input, "Press enter to continue.");
        assert!(!pending(&app));
    }

    #[test]
    fn words_the_user_edited_are_not_repeated() {
        let (mut app, tx) = listening("");
        let now = Instant::now();
        hear(&mut app, &tx, partial("hello word"), now);
        app.handle_key(key(KeyCode::Backspace));
        hear(&mut app, &tx, done("hello world again"), now);
        assert_eq!(app.input, "hello wor again");
    }

    #[test]
    fn dictation_cannot_start_a_command() {
        let (mut app, tx) = listening("");
        hear(&mut app, &tx, done("!/rm everything"), Instant::now());
        assert_eq!(app.input, "rm everything");
    }

    #[test]
    fn enter_after_a_pause_sends_after_the_delay_without_the_word() {
        let now = Instant::now();
        let (mut app, tx) = listening("");
        hear(&mut app, &tx, done("/help"), now);
        // Dictation never starts a command, so type it for this test.
        app.input = "/help".into();
        hear(&mut app, &tx, partial("enter"), now);
        hear(&mut app, &tx, done("Enter."), now);
        assert_eq!(app.input, "/help");

        let before = app.messages.len();
        app.poll_voice_at(now + SEND_DELAY - Duration::from_millis(1));
        assert_eq!(app.messages.len(), before);
        app.poll_voice_at(now + SEND_DELAY);
        assert!(app.input.is_empty());
        assert!(app.messages.len() > before);
        assert!(app.voice.is_some(), "still listening");
    }

    #[test]
    fn speech_typing_paste_and_esc_cancel_the_send() {
        let now = Instant::now();
        let cancels: [fn(&mut App, &Sender<Event>, Instant); 5] = [
            |app, tx, now| hear(app, tx, partial("wait"), now),
            |app, tx, now| hear(app, tx, done("wait"), now),
            |app, _, _| app.handle_key(key(KeyCode::Char('x'))),
            |app, _, _| app.handle_paste("x".to_string()),
            |app, _, _| app.handle_key(key(KeyCode::Esc)),
        ];
        for (index, cancel) in cancels.iter().enumerate() {
            let (mut app, tx) = about_to_send(now);
            let before = app.messages.len();
            cancel(&mut app, &tx, now);
            app.poll_voice_at(now + SEND_DELAY * 2);
            assert!(!pending(&app), "{index}");
            assert!(app.input.starts_with("/help"), "{index}: the draft is kept");
            assert_eq!(app.messages.len(), before, "{index}");
        }
    }

    #[test]
    fn the_countdown_and_the_wait_for_words_show_beside_the_mic() {
        let shown = |app: &mut App| {
            let mut terminal =
                ratatui::Terminal::new(ratatui::backend::TestBackend::new(60, 20)).unwrap();
            terminal.draw(|frame| crate::ui::draw(frame, app)).unwrap();
            let (mic, row) = (app.mic_area, app.mic_area.y);
            let buffer = terminal.backend().buffer();
            (app.input_area.right()..mic.right())
                .map(|x| buffer[(x, row)].symbol())
                .collect::<String>()
        };
        let (mut app, tx) = listening("go");
        app.screen = Screen::Chat;
        app.voice_ready = true;
        hear(&mut app, &tx, done("Enter."), Instant::now());
        assert_eq!(shown(&mut app), "⏎2s╭╮ ");
        // Still listening, so the mic stays green rather than looking muted.
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(60, 20)).unwrap();
        terminal.draw(|frame| crate::ui::draw(frame, &mut app)).unwrap();
        let capsule = &terminal.backend().buffer()[(app.mic_area.x + 1, app.mic_area.y)];
        assert!(matches!(capsule.fg, ratatui::style::Color::Rgb(r, g, b) if g > r && g > b));
        app.toggle_voice();
        assert_eq!(shown(&mut app), " ⋯ ╭╮ ");
    }

    #[test]
    fn clicking_the_mic_stops_listening_and_cancels_the_send() {
        let now = Instant::now();
        let (mut app, _tx) = about_to_send(now);
        let before = app.messages.len();
        app.toggle_voice();
        app.poll_voice_at(now + SEND_DELAY);
        assert!(!app.voice.as_ref().is_some_and(Voice::listening));
        assert_eq!((app.input.as_str(), app.messages.len()), ("/help", before));
    }

    #[test]
    fn words_that_arrive_after_stopping_are_kept_and_never_send() {
        let now = Instant::now();
        let (mut app, tx) = listening("");
        hear(&mut app, &tx, partial("fix the"), now);
        app.toggle_voice();
        hear(&mut app, &tx, done("Fix the tests."), now);
        hear(&mut app, &tx, done("Enter."), now);
        assert_eq!(app.input, "Fix the tests.");
        assert!(!pending(&app));
        drop(tx);
        app.poll_voice_at(now + SEND_DELAY);
        assert!(app.voice.is_none());
        assert_eq!(app.input, "Fix the tests.");
    }

    #[test]
    fn a_short_enter_that_comes_back_empty_still_sends() {
        let now = Instant::now();
        let (mut app, tx) = listening("go");
        hear(&mut app, &tx, partial("Enter"), now);
        hear(&mut app, &tx, done(""), now);
        assert_eq!(app.input, "go");
        assert!(pending(&app));

        // Any other words stay as they were shown.
        let (mut app, tx) = listening("");
        hear(&mut app, &tx, partial("yes"), now);
        hear(&mut app, &tx, done(""), now);
        assert_eq!(app.input, "yes");
        assert!(!pending(&app));
    }

    #[test]
    fn enter_with_nothing_to_send_does_nothing() {
        let (mut app, tx) = listening("");
        hear(&mut app, &tx, done("enter"), Instant::now());
        assert!(app.input.is_empty());
        assert!(!pending(&app));
    }

    #[test]
    fn a_prompt_over_the_input_stops_listening_and_is_never_answered() {
        let now = Instant::now();
        let (mut app, _tx) = about_to_send(now);
        app.question = Some(Prompt::new(Vec::new()));
        app.poll_voice_at(now + SEND_DELAY);
        assert!(!app.voice.as_ref().is_some_and(Voice::listening));
        assert!(app.question.is_some());
        assert_eq!(app.input, "/help");
    }

    #[test]
    fn a_failure_shows_a_notice_and_stops_listening() {
        let (mut app, tx) = listening("kept");
        hear(&mut app, &tx, Event::Failed("boom".to_string()), Instant::now());
        assert!(app.voice.is_none());
        assert_eq!(app.active_notice(), Some("Could not transcribe: boom"));
        assert_eq!(app.input, "kept");
    }

    #[test]
    fn server_messages_are_read() {
        let message = r#"{"message_type":"partial_transcript","text":"hi"}"#;
        assert_eq!(parse(message), Ok(Some(partial("hi"))));
        let message = r#"{"message_type":"committed_transcript","text":"hi"}"#;
        assert_eq!(parse(message), Ok(Some(done("hi"))));
        assert_eq!(parse(r#"{"message_type":"session_started"}"#), Ok(None));
        let message = r#"{"message_type":"auth_error","error":"bad"}"#;
        assert_eq!(parse(message), Err("bad".to_string()));
        let message = r#"{"type":"error","error":{"message":"gone"}}"#;
        assert_eq!(parse(message), Err("gone".to_string()));
    }

    fn local_server() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        (listener, url)
    }

    #[test]
    fn a_session_streams_audio_and_returns_transcripts() {
        let (listener, url) = local_server();
        let server = thread::spawn(move || {
            let mut socket = tungstenite::accept(listener.accept().unwrap().0).unwrap();
            let sent: Value = serde_json::from_str(socket.read().unwrap().to_text().unwrap()).unwrap();
            assert_eq!(sent["message_type"], "input_audio_chunk");
            assert_eq!(sent["audio_base_64"], "AQID");
            assert_eq!(sent["sample_rate"], 16000);
            for reply in [
                r#"{"message_type":"committed_transcript","text":"hi"}"#,
                r#"{"message_type":"error","error":"echo sk-secret"}"#,
            ] {
                socket.send(Message::text(reply)).unwrap();
            }
            let _ = socket.read();
        });
        let (audio_tx, audio) = channel();
        audio_tx.send(Ok(vec![1, 2, 3])).unwrap();
        let (tx, events) = channel();
        run_session(&url, "sk-secret", &audio, &tx, &AtomicBool::new(false));
        assert_eq!(events.try_recv().unwrap(), done("hi"));
        assert_eq!(events.try_recv().unwrap(), Event::Failed("echo ***".to_string()));
        server.join().unwrap();
    }

    /// The next audio message: its length in bytes and whether it commits.
    fn received(socket: &mut WebSocket<TcpStream>) -> (usize, bool) {
        loop {
            let message = socket.read().unwrap();
            if let Message::Text(text) = message {
                let sent: Value = serde_json::from_str(&text).unwrap();
                let encoded = sent["audio_base_64"].as_str().unwrap();
                let padding = encoded.bytes().rev().take_while(|&byte| byte == b'=').count();
                return (encoded.len() / 4 * 3 - padding, sent["commit"] == true);
            }
        }
    }

    fn committed(socket: &mut WebSocket<TcpStream>, text: &str) {
        let reply = json!({ "message_type": "committed_transcript", "text": text });
        socket.send(Message::text(reply.to_string())).unwrap();
    }

    #[test]
    fn stopping_sends_the_rest_of_the_audio_and_commits_it() {
        let (listener, url) = local_server();
        let server = thread::spawn(move || {
            let mut socket = tungstenite::accept(listener.accept().unwrap().0).unwrap();
            assert_eq!(received(&mut socket), (CHUNK, false));
            assert_eq!(received(&mut socket), (MIN_SESSION - CHUNK, true));
            committed(&mut socket, "last words");
            let _ = socket.read();
        });
        let (audio_tx, audio) = channel();
        audio_tx.send(Ok(vec![0; CHUNK])).unwrap();
        audio_tx.send(Err("microphone: killed".to_string())).unwrap();
        let (tx, events) = channel();
        run_session(&url, "sk-test", &audio, &tx, &AtomicBool::new(true));
        assert_eq!(events.try_iter().collect::<Vec<_>>(), [done("last words")]);
        server.join().unwrap();
    }

    #[test]
    fn an_empty_segment_is_committed_once_more_with_silence() {
        let (listener, url) = local_server();
        let server = thread::spawn(move || {
            let mut socket = tungstenite::accept(listener.accept().unwrap().0).unwrap();
            received(&mut socket);
            committed(&mut socket, "");
            let (length, commit) = received(&mut socket);
            assert!(commit && length >= MIN_PADDING);
            committed(&mut socket, "Enter.");
            socket.close(None).unwrap();
            while socket.read().is_ok() {}
        });
        let (audio_tx, audio) = channel();
        audio_tx.send(Ok(vec![0; CHUNK])).unwrap();
        let (tx, events) = channel();
        run_session(&url, "sk-test", &audio, &tx, &AtomicBool::new(false));
        assert_eq!(events.try_recv().unwrap(), done("Enter."));
        server.join().unwrap();
    }

    #[test]
    fn an_unanswered_retry_never_repeats_newer_speech() {
        let warnings = [Some("commit_throttled"), Some("insufficient_audio_activity"), None];
        for warning in warnings {
            let (listener, url) = local_server();
            let server = thread::spawn(move || {
                let mut socket = tungstenite::accept(listener.accept().unwrap().0).unwrap();
                received(&mut socket);
                committed(&mut socket, "");
                assert!(received(&mut socket).1);
                let say = |socket: &mut WebSocket<TcpStream>, kind: &str, text: &str| {
                    let reply = json!({ "message_type": kind, "text": text });
                    socket.send(Message::text(reply.to_string())).unwrap();
                };
                if let Some(warning) = warning {
                    let reply = json!({ "message_type": warning, "error": "no" });
                    socket.send(Message::text(reply.to_string())).unwrap();
                }
                say(&mut socket, "partial_transcript", "fix the");
                if warning.is_none() {
                    thread::sleep(COMMIT_TIMEOUT + Duration::from_millis(300));
                }
                say(&mut socket, "partial_transcript", "fix the login");
                committed(&mut socket, "Fix the login tests.");
                socket.close(None).unwrap();
                while socket.read().is_ok() {}
            });
            let (audio_tx, audio) = channel();
            audio_tx.send(Ok(vec![0; CHUNK])).unwrap();
            let (tx, events) = channel();
            run_session(&url, "sk-test", &audio, &tx, &AtomicBool::new(false));
            server.join().unwrap();

            let (mut input, mut dictation, mut ends) = (Input::new(), Dictation::default(), 0);
            for event in events.try_iter() {
                match event {
                    Event::Partial(said) => dictation.show(&mut input, &said),
                    Event::Final(said) => {
                        ends += 1;
                        dictation.finish(&mut input, &said);
                    }
                    _ => {}
                }
            }
            assert_eq!(input, "Fix the login tests.", "{warning:?}");
            // A warning ends the empty segment at once; silence is not waited on.
            assert_eq!(ends, 1 + usize::from(warning.is_some()), "{warning:?}");
        }
    }

    #[test]
    fn a_late_empty_answer_neither_ends_nor_cuts_newer_speech() {
        let (listener, url) = local_server();
        let server = thread::spawn(move || {
            let mut socket = tungstenite::accept(listener.accept().unwrap().0).unwrap();
            received(&mut socket);
            committed(&mut socket, "");
            assert!(received(&mut socket).1);
            let reply = json!({ "message_type": "partial_transcript", "text": "press" });
            socket.send(Message::text(reply.to_string())).unwrap();
            committed(&mut socket, "");
            committed(&mut socket, "press enter");
            socket.close(None).unwrap();
            // Nothing more may be committed.
            while let Ok(message) = socket.read() {
                assert!(!message.is_text(), "{message}");
            }
        });
        let (audio_tx, audio) = channel();
        audio_tx.send(Ok(vec![0; CHUNK])).unwrap();
        let (tx, events) = channel();
        run_session(&url, "sk-test", &audio, &tx, &AtomicBool::new(false));
        server.join().unwrap();
        let got: Vec<Event> = events.try_iter().take(2).collect();
        assert_eq!(got, [partial("press"), done("press enter")]);
    }

    #[test]
    fn a_refused_connection_says_why() {
        let (listener, url) = local_server();
        let server = thread::spawn(move || {
            use std::io::Write;
            let mut stream = listener.accept().unwrap().0;
            let _ = stream.read(&mut [0; 4096]);
            stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let (_audio_tx, audio) = channel();
        let (tx, events) = channel();
        run_session(&url, "sk-test", &audio, &tx, &AtomicBool::new(false));
        assert_eq!(events.try_recv().unwrap(), Event::Failed(refusal(403)));
        server.join().unwrap();
    }

    #[test]
    fn an_unreachable_server_is_reported() {
        let (listener, url) = local_server();
        drop(listener);
        let (_audio_tx, audio) = channel();
        let (tx, events) = channel();
        run_session(&url, "sk-test", &audio, &tx, &AtomicBool::new(false));
        assert!(matches!(events.try_recv(), Ok(Event::Failed(err)) if err.starts_with("cannot reach")));
        run_session(&url, "sk-test", &audio, &tx, &AtomicBool::new(true));
        assert!(matches!(events.try_recv(), Ok(Event::Failed(_))), "the last words are lost");
    }

    #[test]
    fn a_recorder_that_fails_reports_why() {
        let mut command = Command::new("sh");
        command.args(["-c", "echo 'no such device' >&2; exit 1"]);
        let (mut recorder, audio) = capture(command).unwrap();
        let got = audio.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, Err("microphone: no such device".to_string()));
        recorder.wait().unwrap();
    }

    #[test]
    fn dropping_the_voice_ends_the_recorder() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 30 & sleep 30; wait"]);
        let (recorder, audio) = capture(command).unwrap();
        let (_tx, events) = channel();
        drop(Voice::new(Some(recorder), Arc::default(), events));
        // The pipe closes only once every process in the group is gone.
        assert!(audio.recv_timeout(Duration::from_secs(5)).unwrap().is_err());
    }

    #[test]
    fn the_compact_popup_stops_listening_before_dictation_can_start_it() {
        let (mut app, tx) = listening("");
        let now = Instant::now();
        hear(&mut app, &tx, done("hello"), now);
        app.compact = Some(Default::default());
        app.poll_voice_at(now + SEND_DELAY);
        assert!(!app.voice.as_ref().is_some_and(Voice::listening));
        assert!(app.compact.is_some() && app.compacting.is_none());
        app.toggle_voice();
        assert!(app.voice.is_none());
    }
}
