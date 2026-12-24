//! Image attachment loading, clipboard reading, drag-and-drop path parsing,
//! format/dimension inspection, and base64 encoding.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

/// Maximum accepted image size (20 MiB), matching Claude / Antigravity / OpenCode limits.
pub const MAX_IMAGE_BYTES: usize = 20 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ImageAttachment {
    /// 1-based session display id (e.g. `[Image #1]`).
    pub id: usize,
    /// Short display label (filename or `clipboard.png`).
    pub label: String,
    /// Absolute path on disk (original file, or saved temp file for clipboard pastes).
    pub path: PathBuf,
    /// Verified MIME type (`image/png`, `image/jpeg`, `image/gif`, `image/webp`).
    pub mime: String,
    /// Raw image bytes, shared so cloning a message stays cheap.
    pub bytes: Arc<[u8]>,
    /// Pixel dimensions `(width, height)` when parsed from the header.
    pub dimensions: Option<(u32, u32)>,
    /// True when dani created `path` as a temporary file and owns cleaning it up.
    pub temporary: bool,
}

impl ImageAttachment {
    /// Compact pill label shown in the composer and transcript.
    pub fn badge(&self) -> String {
        let mut parts = vec![format!("Image #{}", self.id)];
        if !self.label.is_empty() && !self.label.starts_with("clipboard.") {
            parts.push(self.label.clone());
        }
        if let Some((w, h)) = self.dimensions {
            parts.push(format!("{w}×{h}"));
        }
        parts.push(format_bytes(self.bytes.len()));
        format!("[{}]", parts.join(" · "))
    }

    /// Raw RFC 4648 base64 payload (used by Claude's `stream-json` image blocks).
    pub fn base64_data(&self) -> String {
        encode_base64(&self.bytes)
    }

    /// `data:<mime>;base64,...` URL (used by OpenCode Go / OpenAI vision requests).
    pub fn data_url(&self) -> String {
        format!("data:{};base64,{}", self.mime, encode_base64(&self.bytes))
    }

    /// Removes the backing file when dani created it for a clipboard paste.
    pub fn cleanup(&self) {
        if self.temporary {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub enum ClipboardContent {
    Images(Vec<ImageAttachment>),
    Text(String),
    Empty,
}

/// Loads an image file from disk, validating its size and header magic bytes.
pub fn load_from_path(raw_path: &Path, id: usize) -> Result<ImageAttachment, String> {
    let expanded = expand_tilde(raw_path);
    let abs = fs::canonicalize(&expanded).map_err(|err| {
        format!("cannot open image {}: {err}", expanded.display())
    })?;

    let meta = fs::metadata(&abs)
        .map_err(|err| format!("cannot read metadata for {}: {err}", abs.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a file", abs.display()));
    }
    if meta.len() == 0 {
        return Err(format!("{} is empty", abs.display()));
    }
    if meta.len() as usize > MAX_IMAGE_BYTES {
        return Err(format!(
            "{} is too large ({}; max 20 MB)",
            abs.display(),
            format_bytes(meta.len() as usize)
        ));
    }

    let bytes =
        fs::read(&abs).map_err(|err| format!("cannot read {}: {err}", abs.display()))?;
    let mime = detect_mime(&bytes).ok_or_else(|| {
        format!(
            "{} is not a supported image (PNG, JPEG, GIF, WebP)",
            abs.display()
        )
    })?;

    let label = abs
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("image")
        .to_string();
    let dimensions = parse_dimensions(&bytes, mime);

    Ok(ImageAttachment {
        id,
        label,
        path: abs,
        mime: mime.to_string(),
        bytes: bytes.into(),
        dimensions,
        temporary: false,
    })
}

/// Saves raw clipboard image bytes to a temporary file so CLI providers like
/// `agy` can inspect it on disk as well as inline base64 providers.
pub fn from_clipboard_bytes(bytes: Vec<u8>, id: usize) -> Result<ImageAttachment, String> {
    if bytes.is_empty() {
        return Err("clipboard image is empty".to_string());
    }
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(format!(
            "clipboard image is too large ({}; max 20 MB)",
            format_bytes(bytes.len())
        ));
    }

    let mime = detect_mime(&bytes)
        .ok_or_else(|| "clipboard image format is not supported (need PNG, JPEG, GIF, or WebP)".to_string())?;
    let ext = mime_extension(mime);
    let dir = std::env::temp_dir().join("dani-images");
    fs::create_dir_all(&dir)
        .map_err(|err| format!("could not create temp image directory: {err}"))?;

    let filename = format!("dani-{}-{id}.{ext}", std::process::id());
    let path = dir.join(&filename);
    fs::write(&path, &bytes)
        .map_err(|err| format!("could not write temporary clipboard image: {err}"))?;

    let dimensions = parse_dimensions(&bytes, mime);
    Ok(ImageAttachment {
        id,
        label: format!("clipboard.{ext}"),
        path,
        mime: mime.to_string(),
        bytes: bytes.into(),
        dimensions,
        temporary: true,
    })
}

/// Reads the system clipboard, preferring image payloads (and copied image files
/// via `text/uri-list`) over plain text.
pub fn read_clipboard(next_id: &mut usize) -> Result<ClipboardContent, String> {
    #[cfg(target_os = "macos")]
    {
        read_clipboard_macos(next_id)
    }

    #[cfg(not(target_os = "macos"))]
    {
        read_clipboard_linux(next_id)
    }
}

#[cfg(not(target_os = "macos"))]
fn read_clipboard_linux(next_id: &mut usize) -> Result<ClipboardContent, String> {
    let has_wayland = std::env::var_os("WAYLAND_DISPLAY")
        .is_some_and(|value| !value.is_empty());
    let has_x11 = std::env::var_os("DISPLAY").is_some_and(|value| !value.is_empty());

    let mut tried_backend = false;

    if has_wayland
        && let Some(result) = try_wl_paste(next_id)
    {
        tried_backend = true;
        match result {
            Ok(ClipboardContent::Empty) => {}
            other => return other,
        }
    }

    if has_x11
        && let Some(result) = try_xclip(next_id)
    {
        tried_backend = true;
        match result {
            Ok(ClipboardContent::Empty) => {}
            other => return other,
        }
    }

    // Fallback: try wl-paste or xclip even if env vars were not forwarded cleanly.
    if !tried_backend {
        if let Some(result) = try_wl_paste(next_id) {
            return result;
        }
        if let Some(result) = try_xclip(next_id) {
            return result;
        }
        return Err(
            "no clipboard utility found (install wl-clipboard for Wayland or xclip for X11)"
                .to_string(),
        );
    }

    Ok(ClipboardContent::Empty)
}

#[cfg(not(target_os = "macos"))]
const IMAGE_MIMES: [&str; 4] = ["image/png", "image/jpeg", "image/webp", "image/gif"];

#[cfg(not(target_os = "macos"))]
fn try_wl_paste(next_id: &mut usize) -> Option<Result<ClipboardContent, String>> {
    let types_out = run_helper("wl-paste", &["--list-types"])?;
    if !types_out.status.success() {
        return Some(Ok(ClipboardContent::Empty));
    }

    let types_str = String::from_utf8_lossy(&types_out.stdout);
    let types: Vec<&str> = types_str.lines().map(str::trim).collect();

    for mime in IMAGE_MIMES {
        if types.contains(&mime) {
            let out = run_helper("wl-paste", &["--no-newline", "--type", mime])?;
            if out.status.success() && !out.stdout.is_empty() {
                let id = *next_id;
                return Some(from_clipboard_bytes(out.stdout, id).map(|img| {
                    *next_id += 1;
                    ClipboardContent::Images(vec![img])
                }));
            }
        }
    }

    if types.contains(&"text/uri-list")
        && let Some(out) = run_helper("wl-paste", &["--no-newline", "--type", "text/uri-list"])
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(paths) = parse_pasted_image_paths(&text) {
            return Some(load_many(&paths, next_id).map(ClipboardContent::Images));
        }
    }

    if let Some(out) = run_helper("wl-paste", &["--no-newline"])
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if !text.is_empty() {
            if let Some(paths) = parse_pasted_image_paths(&text) {
                return Some(load_many(&paths, next_id).map(ClipboardContent::Images));
            }
            return Some(Ok(ClipboardContent::Text(text)));
        }
    }

    Some(Ok(ClipboardContent::Empty))
}

#[cfg(not(target_os = "macos"))]
fn try_xclip(next_id: &mut usize) -> Option<Result<ClipboardContent, String>> {
    let targets_out = run_helper("xclip", &["-selection", "clipboard", "-t", "TARGETS", "-o"])?;
    if !targets_out.status.success() {
        return Some(Ok(ClipboardContent::Empty));
    }

    let targets_str = String::from_utf8_lossy(&targets_out.stdout);
    let targets: Vec<&str> = targets_str.lines().map(str::trim).collect();

    for mime in IMAGE_MIMES {
        if targets.contains(&mime) {
            let out = run_helper("xclip", &["-selection", "clipboard", "-t", mime, "-o"])?;
            if out.status.success() && !out.stdout.is_empty() {
                let id = *next_id;
                return Some(from_clipboard_bytes(out.stdout, id).map(|img| {
                    *next_id += 1;
                    ClipboardContent::Images(vec![img])
                }));
            }
        }
    }

    if targets.contains(&"text/uri-list")
        && let Some(out) = run_helper(
            "xclip",
            &["-selection", "clipboard", "-t", "text/uri-list", "-o"],
        )
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(paths) = parse_pasted_image_paths(&text) {
            return Some(load_many(&paths, next_id).map(ClipboardContent::Images));
        }
    }

    if let Some(out) = run_helper("xclip", &["-selection", "clipboard", "-o"])
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if !text.is_empty() {
            if let Some(paths) = parse_pasted_image_paths(&text) {
                return Some(load_many(&paths, next_id).map(ClipboardContent::Images));
            }
            return Some(Ok(ClipboardContent::Text(text)));
        }
    }

    Some(Ok(ClipboardContent::Empty))
}

#[cfg(target_os = "macos")]
fn read_clipboard_macos(next_id: &mut usize) -> Result<ClipboardContent, String> {
    if let Some(out) = run_helper("pngpaste", &["-"])
        && out.status.success()
        && !out.stdout.is_empty()
    {
        let id = *next_id;
        return from_clipboard_bytes(out.stdout, id).map(|img| {
            *next_id += 1;
            ClipboardContent::Images(vec![img])
        });
    }

    let tmp = std::env::temp_dir().join(format!("dani-mac-{}-{}.png", std::process::id(), *next_id));
    let script = format!(
        "try\n\
         set img to the clipboard as «class PNGf»\n\
         set f to open for access POSIX file \"{}\" with write permission\n\
         write img to f\n\
         close access f\n\
         return \"ok\"\n\
         on error\n\
         return \"\"\n\
         end try",
        tmp.display()
    );
    if let Some(out) = run_helper("osascript", &["-e", &script])
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout).trim() == "ok"
        && let Ok(bytes) = fs::read(&tmp)
    {
        let _ = fs::remove_file(&tmp);
        if !bytes.is_empty() {
            let id = *next_id;
            return from_clipboard_bytes(bytes, id).map(|img| {
                *next_id += 1;
                ClipboardContent::Images(vec![img])
            });
        }
    }
    let _ = fs::remove_file(&tmp);

    if let Some(out) = run_helper("pbpaste", &[])
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if !text.is_empty() {
            if let Some(paths) = parse_pasted_image_paths(&text) {
                return load_many(&paths, next_id).map(ClipboardContent::Images);
            }
            return Ok(ClipboardContent::Text(text));
        }
    }

    Ok(ClipboardContent::Empty)
}

fn run_helper(program: &str, args: &[&str]) -> Option<std::process::Output> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()
}

/// Loads multiple paths, incrementing `next_id` only for successfully loaded images.
pub fn load_many(paths: &[PathBuf], next_id: &mut usize) -> Result<Vec<ImageAttachment>, String> {
    let mut loaded = Vec::with_capacity(paths.len());
    for path in paths {
        let img = load_from_path(path, *next_id)?;
        *next_id += 1;
        loaded.push(img);
    }
    Ok(loaded)
}

/// Parses pasted text (from drag-and-drop or file-manager copy) as one or more
/// local image file paths. Returns `Some` only if EVERY token resolves to an
/// existing image file on disk; otherwise returns `None` so regular text pastes
/// are never hijacked.
pub fn parse_pasted_image_paths(raw: &str) -> Option<Vec<PathBuf>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // `text/uri-list` may contain `#` comment lines; ignore them when every
    // non-comment line is a `file://` URI.
    let tokens = if trimmed
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .all(|line| line.trim().starts_with("file://"))
    {
        trimmed
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_string)
            .collect()
    } else {
        split_shell_paths(trimmed)
    };

    if tokens.is_empty() {
        return None;
    }

    let mut paths = Vec::with_capacity(tokens.len());
    for token in tokens {
        let candidate = normalize_path_token(&token)?;
        let expanded = expand_tilde(&candidate);
        if !looks_like_existing_image(&expanded) {
            return None;
        }
        paths.push(expanded);
    }

    Some(paths)
}

/// Parses a single user-supplied path argument (e.g. from `/attach <path>`),
/// stripping optional quotes, `file://`, and backslash escapes.
pub fn parse_single_path(raw: &str) -> Option<PathBuf> {
    let tokens = split_shell_paths(raw.trim());
    if tokens.len() == 1 {
        return normalize_path_token(&tokens[0]).map(|p| expand_tilde(&p));
    }
    // Allow unquoted paths containing spaces when passed to `/attach`.
    normalize_path_token(raw.trim()).map(|p| expand_tilde(&p))
}

fn normalize_path_token(token: &str) -> Option<PathBuf> {
    let mut s = token.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('@') {
        s = rest;
    }
    if let Some(uri) = s.strip_prefix("file://") {
        let path_part = uri.strip_prefix("localhost").unwrap_or(uri);
        let decoded = percent_decode(path_part);
        return (!decoded.is_empty()).then(|| PathBuf::from(decoded));
    }
    (!s.is_empty()).then(|| PathBuf::from(s))
}

/// Splits shell-quoted / backslash-escaped file paths as emitted by terminal
/// drag-and-drop (Ptyxis, GNOME Terminal, Kitty, WezTerm, Alacritty, iTerm2).
fn split_shell_paths(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\'
                && let Some(&next) = chars.peek()
                && matches!(next, '"' | '\\' | '$' | '`')
            {
                current.push(chars.next().unwrap());
            } else {
                current.push(ch);
            }
            continue;
        }

        match ch {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                    has_token = true;
                }
            }
            c if c.is_whitespace() => {
                if has_token {
                    out.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            other => {
                current.push(other);
                has_token = true;
            }
        }
    }

    if has_token {
        out.push(current);
    }

    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn expand_tilde(path: &Path) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    let Some(home) = std::env::var_os("HOME") else {
        return path.to_path_buf();
    };
    if text == "~" {
        return PathBuf::from(home);
    }
    if let Some(rest) = text.strip_prefix("~/") {
        return PathBuf::from(home).join(rest);
    }
    path.to_path_buf()
}

fn looks_like_existing_image(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 {
        return false;
    }
    // Check magic bytes on the first 16 bytes so extensionless images work and
    // non-image files with spoofed extensions are ignored.
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 16];
    let Ok(n) = std::io::Read::read(&mut file, &mut header) else {
        return false;
    };
    detect_mime(&header[..n]).is_some()
}

/// Detects supported raster image MIME types from magic bytes.
pub fn detect_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some("image/png");
    }
    if bytes.len() >= 3 && bytes[..3] == [0xFF, 0xD8, 0xFF] {
        return Some("image/jpeg");
    }
    if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

fn mime_extension(mime: &str) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        _ => "bin",
    }
}

/// Parses `(width, height)` from PNG, GIF, WebP, or JPEG headers without external crates.
pub fn parse_dimensions(bytes: &[u8], mime: &str) -> Option<(u32, u32)> {
    match mime {
        "image/png" => {
            if bytes.len() >= 24 && &bytes[12..16] == b"IHDR" {
                let w = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
                let h = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
                return (w > 0 && h > 0).then_some((w, h));
            }
            None
        }
        "image/gif" => {
            if bytes.len() >= 10 {
                let w = u16::from_le_bytes(bytes[6..8].try_into().ok()?) as u32;
                let h = u16::from_le_bytes(bytes[8..10].try_into().ok()?) as u32;
                return (w > 0 && h > 0).then_some((w, h));
            }
            None
        }
        "image/webp" => parse_webp_dimensions(bytes),
        "image/jpeg" => parse_jpeg_dimensions(bytes),
        _ => None,
    }
}

fn parse_webp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 30 {
        return None;
    }
    match &bytes[12..16] {
        b"VP8X" => {
            let w = 1 + u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]);
            let h = 1 + u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]);
            Some((w, h))
        }
        b"VP8 " if bytes[23..26] == [0x9D, 0x01, 0x2A] => {
            let w = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF) as u32;
            let h = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF) as u32;
            (w > 0 && h > 0).then_some((w, h))
        }
        b"VP8L" if bytes[20] == 0x2F => {
            let bits = u32::from_le_bytes(bytes[21..25].try_into().ok()?);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            Some((w, h))
        }
        _ => None,
    }
}

fn parse_jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2;
    while i + 4 <= bytes.len() {
        if bytes[i] != 0xFF {
            return None;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let marker = bytes[i];
        i += 1;

        // Standalone markers with no length field.
        if marker == 0xD8 || marker == 0xD9 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if i + 2 > bytes.len() {
            return None;
        }
        let len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if len < 2 || i + len > bytes.len() {
            return None;
        }
        // SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15
        if matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        ) && len >= 7
        {
            let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
            let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            return (w > 0 && h > 0).then_some((w, h));
        }
        i += len;
    }
    None
}

/// Standard RFC 4648 base64 encoder.
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn format_bytes(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{} KB", bytes.div_ceil(1024))
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1x1 red PNG.
    const TINY_PNG: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
        assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn detects_png_mime_and_dimensions() {
        assert_eq!(detect_mime(TINY_PNG), Some("image/png"));
        assert_eq!(parse_dimensions(TINY_PNG, "image/png"), Some((1, 1)));
        assert_eq!(detect_mime(b"not an image"), None);
    }

    #[test]
    fn parses_quoted_escaped_and_file_uri_image_paths() {
        let dir = std::env::temp_dir().join(format!("dani-test-img-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let spaced = dir.join("my shot.png");
        fs::write(&spaced, TINY_PNG).unwrap();

        let single_quoted = format!("'{}'", spaced.display());
        assert_eq!(
            parse_pasted_image_paths(&single_quoted),
            Some(vec![spaced.clone()])
        );

        let escaped = spaced.display().to_string().replace(' ', "\\ ");
        assert_eq!(
            parse_pasted_image_paths(&escaped),
            Some(vec![spaced.clone()])
        );

        let uri = format!(
            "file://{}",
            spaced.display().to_string().replace(' ', "%20")
        );
        assert_eq!(parse_pasted_image_paths(&uri), Some(vec![spaced.clone()]));

        // Plain prose must not be treated as image paths.
        assert_eq!(parse_pasted_image_paths("hello world"), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loads_real_repo_logo_and_formats_badge() {
        let img = load_from_path(Path::new("assets/logo-pixel.png"), 1).unwrap();
        assert_eq!(img.mime, "image/png");
        assert!(img.dimensions.is_some());
        let badge = img.badge();
        assert!(badge.starts_with("[Image #1 · logo-pixel.png · "));
        assert!(img.data_url().starts_with("data:image/png;base64,"));
    }
}
