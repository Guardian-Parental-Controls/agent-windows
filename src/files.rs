//! Background file browser jobs and transfer callbacks.
//!
//! Commands only acknowledge a job; all filesystem work and HTTP callbacks run
//! in a background task so the policy WebSocket loop stays responsive. File
//! bytes travel directly to/from the server's bearer-authenticated transfer
//! endpoints, never over the WebSocket.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, UNIX_EPOCH};

const CHUNK_SIZE: usize = 1024 * 1024;
const MAX_SEARCH_SCAN: usize = 20_000;
const SEARCH_TIME_LIMIT: Duration = Duration::from_secs(8);
const MAX_SEARCH_DEPTH: usize = 12;
const CONTROL_INTERVAL: Duration = Duration::from_millis(750);

#[cfg(not(target_os = "windows"))]
const PROTECTED_PREFIXES: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/etc",
    "/boot",
    "/root",
    "/var/lib",
    "/var/log",
    "/opt/guardian",
    "/usr/local/guardian",
];

static PUBLISH_LOCK: Mutex<()> = Mutex::new(());

struct AgentError {
    code: &'static str,
    message: String,
    notify: bool,
}

impl AgentError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            notify: true,
        }
    }

    fn silent(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            notify: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ControlState {
    Active,
    Canceled,
}

struct JobClient {
    http: reqwest::Client,
    base_url: String,
    job_id: String,
    token: String,
}

impl JobClient {
    fn job_url(&self) -> String {
        format!("{}/agent/files/jobs/{}", self.base_url, self.job_id)
    }

    async fn check_control(&self) -> ControlState {
        let response = match self
            .http
            .get(self.job_url())
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(10))
            .send()
            .await
        {
            Ok(response) => response,
            Err(_) => return ControlState::Active,
        };
        let status = response.status().as_u16();
        if status == 401 || status == 403 || status == 404 || status == 409 || status == 410 {
            return ControlState::Canceled;
        }
        if !response.status().is_success() {
            return ControlState::Active;
        }
        let text = response.text().await.unwrap_or_default();
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if value.get("cancel_requested").and_then(Value::as_bool) == Some(true) {
            ControlState::Canceled
        } else {
            ControlState::Active
        }
    }

    /// Returns false when the server says the job is no longer active. Network
    /// errors are ignored so a transient hiccup does not abort local work.
    async fn report_progress(&self, current: u64, total: Option<u64>) -> bool {
        let mut payload = serde_json::Map::new();
        payload.insert("current".to_string(), json!(current));
        if let Some(total) = total {
            payload.insert("total".to_string(), json!(total));
        }
        let body = match serde_json::to_vec(&Value::Object(payload)) {
            Ok(body) => body,
            Err(_) => return true,
        };
        let response = self
            .http
            .post(format!("{}/progress", self.job_url()))
            .bearer_auth(&self.token)
            .header("Content-Type", "application/json")
            .timeout(Duration::from_secs(15))
            .body(body)
            .send()
            .await;
        match response {
            Ok(response) => !matches!(response.status().as_u16(), 401 | 403 | 404 | 409 | 410 | 413),
            Err(_) => true,
        }
    }

    async fn send_success(&self, result: Value) -> bool {
        let body = match serde_json::to_vec(&json!({"success": true, "result": result})) {
            Ok(body) => body,
            Err(_) => return false,
        };
        for attempt in 0..3 {
            let response = self
                .http
                .post(format!("{}/result", self.job_url()))
                .bearer_auth(&self.token)
                .header("Content-Type", "application/json")
                .timeout(Duration::from_secs(20))
                .body(body.clone())
                .send()
                .await;
            match response {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if response.status().is_success() {
                        return true;
                    }
                    if matches!(status, 400 | 401 | 403 | 404 | 409 | 410 | 413 | 422) {
                        return false;
                    }
                }
                Err(_) => {}
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        false
    }

    async fn send_failure(&self, code: &str, message: &str) {
        let body = match serde_json::to_vec(&json!({
            "success": false,
            "error_code": code,
            "error_message": message,
        })) {
            Ok(body) => body,
            Err(_) => return,
        };
        for attempt in 0..3 {
            let response = self
                .http
                .post(format!("{}/result", self.job_url()))
                .bearer_auth(&self.token)
                .header("Content-Type", "application/json")
                .timeout(Duration::from_secs(15))
                .body(body.clone())
                .send()
                .await;
            match response {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if response.status().is_success() || matches!(status, 400 | 401 | 403 | 404 | 409 | 410) {
                        return;
                    }
                }
                Err(_) => {}
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
}

fn convert_ws_to_http(ws_url: &str) -> String {
    let mut url = ws_url.trim().trim_end_matches('/').to_string();
    if url.ends_with("/ws") {
        url.truncate(url.len() - 3);
    }
    if let Some(rest) = url.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = url.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        url
    }
}

#[cfg(target_os = "windows")]
fn config_paths() -> Vec<PathBuf> {
    vec![
        PathBuf::from(r"C:\ProgramData\Guardian\config.json"),
        PathBuf::from("config.json"),
    ]
}

#[cfg(not(target_os = "windows"))]
fn config_paths() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/etc/guardian-agent/config.json"),
        PathBuf::from("config.json"),
    ]
}

fn load_server_url() -> Option<String> {
    for path in config_paths() {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(value) = serde_json::from_str::<Value>(&raw) {
                if let Some(url) = value.get("server_url").and_then(Value::as_str) {
                    if !url.trim().is_empty() {
                        return Some(convert_ws_to_http(url));
                    }
                }
            }
        }
    }
    None
}

fn valid_job_id(job_id: &str) -> bool {
    !job_id.is_empty()
        && job_id.len() <= 64
        && job_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validate the command, start the background task and return the job id.
pub fn start_file_job(args: &Value) -> Result<String, String> {
    let job_id = args
        .get("job_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if !valid_job_id(&job_id) {
        return Err("Invalid file job id".to_string());
    }
    let operation = args
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if !matches!(
        operation.as_str(),
        "roots" | "browse" | "search" | "download" | "preview" | "upload"
    ) {
        return Err("Unsupported file operation".to_string());
    }
    let token = args
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if token.is_empty() || token.len() > 256 {
        return Err("Invalid file transfer token".to_string());
    }
    let args = args.clone();
    tokio::spawn(async move {
        run_job(args).await;
    });
    Ok(job_id)
}

async fn run_job(args: Value) {
    let job_id = args.get("job_id").and_then(Value::as_str).unwrap_or_default().to_string();
    let operation = args.get("operation").and_then(Value::as_str).unwrap_or_default().to_string();
    let token = args.get("token").and_then(Value::as_str).unwrap_or_default().to_string();
    let spec = args.get("spec").cloned().unwrap_or_else(|| json!({}));
    let resume_offset = args
        .get("resume_offset")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let Some(base_url) = load_server_url() else {
        return;
    };
    let client = JobClient {
        http: reqwest::Client::new(),
        base_url,
        job_id,
        token,
    };
    let outcome = match operation.as_str() {
        "roots" => op_roots(&client).await,
        "browse" => op_browse(&client, &spec).await,
        "search" => op_search(&client, &spec).await,
        "download" | "preview" => op_send_file(&client, &operation, &spec, resume_offset).await,
        "upload" => op_upload(&client, &spec, resume_offset).await,
        _ => Err(AgentError::new("invalid_request", "Unsupported file operation")),
    };
    if let Err(error) = outcome {
        if error.notify {
            client.send_failure(error.code, &error.message).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Path policy and metadata helpers
// ---------------------------------------------------------------------------

fn normalize_display_path(raw: &str) -> Result<PathBuf, AgentError> {
    if raw.is_empty() || raw.len() > 4096 || raw.contains('\0') {
        return Err(AgentError::new("invalid_path", "The path is not valid"));
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(AgentError::new("invalid_path", "The path must be absolute"));
    }
    #[cfg(target_os = "windows")]
    {
        let text = path.to_string_lossy();
        let bytes = text.as_bytes();
        if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
            return Err(AgentError::new("invalid_path", "The path must be on a local drive"));
        }
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(AgentError::new("invalid_path", "The path is not valid"));
        }
    }
    Ok(path)
}

#[cfg(target_os = "windows")]
fn canonical_string(path: &Path) -> String {
    let text = path.to_string_lossy().replace('/', "\\");
    let trimmed = text.strip_prefix(r"\\?\").unwrap_or(&text);
    if let Some(rest) = trimmed.strip_prefix("UNC\\") {
        format!(r"\\{rest}")
    } else {
        trimmed.to_string()
    }
}

#[cfg(not(target_os = "windows"))]
fn canonical_string(path: &Path) -> String {
    path.to_string_lossy().to_string()
}

#[cfg(target_os = "windows")]
fn is_protected(path: &Path) -> bool {
    let mut normalized = canonical_string(path).to_lowercase();
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    let protected = [
        r"c:\windows",
        r"c:\programdata\guardian",
        r"c:\program files\guardian",
        r"c:\program files (x86)\guardian",
        r"c:\system volume information",
        r"c:\$recycle.bin",
    ];
    protected.iter().any(|prefix| {
        normalized == *prefix
            || normalized
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('\\'))
    })
}

#[cfg(not(target_os = "windows"))]
fn is_protected(path: &Path) -> bool {
    PROTECTED_PREFIXES.iter().any(|prefix| {
        let prefix_path = Path::new(prefix);
        path == prefix_path || path.starts_with(prefix_path)
    })
}

fn ensure_allowed(path: &Path) -> Result<(), AgentError> {
    if is_protected(path) {
        Err(AgentError::new(
            "permission_denied",
            "This location is protected",
        ))
    } else {
        Ok(())
    }
}

fn resolve_existing(raw: &str, want_dir: bool) -> Result<(PathBuf, PathBuf), AgentError> {
    let display = normalize_display_path(raw)?;
    let canonical = fs::canonicalize(&display)
        .map_err(|_| AgentError::new("not_found", "The file or folder was not found"))?;
    ensure_allowed(&canonical)?;
    let metadata = fs::metadata(&canonical)
        .map_err(|_| AgentError::new("not_found", "The file or folder was not found"))?;
    if want_dir && !metadata.is_dir() {
        return Err(AgentError::new("invalid_path", "This is not a folder"));
    }
    if !want_dir && !metadata.is_file() {
        return Err(AgentError::new("invalid_path", "This is not a file"));
    }
    Ok((display, canonical))
}

fn modified_seconds(metadata: &Metadata) -> f64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

fn guess_mime(name: &str) -> String {
    let lower = name.to_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    let mime = match ext {
        "txt" | "md" | "markdown" | "log" | "csv" | "tsv" | "json" | "xml" | "yaml" | "yml"
        | "ini" | "conf" | "cfg" | "toml" | "rs" | "py" | "js" | "mjs" | "cjs" | "ts" | "tsx"
        | "jsx" | "html" | "htm" | "css" | "scss" | "sh" | "bash" | "zsh" | "c" | "h" | "cpp"
        | "hpp" | "java" | "kt" | "kts" | "sql" | "go" | "rb" | "php" | "pl" | "lua" | "diff"
        | "patch" | "properties" | "env" | "gitignore" => "text/plain",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "pdf" => "application/pdf",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" | "oga" => "audio/ogg",
        "m4a" => "audio/mp4",
        "flac" => "audio/flac",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        _ => "application/octet-stream",
    };
    mime.to_string()
}

fn entry_for_path(path: &Path, metadata: &Metadata, display_path: &Path) -> Value {
    let name = path
        .file_name()
        .map(|part| part.to_string_lossy().to_string())
        .unwrap_or_default();
    let is_dir = metadata.is_dir();
    let mime = if is_dir {
        "application/octet-stream".to_string()
    } else {
        guess_mime(&name)
    };
    let readable = if is_dir {
        fs::read_dir(path).is_ok()
    } else {
        File::open(path).is_ok()
    };
    json!({
        "name": name,
        "path": canonical_string(display_path),
        "kind": if is_dir { "directory" } else { "file" },
        "size": if is_dir { Value::Null } else { json!(metadata.len()) },
        "modified": modified_seconds(metadata),
        "mime": mime,
        "readable": readable,
        "writable": !metadata.permissions().readonly(),
    })
}

fn breadcrumbs(path: &Path) -> Vec<Value> {
    #[cfg(target_os = "windows")]
    {
        let text = canonical_string(path);
        let mut crumbs = Vec::new();
        let bytes = text.as_bytes();
        if bytes.len() >= 3 && bytes[1] == b':' && bytes[2] == b'\\' {
            let root = format!("{}\\", &text[..2]);
            crumbs.push(json!({"name": &text[..2], "path": root}));
            let rest = &text[3..];
            let mut current = root;
            for part in rest.split('\\').filter(|part| !part.is_empty()) {
                if !current.ends_with('\\') {
                    current.push('\\');
                }
                current.push_str(part);
                crumbs.push(json!({"name": part, "path": current}));
            }
        }
        return crumbs;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let text = canonical_string(path);
        let mut crumbs = vec![json!({"name": "/", "path": "/"})];
        let mut current = String::new();
        for part in text.split('/').filter(|part| !part.is_empty()) {
            current.push('/');
            current.push_str(part);
            crumbs.push(json!({"name": part, "path": current}));
        }
        crumbs
    }
}

fn spec_str<'a>(spec: &'a Value, key: &str) -> &'a str {
    spec.get(key).and_then(Value::as_str).unwrap_or("")
}

fn spec_u64(spec: &Value, key: &str, default: u64) -> u64 {
    spec.get(key).and_then(Value::as_u64).unwrap_or(default)
}

fn spec_bool(spec: &Value, key: &str, default: bool) -> bool {
    spec.get(key).and_then(Value::as_bool).unwrap_or(default)
}

// ---------------------------------------------------------------------------
// Roots, browse, search
// ---------------------------------------------------------------------------

async fn op_roots(client: &JobClient) -> Result<(), AgentError> {
    if client.check_control().await == ControlState::Canceled {
        return Err(AgentError::silent("canceled", "Canceled"));
    }
    #[cfg(target_os = "windows")]
    let storages = {
        let mut list = Vec::new();
        for letter in b'A'..=b'Z' {
            let ch = letter as char;
            let path = format!("{ch}:\\");
            if Path::new(&path).exists() && fs::read_dir(&path).is_ok() {
                let kind = if ch == 'C' { "internal" } else { "other" };
                list.push(json!({
                    "id": format!("drive-{ch}"),
                    "name": format!("{ch}:"),
                    "kind": kind,
                    "readable": true,
                    "writable": true,
                    "access_state": "ready",
                    "message": "",
                }));
            }
        }
        list
    };
    #[cfg(not(target_os = "windows"))]
    let storages = {
        let path = Path::new("/");
        let metadata = fs::metadata(path).map_err(|_| {
            AgentError::new("not_found", "The file system root is unavailable")
        })?;
        vec![json!({
            "id": "root",
            "name": "File system",
            "kind": "other",
            "readable": true,
            "writable": !metadata.permissions().readonly(),
            "access_state": "ready",
            "message": "",
        })]
    };
    let result = json!({"storages": storages, "permission_message": ""});
    client.send_success(result).await;
    Ok(())
}

#[cfg(target_os = "windows")]
fn storage_root_for(storage_id: &str) -> Result<PathBuf, AgentError> {
    let ch = storage_id.strip_prefix("drive-").and_then(|value| value.chars().next());
    match ch {
        Some(letter) if letter.is_ascii_alphabetic() => Ok(PathBuf::from(format!("{letter}:\\"))),
        _ => Err(AgentError::new("not_found", "The selected storage was not found")),
    }
}

#[cfg(not(target_os = "windows"))]
fn storage_root_for(storage_id: &str) -> Result<PathBuf, AgentError> {
    if storage_id == "root" || storage_id.is_empty() {
        Ok(PathBuf::from("/"))
    } else {
        Err(AgentError::new("not_found", "The selected storage was not found"))
    }
}

fn ensure_within_storage(storage_root: &Path, path: &Path) -> Result<(), AgentError> {
    let _ = (storage_root, path);
    Ok(())
}

async fn op_browse(client: &JobClient, spec: &Value) -> Result<(), AgentError> {
    if client.check_control().await == ControlState::Canceled {
        return Err(AgentError::silent("canceled", "Canceled"));
    }
    let storage_id = spec_str(spec, "storage_id");
    let storage_root = storage_root_for(storage_id)?;
    let raw_path = spec_str(spec, "path");
    let requested = if raw_path.trim().is_empty() {
        storage_root.clone()
    } else {
        normalize_display_path(raw_path)?
    };
    let (display, canonical) = resolve_existing(&requested.to_string_lossy(), true)?;
    ensure_within_storage(&storage_root, &canonical)?;
    let show_hidden = spec_bool(spec, "show_hidden", false);
    let sort = spec_str(spec, "sort");
    let sort = if sort.is_empty() { "name" } else { sort };
    let order = spec_str(spec, "order");
    let descending = order.eq_ignore_ascii_case("desc");
    let offset = spec_u64(spec, "offset", 0) as usize;
    let limit = spec_u64(spec, "limit", 100).clamp(1, 200) as usize;

    let mut items: Vec<(String, Value)> = Vec::new();
    let read_dir = fs::read_dir(&canonical)
        .map_err(|_| AgentError::new("permission_denied", "This folder cannot be opened"))?;
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.is_empty() || (!show_hidden && name.starts_with('.')) {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let entry_path = entry.path();
        let Ok(canonical_entry) = fs::canonicalize(&entry_path) else {
            continue;
        };
        if is_protected(&canonical_entry) || ensure_within_storage(&storage_root, &canonical_entry).is_err() {
            continue;
        }
        let Ok(metadata) = fs::metadata(&canonical_entry) else {
            continue;
        };
        let display_entry = display.join(&name);
        let value = entry_for_path(&canonical_entry, &metadata, &display_entry);
        items.push((name, value));
    }

    let sort_value = |value: &Value, key: &str| -> f64 {
        match key {
            "size" => value.get("size").and_then(Value::as_f64).unwrap_or(0.0),
            "modified" => value.get("modified").and_then(Value::as_f64).unwrap_or(0.0),
            _ => 0.0,
        }
    };
    items.sort_by(|(name_a, a), (name_b, b)| {
        let ordering = match sort {
            "size" => sort_value(a, "size")
                .partial_cmp(&sort_value(b, "size"))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| name_a.to_lowercase().cmp(&name_b.to_lowercase())),
            "modified" => sort_value(a, "modified")
                .partial_cmp(&sort_value(b, "modified"))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| name_a.to_lowercase().cmp(&name_b.to_lowercase())),
            "kind" => {
                let ka = a.get("kind").and_then(Value::as_str).unwrap_or("");
                let kb = b.get("kind").and_then(Value::as_str).unwrap_or("");
                ka.cmp(kb).then_with(|| name_a.to_lowercase().cmp(&name_b.to_lowercase()))
            }
            _ => name_a.to_lowercase().cmp(&name_b.to_lowercase()),
        };
        if descending { ordering.reverse() } else { ordering }
    });

    let total = items.len();
    let page: Vec<Value> = items
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(_, value)| value)
        .collect();
    let next_offset = if offset + page.len() < total {
        Some(offset + page.len())
    } else {
        None
    };
    let result = json!({
        "storage_id": storage_id,
        "path": canonical_string(&display),
        "breadcrumbs": breadcrumbs(&display),
        "entries": page,
        "total": total,
        "next_offset": next_offset,
    });
    client.send_success(result).await;
    Ok(())
}

async fn op_search(client: &JobClient, spec: &Value) -> Result<(), AgentError> {
    let storage_id = spec_str(spec, "storage_id");
    let storage_root = storage_root_for(storage_id)?;
    let raw_path = spec_str(spec, "path");
    let requested = if raw_path.trim().is_empty() {
        storage_root.clone()
    } else {
        normalize_display_path(raw_path)?
    };
    let (search_display, search_root) = resolve_existing(&requested.to_string_lossy(), true)?;
    ensure_within_storage(&storage_root, &search_root)?;
    let query_raw = spec_str(spec, "query").trim().to_string();
    let query = query_raw.to_lowercase();
    if query.is_empty() {
        return Err(AgentError::new("invalid_request", "A search query is required"));
    }
    let show_hidden = spec_bool(spec, "show_hidden", false);
    let limit = spec_u64(spec, "limit", 100).clamp(1, 200) as usize;
    let started = Instant::now();
    let mut last_control = Instant::now();
    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(search_root.clone(), search_display.clone(), 0)];
    let mut results: Vec<(String, Value)> = Vec::new();
    let mut scanned: usize = 0;
    let mut truncated = false;

    'search: while let Some((dir_path, dir_display, depth)) = stack.pop() {
        if last_control.elapsed() >= CONTROL_INTERVAL {
            if client.check_control().await == ControlState::Canceled {
                return Err(AgentError::silent("canceled", "Canceled"));
            }
            last_control = Instant::now();
            if started.elapsed() >= SEARCH_TIME_LIMIT {
                truncated = true;
                break;
            }
        }
        let Ok(read_dir) = fs::read_dir(&dir_path) else {
            continue;
        };
        let mut children: Vec<_> = read_dir.flatten().collect();
        children.sort_by_key(|entry| entry.file_name().to_string_lossy().to_lowercase());
        for entry in children {
            scanned += 1;
            if scanned > MAX_SEARCH_SCAN {
                truncated = true;
                break 'search;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if !show_hidden && name.starts_with('.') {
                continue;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let entry_canonical_ok = fs::canonicalize(entry.path())
                .map(|canonical| !is_protected(&canonical) && ensure_within_storage(&storage_root, &canonical).is_ok())
                .unwrap_or(false);
            if !entry_canonical_ok {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let display_entry = dir_display.join(&name);
            if name.to_lowercase().contains(&query) {
                let value = entry_for_path(&entry.path(), &metadata, &display_entry);
                results.push((name.clone(), value));
                if results.len() >= limit {
                    truncated = true;
                    break 'search;
                }
            }
            if file_type.is_dir() && depth < MAX_SEARCH_DEPTH {
                stack.push((entry.path(), display_entry, depth + 1));
            }
            if last_control.elapsed() >= CONTROL_INTERVAL {
                if client.check_control().await == ControlState::Canceled {
                    return Err(AgentError::silent("canceled", "Canceled"));
                }
                last_control = Instant::now();
                if started.elapsed() >= SEARCH_TIME_LIMIT {
                    truncated = true;
                    break 'search;
                }
            }
        }
    }
    results.sort_by(|(a, _), (b, _)| a.to_lowercase().cmp(&b.to_lowercase()));
    let entries: Vec<Value> = results.into_iter().map(|(_, value)| value).collect();
    let result = json!({
        "query": query_raw,
        "entries": entries,
        "scanned": scanned,
        "truncated": truncated,
    });
    client.send_success(result).await;
    Ok(())
}

// ---------------------------------------------------------------------------
// Download / preview: staged locally by the server, streamed in chunks
// ---------------------------------------------------------------------------

fn sha256_file(path: &Path) -> Result<(String, u64), AgentError> {
    let mut file = File::open(path)
        .map_err(|_| AgentError::new("permission_denied", "The file cannot be opened"))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut read_total = 0u64;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|_| AgentError::new("io_error", "The file could not be read"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        read_total += read as u64;
    }
    Ok((hex::encode(hasher.finalize()), read_total))
}

async fn op_send_file(
    client: &JobClient,
    operation: &str,
    spec: &Value,
    resume_offset: u64,
) -> Result<(), AgentError> {
    if client.check_control().await == ControlState::Canceled {
        return Err(AgentError::silent("canceled", "Canceled"));
    }
    let raw_path = spec_str(spec, "path");
    let (display, canonical) = resolve_existing(raw_path, false)?;
    let metadata_before = fs::metadata(&canonical)
        .map_err(|_| AgentError::new("not_found", "The file was not found"))?;
    let size = metadata_before.len();
    let modified_before = modified_seconds(&metadata_before);
    let max_bytes = spec_u64(spec, "max_bytes", 2 * 1024 * 1024 * 1024);
    if size > max_bytes {
        let (code, message) = if operation == "preview" {
            ("preview_too_large", "This file is too large to preview")
        } else {
            ("file_too_large", "This file exceeds the transfer size limit")
        };
        return Err(AgentError::new(code, message));
    }
    if resume_offset > size {
        return Err(AgentError::new("source_changed", "The file changed before the transfer could resume"));
    }
    let name = display
        .file_name()
        .map(|part| part.to_string_lossy().to_string())
        .unwrap_or_else(|| "download".to_string());
    let mime = guess_mime(&name);

    // Hash the whole file first so retries can resume uploading from any offset.
    let (sha256, hashed_size) = {
        let mut hash_file = File::open(&canonical)
            .map_err(|_| AgentError::new("permission_denied", "The file cannot be opened"))?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; CHUNK_SIZE];
        let mut total_read = 0u64;
        let mut hash_control = Instant::now();
        loop {
            if hash_control.elapsed() >= CONTROL_INTERVAL {
                if client.check_control().await == ControlState::Canceled {
                    return Err(AgentError::silent("canceled", "Canceled"));
                }
                hash_control = Instant::now();
            }
            let read = hash_file
                .read(&mut buffer)
                .map_err(|_| AgentError::new("io_error", "The file could not be read"))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            total_read += read as u64;
        }
        (hex::encode(hasher.finalize()), total_read)
    };
    let metadata_checked = fs::metadata(&canonical)
        .map_err(|_| AgentError::new("source_changed", "The file changed while it was being prepared"))?;
    if hashed_size != size
        || metadata_checked.len() != size
        || (modified_seconds(&metadata_checked) - modified_before).abs() > 0.000001
    {
        return Err(AgentError::new("source_changed", "The file changed while it was being prepared"));
    }
    let mut last_control = Instant::now();
    if !client.report_progress(resume_offset.min(size), Some(size)).await {
        return Err(AgentError::silent("canceled", "Canceled"));
    }

    let mut file = File::open(&canonical)
        .map_err(|_| AgentError::new("permission_denied", "The file cannot be opened"))?;
    let mut offset = resume_offset.min(size);
    let mut buffer = vec![0u8; CHUNK_SIZE];
    while offset < size {
        if last_control.elapsed() >= CONTROL_INTERVAL {
            if client.check_control().await == ControlState::Canceled {
                return Err(AgentError::silent("canceled", "Canceled"));
            }
            last_control = Instant::now();
        }
        let metadata_now = fs::metadata(&canonical)
            .map_err(|_| AgentError::new("source_changed", "The file changed during the transfer"))?;
        if metadata_now.len() != size || (modified_seconds(&metadata_now) - modified_before).abs() > 0.000001 {
            return Err(AgentError::new("source_changed", "The file changed during the transfer"));
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| AgentError::new("io_error", "The file could not be read"))?;
        let read = file
            .read(&mut buffer)
            .map_err(|_| AgentError::new("io_error", "The file could not be read"))?;
        if read == 0 {
            return Err(AgentError::new("source_changed", "The file changed during the transfer"));
        }
        let response = client
            .http
            .put(format!("{}/content?offset={}", client.job_url(), offset))
            .bearer_auth(&client.token)
            .header("Content-Type", "application/octet-stream")
            .timeout(Duration::from_secs(60))
            .body(buffer[..read].to_vec())
            .send()
            .await;
        let response = match response {
            Ok(response) => response,
            Err(_) => return Err(AgentError::new("io_error", "Could not reach the Guardian server")),
        };
        let status = response.status().as_u16();
        if response.status().is_success() {
            offset += read as u64;
            continue;
        }
        let text = response.text().await.unwrap_or_default();
        if status == 409 {
            let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            if value.get("code").and_then(Value::as_str) == Some("offset_mismatch") {
                if let Some(server_offset) = value.get("offset").and_then(Value::as_u64) {
                    if server_offset > size {
                        return Err(AgentError::new("source_changed", "The server has a different version of this file"));
                    }
                    offset = server_offset;
                    file.seek(SeekFrom::Start(offset))
                        .map_err(|_| AgentError::new("io_error", "The file could not be read"))?;
                    continue;
                }
            }
            return Err(AgentError::silent("canceled", "The operation is no longer active"));
        }
        if matches!(status, 401 | 403 | 404 | 410) {
            return Err(AgentError::silent("canceled", "The operation is no longer active"));
        }
        if status == 413 {
            return Err(AgentError::silent("file_too_large", "The file exceeds the transfer size limit"));
        }
        return Err(AgentError::new("io_error", format!("The server rejected a transfer chunk ({status})")));
    }

    let metadata_after = fs::metadata(&canonical)
        .map_err(|_| AgentError::new("source_changed", "The file changed during the transfer"))?;
    if metadata_after.len() != size || (modified_seconds(&metadata_after) - modified_before).abs() > 0.000001 {
        return Err(AgentError::new("source_changed", "The file changed during the transfer"));
    }
    let result = json!({
        "name": name,
        "size": size,
        "mime": mime,
        "sha256": sha256,
    });
    client.send_success(result).await;
    Ok(())
}

// ---------------------------------------------------------------------------
// Upload: fetch staged chunks from the server, verify and publish locally
// ---------------------------------------------------------------------------

fn valid_filename(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 || name == "." || name == ".." {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.chars().any(|ch| ch.is_control()) {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        if name.chars().any(|ch| matches!(ch, ':' | '*' | '?' | '"' | '<' | '>' | '|')) {
            return false;
        }
    }
    true
}

fn upload_dir(raw_path: &str) -> Result<(PathBuf, PathBuf), AgentError> {
    let requested = if raw_path.trim().is_empty() {
        #[cfg(target_os = "windows")]
        {
            PathBuf::from("C:\\")
        }
        #[cfg(not(target_os = "windows"))]
        {
            PathBuf::from("/")
        }
    } else {
        normalize_display_path(raw_path)?
    };
    let (display, canonical) = resolve_existing(&requested.to_string_lossy(), true)?;
    Ok((display, canonical))
}

fn split_filename(name: &str) -> (String, String) {
    match name.rfind('.') {
        Some(index) if index > 0 && index + 1 < name.len() => {
            (name[..index].to_string(), name[index..].to_string())
        }
        _ => (name.to_string(), String::new()),
    }
}

fn choose_final_name(dir: &Path, desired: &str, policy: &str) -> Result<(String, PathBuf, bool), AgentError> {
    let existing = dir.join(desired);
    match policy {
        "fail" => {
            if existing.exists() {
                return Err(AgentError::new("conflict", "A file or folder with that name already exists"));
            }
            Ok((desired.to_string(), existing, false))
        }
        "replace" => {
            if existing.is_dir() {
                return Err(AgentError::new("conflict", "A folder with that name already exists"));
            }
            let replaced = existing.exists();
            Ok((desired.to_string(), existing, replaced))
        }
        _ => {
            if !existing.exists() {
                return Ok((desired.to_string(), existing, false));
            }
            let (base, extension) = split_filename(desired);
            for index in 1..=5000 {
                let candidate = format!("{base} ({index}){extension}");
                let path = dir.join(&candidate);
                if !path.exists() {
                    return Ok((candidate, path, false));
                }
            }
            Err(AgentError::new("conflict", "Could not find an available file name"))
        }
    }
}

/// Publishes a staged upload without overwriting an existing destination.
/// A hard link is atomic where the filesystem supports it; otherwise an empty
/// placeholder is claimed with create_new before the rename replaces it.
fn publish_no_replace(partial: &Path, final_path: &Path) -> std::io::Result<()> {
    match fs::hard_link(partial, final_path) {
        Ok(()) => {
            let _ = fs::remove_file(partial);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err(error),
        Err(_) => {
            let placeholder = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(final_path)?;
            drop(placeholder);
            match fs::rename(partial, final_path) {
                Ok(()) => Ok(()),
                Err(error) => {
                    let _ = fs::remove_file(final_path);
                    Err(error)
                }
            }
        }
    }
}

fn publish_upload(
    partial: &Path,
    dir: &Path,
    desired: &str,
    policy: &str,
) -> Result<(String, bool), AgentError> {
    let _guard = PUBLISH_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if policy == "replace" {
        let (final_name, final_path, replaced) = choose_final_name(dir, desired, "replace")?;
        if final_path.is_dir() {
            return Err(AgentError::new("conflict", "A folder with that name already exists"));
        }
        ensure_allowed(&final_path)?;
        fs::rename(partial, &final_path).map_err(|_| {
            AgentError::new("io_error", "The uploaded file could not be saved")
        })?;
        return Ok((final_name, replaced));
    }
    let choose_policy = if policy == "fail" { "fail" } else { "rename" };
    for _ in 0..16 {
        let (final_name, final_path, _) = choose_final_name(dir, desired, choose_policy)?;
        ensure_allowed(&final_path)?;
        match publish_no_replace(partial, &final_path) {
            Ok(()) => return Ok((final_name, false)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if policy == "fail" {
                    return Err(AgentError::new("conflict", "A file or folder with that name already exists"));
                }
                continue;
            }
            Err(_) => return Err(AgentError::new("io_error", "The uploaded file could not be saved")),
        }
    }
    Err(AgentError::new("conflict", "Could not find an available file name"))
}

async fn op_upload(
    client: &JobClient,
    spec: &Value,
    resume_offset: u64,
) -> Result<(), AgentError> {
    if client.check_control().await == ControlState::Canceled {
        return Err(AgentError::silent("canceled", "Canceled"));
    }
    let raw_dir = spec_str(spec, "path");
    let (_, dir) = upload_dir(raw_dir)?;
    ensure_allowed(&dir)?;
    let desired_name = spec_str(spec, "name").to_string();
    if !valid_filename(&desired_name) {
        return Err(AgentError::new("invalid_request", "The file name is not valid"));
    }
    let expected_size = spec_u64(spec, "size", 0);
    let max_bytes = spec_u64(spec, "max_bytes", 2 * 1024 * 1024 * 1024);
    if expected_size > max_bytes {
        return Err(AgentError::new("file_too_large", "This file exceeds the transfer size limit"));
    }
    let expected_sha = spec_str(spec, "sha256").trim().to_lowercase();
    let policy = match spec_str(spec, "conflict_policy") {
        "fail" => "fail",
        "replace" => "replace",
        _ => "rename",
    };
    if policy == "fail" && dir.join(&desired_name).exists() {
        return Err(AgentError::new("conflict", "A file or folder with that name already exists"));
    }
    if policy == "replace" && dir.join(&desired_name).is_dir() {
        return Err(AgentError::new("conflict", "A folder with that name already exists"));
    }

    let job_id = &client.job_id;
    let partial = dir.join(format!(".guardian-upload-{job_id}.part"));
    ensure_allowed(&partial)?;

    let mut local_len = fs::metadata(&partial).map(|meta| meta.len()).unwrap_or(0);
    if local_len > expected_size {
        let _ = fs::remove_file(&partial);
        local_len = 0;
    }
    let mut offset = local_len.min(resume_offset).min(expected_size);
    if local_len > offset {
        let file = OpenOptions::new()
            .write(true)
            .open(&partial)
            .map_err(|_| AgentError::new("permission_denied", "The destination folder is not writable"))?;
        file.set_len(offset)
            .map_err(|_| AgentError::new("io_error", "Could not prepare the temporary upload file"))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&partial)
        .map_err(|_| AgentError::new("permission_denied", "The destination folder is not writable"))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|_| AgentError::new("io_error", "Could not prepare the temporary upload file"))?;
    if offset > 0 {
        let _ = client.report_progress(offset, Some(expected_size)).await;
    }

    let cleanup_partial = |path: &Path| {
        let _ = fs::remove_file(path);
    };
    let mut last_control = Instant::now();
    while offset < expected_size {
        if last_control.elapsed() >= CONTROL_INTERVAL {
            if client.check_control().await == ControlState::Canceled {
                cleanup_partial(&partial);
                return Err(AgentError::silent("canceled", "Canceled"));
            }
            last_control = Instant::now();
        }
        let remaining = expected_size - offset;
        let limit = (remaining as usize).min(CHUNK_SIZE).max(1);
        let response = client
            .http
            .get(format!("{}/content?offset={}&limit={}", client.job_url(), offset, limit))
            .bearer_auth(&client.token)
            .timeout(Duration::from_secs(60))
            .send()
            .await;
        let response = match response {
            Ok(response) => response,
            Err(_) => return Err(AgentError::new("io_error", "Could not reach the Guardian server")),
        };
        let status = response.status().as_u16();
        if status != 200 {
            if matches!(status, 401 | 403 | 404 | 409 | 410) {
                cleanup_partial(&partial);
                return Err(AgentError::silent("upload_expired", "The staged upload is no longer available"));
            }
            if status == 416 {
                cleanup_partial(&partial);
                return Err(AgentError::new("integrity_mismatch", "The staged upload size did not match"));
            }
            if status == 413 {
                cleanup_partial(&partial);
                return Err(AgentError::silent("file_too_large", "This file exceeds the transfer size limit"));
            }
            return Err(AgentError::new("io_error", format!("The server rejected a content request ({status})")));
        }
        let header_size = response
            .headers()
            .get("X-File-Size")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok());
        if let Some(server_size) = header_size {
            if server_size != expected_size {
                cleanup_partial(&partial);
                return Err(AgentError::new("integrity_mismatch", "The staged upload size did not match"));
            }
        }
        let bytes = match response.bytes().await {
            Ok(bytes) => bytes,
            Err(_) => return Err(AgentError::new("io_error", "The upload transfer was interrupted")),
        };
        if bytes.is_empty() && remaining > 0 {
            return Err(AgentError::new("io_error", "The upload transfer was interrupted"));
        }
        if bytes.len() as u64 > remaining {
            cleanup_partial(&partial);
            return Err(AgentError::new("integrity_mismatch", "The staged upload size did not match"));
        }
        file.write_all(&bytes)
            .map_err(|_| AgentError::new("io_error", "Could not write the temporary upload file"))?;
        file.flush()
            .map_err(|_| AgentError::new("io_error", "Could not write the temporary upload file"))?;
        offset += bytes.len() as u64;
        let _ = client.report_progress(offset, Some(expected_size)).await;
    }
    drop(file);

    let local_size = fs::metadata(&partial)
        .map_err(|_| AgentError::new("io_error", "The temporary upload file is missing"))?
        .len();
    if local_size != expected_size {
        cleanup_partial(&partial);
        return Err(AgentError::new("integrity_mismatch", "The uploaded file size did not match"));
    }
    let (actual_sha, hashed_size) = sha256_file(&partial)?;
    if hashed_size != expected_size {
        cleanup_partial(&partial);
        return Err(AgentError::new("integrity_mismatch", "The uploaded file size did not match"));
    }
    if !expected_sha.is_empty() && actual_sha != expected_sha {
        cleanup_partial(&partial);
        return Err(AgentError::new("integrity_mismatch", "The uploaded file could not be verified"));
    }

    let (final_name, replaced) = match publish_upload(&partial, &dir, &desired_name, policy) {
        Ok(value) => value,
        Err(error) => {
            cleanup_partial(&partial);
            return Err(error);
        }
    };
    let result = json!({
        "name": final_name,
        "size": expected_size,
        "sha256": actual_sha,
        "replaced": replaced,
    });
    client.send_success(result).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_websocket_urls() {
        assert_eq!(
            convert_ws_to_http("wss://guardian.example/ws"),
            "https://guardian.example"
        );
        assert_eq!(
            convert_ws_to_http("ws://127.0.0.1:5000/ws"),
            "http://127.0.0.1:5000"
        );
    }

    #[test]
    fn validates_filenames() {
        assert!(valid_filename("report.pdf"));
        assert!(!valid_filename("../secret"));
        assert!(!valid_filename("a/b"));
        assert!(!valid_filename("a\\b"));
        assert!(!valid_filename(".."));
    }

    #[test]
    fn rejects_parent_components() {
        assert!(normalize_display_path("/home/user/../etc").is_err());
        assert!(normalize_display_path("relative/path").is_err());
    }

    #[test]
    fn names_collision_alternatives() {
        let (base, ext) = split_filename("photo.jpg");
        assert_eq!(base, "photo");
        assert_eq!(ext, ".jpg");
        let (base, ext) = split_filename(".bashrc");
        assert_eq!(base, ".bashrc");
        assert_eq!(ext, "");
    }
}
