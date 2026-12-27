use crate::executor::OutputBuffer;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;

const MAX_SESSION_ID_LEN: usize = 32;
const MAX_TMUX_SESSIONS: usize = 16;
const TMUX_INIT_TIMEOUT: Duration = Duration::from_secs(5);
const TMUX_POLL_INTERVAL: Duration = Duration::from_millis(25);
const TMUX_QUIESCENCE: Duration = Duration::from_millis(350);
const TMUX_INTERACTIVE_IDLE_CAP: Duration = Duration::from_secs(2);
const TMUX_EMPTY_POLL_CAP: Duration = Duration::from_millis(500);
const CAPTURE_HISTORY_LINES: &str = "-10000";

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TmuxStatus {
    Completed,
    Running,
    Closed,
}

#[derive(Clone, Debug, Serialize)]
pub struct TmuxSnapshot {
    pub session: String,
    pub status: TmuxStatus,
    pub stdout: String,
    pub exit_code: Option<i32>,
    pub prompt_detected: bool,
    pub timed_out: bool,
    pub truncated: bool,
    pub session_alive: bool,
    pub cwd: String,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct TmuxSessionSummary {
    pub session: String,
    pub cwd: String,
    pub busy: bool,
    pub last_used_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum TmuxError {
    #[error("invalid tmux session name: {0}")]
    InvalidSession(String),
    #[error("tmux session not found: {0}")]
    NotFound(String),
    #[error("tmux session {session:?} is still busy running a previous command; pass is_input=true, C-c, empty command to poll, or close=true (tail:\n{tail})")]
    Busy { session: String, tail: String },
    #[error("maximum active tmux sessions ({0}) reached; close an unused session first")]
    TooManySessions(usize),
    #[error("tmux binary unavailable or failed: {0}")]
    Backend(String),
}

pub struct TmuxExecuteParams<'a> {
    pub session: Option<&'a str>,
    pub command: &'a str,
    pub timeout: Duration,
    pub cwd: &'a Path,
    pub workspace_root: &'a Path,
    pub shell: &'a str,
    pub max_output_bytes: usize,
    pub is_input: bool,
    pub close: bool,
}

struct SessionInner {
    tmux_name: String,
    logical_name: String,
    cwd: PathBuf,
    workspace_root: PathBuf,
    marker_prefix: String,
    last_prompt_seq: u64,
    last_lines: Vec<String>,
    busy: bool,
    last_activity: Instant,
}

struct TmuxSession {
    inner: AsyncMutex<SessionInner>,
}

#[derive(Default)]
pub struct TmuxManager {
    sessions: StdMutex<HashMap<String, Arc<TmuxSession>>>,
}

impl TmuxManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn execute(&self, params: TmuxExecuteParams<'_>) -> Result<TmuxSnapshot, TmuxError> {
        let started = Instant::now();
        let logical_session = validate_session_id(params.session)?;
        let tmux_name = scoped_tmux_session_name(params.workspace_root, &logical_session);

        if params.close {
            return self
                .close_internal(
                    &tmux_name,
                    &logical_session,
                    params.max_output_bytes,
                    started,
                )
                .await;
        }

        let session_arc = self
            .get_or_create(
                &tmux_name,
                &logical_session,
                params.cwd,
                params.workspace_root,
                params.shell,
            )
            .await?;

        let mut guard = session_arc.inner.lock().await;
        // Re-check pane health before sending anything in case an external process or prior command exited.
        let (pre_lines, pre_dead, pre_dead_status) = match tmux_capture_pane(&guard.tmux_name).await
        {
            Ok(res) => res,
            Err(err) => {
                drop(guard);
                self.remove_entry(&tmux_name);
                return Err(err);
            }
        };

        if pre_dead {
            let delta = compute_delta_lines(&guard.last_lines, &pre_lines);
            let cleaned = clean_dead_pane_lines(&delta);
            let (stdout, truncated) = cap_lines(&cleaned, params.max_output_bytes);
            let cwd = guard.cwd.display().to_string();
            let _ = tmux_kill_session(&guard.tmux_name).await;
            drop(guard);
            self.remove_entry(&tmux_name);
            return Ok(TmuxSnapshot {
                session: logical_session,
                status: TmuxStatus::Closed,
                stdout,
                exit_code: pre_dead_status,
                prompt_detected: false,
                timed_out: false,
                truncated,
                session_alive: false,
                cwd,
                duration_ms: elapsed_ms(started),
            });
        }

        // Check whether a previously running command finished between requests.
        if let Some((_, seq, _)) = latest_ps1_marker(&pre_lines, &guard.marker_prefix) {
            if seq > guard.last_prompt_seq {
                let completed_seq = seq;
                if params.command.is_empty() && !params.is_input {
                    let prev_seq = guard.last_prompt_seq;
                    let delta = extract_completed_output(
                        &pre_lines,
                        &guard.marker_prefix,
                        prev_seq,
                        completed_seq,
                        "",
                    );
                    let ec = latest_ps1_marker(&pre_lines, &guard.marker_prefix).map(|(_, _, e)| e);
                    guard.last_prompt_seq = completed_seq;
                    guard.last_lines = normalize_lines(&pre_lines);
                    guard.busy = false;
                    guard.last_activity = Instant::now();
                    let (stdout, truncated) = cap_lines(&delta, params.max_output_bytes);
                    return Ok(TmuxSnapshot {
                        session: logical_session,
                        status: TmuxStatus::Completed,
                        stdout,
                        exit_code: ec,
                        prompt_detected: true,
                        timed_out: false,
                        truncated,
                        session_alive: true,
                        cwd: guard.cwd.display().to_string(),
                        duration_ms: elapsed_ms(started),
                    });
                }
                guard.last_prompt_seq = completed_seq;
                guard.last_lines = normalize_lines(&pre_lines);
                guard.busy = false;
            }
        }

        let control_key = parse_control_key(params.command, params.is_input);
        if guard.busy && !params.is_input && !params.command.is_empty() && control_key.is_none() {
            let delta = compute_delta_lines(&guard.last_lines, &pre_lines);
            let (tail, _) = cap_lines(&delta, 2048);
            return Err(TmuxError::Busy {
                session: logical_session,
                tail,
            });
        }

        let baseline_lines = normalize_lines(&pre_lines);
        let prev_seq = guard.last_prompt_seq;
        let expect_ps1_completion =
            !guard.busy && !params.is_input && !params.command.is_empty() && control_key.is_none();

        if let Some(key) = control_key {
            tmux_send_key(&guard.tmux_name, key).await?;
        } else if !params.command.is_empty() {
            tmux_send_command(&guard.tmux_name, params.command).await?;
        } else if params.is_input {
            tmux_send_key(&guard.tmux_name, "Enter").await?;
        }
        guard.last_activity = Instant::now();

        // Fast idle poll with empty command does not need to sleep if nothing was sent.
        if params.command.is_empty() && !params.is_input && !guard.busy {
            return Ok(TmuxSnapshot {
                session: logical_session,
                status: TmuxStatus::Completed,
                stdout: String::new(),
                exit_code: Some(0),
                prompt_detected: true,
                timed_out: false,
                truncated: false,
                session_alive: true,
                cwd: guard.cwd.display().to_string(),
                duration_ms: elapsed_ms(started),
            });
        }

        let deadline = started + params.timeout;
        let mut last_seen = baseline_lines.clone();
        let mut saw_change = false;
        let mut last_change_at = Instant::now();
        let interactive_mode = !expect_ps1_completion;

        loop {
            tokio::time::sleep(TMUX_POLL_INTERVAL).await;

            let (curr_raw, dead, dead_status) = tmux_capture_pane(&guard.tmux_name).await?;
            let curr = normalize_lines(&curr_raw);

            if dead {
                let delta = compute_delta_lines(&baseline_lines, &curr);
                let cleaned = clean_dead_pane_lines(&delta);
                let (stdout, truncated) = cap_lines(&cleaned, params.max_output_bytes);
                let cwd = guard.cwd.display().to_string();
                let _ = tmux_kill_session(&guard.tmux_name).await;
                drop(guard);
                self.remove_entry(&tmux_name);
                return Ok(TmuxSnapshot {
                    session: logical_session,
                    status: TmuxStatus::Closed,
                    stdout,
                    exit_code: dead_status,
                    prompt_detected: false,
                    timed_out: false,
                    truncated,
                    session_alive: false,
                    cwd,
                    duration_ms: elapsed_ms(started),
                });
            }

            if let Some((_, seq, ec)) = latest_ps1_marker(&curr, &guard.marker_prefix) {
                if seq > prev_seq {
                    let delta = if expect_ps1_completion {
                        extract_completed_output(
                            &curr,
                            &guard.marker_prefix,
                            prev_seq,
                            seq,
                            params.command,
                        )
                    } else {
                        extract_completed_output(&curr, &guard.marker_prefix, prev_seq, seq, "")
                    };
                    guard.last_prompt_seq = seq;
                    guard.last_lines = curr;
                    guard.busy = false;
                    guard.last_activity = Instant::now();
                    let (stdout, truncated) = cap_lines(&delta, params.max_output_bytes);
                    return Ok(TmuxSnapshot {
                        session: logical_session,
                        status: TmuxStatus::Completed,
                        stdout,
                        exit_code: Some(ec),
                        prompt_detected: true,
                        timed_out: false,
                        truncated,
                        session_alive: true,
                        cwd: guard.cwd.display().to_string(),
                        duration_ms: elapsed_ms(started),
                    });
                }
            }

            if curr != last_seen {
                last_seen = curr;
                saw_change = true;
                last_change_at = Instant::now();
            } else if interactive_mode {
                if saw_change && last_change_at.elapsed() >= TMUX_QUIESCENCE {
                    break;
                }
                let idle_cap = if params.command.is_empty() {
                    params.timeout.min(TMUX_EMPTY_POLL_CAP)
                } else {
                    params.timeout.min(TMUX_INTERACTIVE_IDLE_CAP)
                };
                if !saw_change && started.elapsed() >= idle_cap {
                    break;
                }
            }

            if Instant::now() >= deadline {
                let delta = compute_delta_lines(&baseline_lines, &last_seen);
                guard.last_lines = last_seen;
                guard.busy = true;
                guard.last_activity = Instant::now();
                let (stdout, truncated) = cap_lines(&delta, params.max_output_bytes);
                return Ok(TmuxSnapshot {
                    session: logical_session,
                    status: TmuxStatus::Running,
                    stdout,
                    exit_code: None,
                    prompt_detected: false,
                    timed_out: true,
                    truncated,
                    session_alive: true,
                    cwd: guard.cwd.display().to_string(),
                    duration_ms: elapsed_ms(started),
                });
            }
        }

        // Settled in interactive mode without returning to bash PS1.
        let delta = compute_delta_lines(&baseline_lines, &last_seen);
        guard.last_lines = last_seen;
        guard.busy = true;
        guard.last_activity = Instant::now();
        let (stdout, truncated) = cap_lines(&delta, params.max_output_bytes);
        Ok(TmuxSnapshot {
            session: logical_session,
            status: TmuxStatus::Running,
            stdout,
            exit_code: None,
            prompt_detected: false,
            timed_out: false,
            truncated,
            session_alive: true,
            cwd: guard.cwd.display().to_string(),
            duration_ms: elapsed_ms(started),
        })
    }

    pub async fn kill_session(
        &self,
        workspace_root: &Path,
        session: &str,
        max_output_bytes: usize,
    ) -> Result<TmuxSnapshot, TmuxError> {
        let logical_session = validate_session_id(Some(session))?;
        let tmux_name = scoped_tmux_session_name(workspace_root, &logical_session);
        self.close_internal(
            &tmux_name,
            &logical_session,
            max_output_bytes,
            Instant::now(),
        )
        .await
    }

    pub async fn list_sessions(&self, workspace_root: &Path) -> Vec<TmuxSessionSummary> {
        let arcs: Vec<Arc<TmuxSession>> = {
            let map = self.sessions.lock().unwrap();
            map.values().cloned().collect()
        };

        let mut out = Vec::new();
        for arc in arcs {
            let guard = arc.inner.lock().await;
            if guard.workspace_root == workspace_root {
                out.push(TmuxSessionSummary {
                    session: guard.logical_name.clone(),
                    cwd: guard.cwd.display().to_string(),
                    busy: guard.busy,
                    last_used_ms: elapsed_ms(guard.last_activity),
                });
            }
        }
        out.sort_by(|a, b| a.session.cmp(&b.session));
        out
    }

    pub async fn shutdown_all(&self) {
        let names: Vec<String> = {
            let mut map = self.sessions.lock().unwrap();
            let keys: Vec<String> = map.keys().cloned().collect();
            map.clear();
            keys
        };
        for name in names {
            let _ = tmux_kill_session(&name).await;
        }
    }

    async fn close_internal(
        &self,
        tmux_name: &str,
        logical_session: &str,
        max_output_bytes: usize,
        started: Instant,
    ) -> Result<TmuxSnapshot, TmuxError> {
        let existing = {
            let mut map = self.sessions.lock().unwrap();
            map.remove(tmux_name)
        };

        let Some(arc) = existing else {
            if tmux_has_session(tmux_name).await {
                let _ = tmux_kill_session(tmux_name).await;
                return Ok(TmuxSnapshot {
                    session: logical_session.to_string(),
                    status: TmuxStatus::Closed,
                    stdout: String::new(),
                    exit_code: None,
                    prompt_detected: false,
                    timed_out: false,
                    truncated: false,
                    session_alive: false,
                    cwd: String::new(),
                    duration_ms: elapsed_ms(started),
                });
            }
            return Err(TmuxError::NotFound(logical_session.to_string()));
        };

        let guard = arc.inner.lock().await;
        let (stdout, truncated) = match tmux_capture_pane(&guard.tmux_name).await {
            Ok((curr, _, _)) => {
                let delta = compute_delta_lines(&guard.last_lines, &curr);
                let cleaned = clean_dead_pane_lines(&delta);
                cap_lines(&cleaned, max_output_bytes)
            }
            Err(_) => (String::new(), false),
        };
        let cwd = guard.cwd.display().to_string();
        let _ = tmux_kill_session(&guard.tmux_name).await;

        Ok(TmuxSnapshot {
            session: logical_session.to_string(),
            status: TmuxStatus::Closed,
            stdout,
            exit_code: None,
            prompt_detected: false,
            timed_out: false,
            truncated,
            session_alive: false,
            cwd,
            duration_ms: elapsed_ms(started),
        })
    }

    async fn get_or_create(
        &self,
        tmux_name: &str,
        logical_session: &str,
        cwd: &Path,
        workspace_root: &Path,
        shell: &str,
    ) -> Result<Arc<TmuxSession>, TmuxError> {
        if let Some(existing) = self.get_entry(tmux_name) {
            let alive = {
                let guard = existing.inner.lock().await;
                tmux_has_session(&guard.tmux_name).await
            };
            if alive {
                return Ok(existing);
            }
            self.remove_entry(tmux_name);
        }

        if self.session_count() >= MAX_TMUX_SESSIONS {
            return Err(TmuxError::TooManySessions(MAX_TMUX_SESSIONS));
        }

        // Clean any orphaned tmux session with the same scoped name.
        if tmux_has_session(tmux_name).await {
            let _ = tmux_kill_session(tmux_name).await;
        }

        let nonce = next_session_nonce();
        let marker_prefix = format!("__MH_{nonce}_PS1:");
        tmux_new_session(tmux_name, cwd, shell).await?;

        if let Err(err) = init_session_ps1(tmux_name, &nonce, &marker_prefix).await {
            let _ = tmux_kill_session(tmux_name).await;
            return Err(err);
        }

        let (curr_raw, _, _) = tmux_capture_pane(tmux_name).await?;
        let seq = latest_ps1_marker(&curr_raw, &marker_prefix)
            .map(|(_, s, _)| s)
            .unwrap_or(1);

        let arc = Arc::new(TmuxSession {
            inner: AsyncMutex::new(SessionInner {
                tmux_name: tmux_name.to_string(),
                logical_name: logical_session.to_string(),
                cwd: cwd.to_path_buf(),
                workspace_root: workspace_root.to_path_buf(),
                marker_prefix,
                last_prompt_seq: seq,
                last_lines: normalize_lines(&curr_raw),
                busy: false,
                last_activity: Instant::now(),
            }),
        });

        match self.try_insert_session(tmux_name, Arc::clone(&arc)) {
            Ok(()) => Ok(arc),
            Err(Some(raced)) => {
                let _ = tmux_kill_session(tmux_name).await;
                Ok(raced)
            }
            Err(None) => {
                let _ = tmux_kill_session(tmux_name).await;
                Err(TmuxError::TooManySessions(MAX_TMUX_SESSIONS))
            }
        }
    }

    fn get_entry(&self, tmux_name: &str) -> Option<Arc<TmuxSession>> {
        self.sessions.lock().unwrap().get(tmux_name).cloned()
    }

    fn session_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    fn try_insert_session(
        &self,
        tmux_name: &str,
        arc: Arc<TmuxSession>,
    ) -> Result<(), Option<Arc<TmuxSession>>> {
        let mut map = self.sessions.lock().unwrap();
        if let Some(raced) = map.get(tmux_name).cloned() {
            return Err(Some(raced));
        }
        if map.len() >= MAX_TMUX_SESSIONS {
            return Err(None);
        }
        map.insert(tmux_name.to_string(), arc);
        Ok(())
    }

    fn remove_entry(&self, tmux_name: &str) {
        self.sessions.lock().unwrap().remove(tmux_name);
    }
}

async fn init_session_ps1(
    tmux_name: &str,
    nonce: &str,
    marker_prefix: &str,
) -> Result<(u64, Vec<String>), TmuxError> {
    let _ = tmux_set_option(tmux_name, "history-limit", "10000").await;
    let _ = tmux_set_option(tmux_name, "status", "off").await;
    let _ = tmux_set_option(tmux_name, "remain-on-exit", "on").await;

    let setup_cmd = build_ps1_init_command(nonce);
    tmux_send_command(tmux_name, &setup_cmd).await?;

    let deadline = Instant::now() + TMUX_INIT_TIMEOUT;
    loop {
        tokio::time::sleep(TMUX_POLL_INTERVAL).await;
        let (lines, dead, _) = tmux_capture_pane(tmux_name).await?;
        if dead {
            return Err(TmuxError::Backend(
                "shell exited unexpectedly during session initialization".into(),
            ));
        }
        if let Some((_, seq, _)) = latest_ps1_marker(&lines, marker_prefix) {
            return Ok((seq, normalize_lines(&lines)));
        }
        if Instant::now() >= deadline {
            return Err(TmuxError::Backend(
                "timed out waiting for initial bash PS1 marker".into(),
            ));
        }
    }
}

async fn tmux_cmd(args: &[&str]) -> Result<std::process::Output, TmuxError> {
    let out = Command::new("tmux")
        .args(args)
        .output()
        .await
        .map_err(|e| TmuxError::Backend(format!("failed to invoke tmux: {e}")))?;
    Ok(out)
}

async fn tmux_has_session(tmux_name: &str) -> bool {
    match tmux_cmd(&["has-session", "-t", tmux_name]).await {
        Ok(out) => out.status.success(),
        Err(_) => false,
    }
}

async fn tmux_new_session(tmux_name: &str, cwd: &Path, shell: &str) -> Result<(), TmuxError> {
    let bash_bin = if shell.ends_with("bash") {
        shell
    } else {
        "/bin/bash"
    };
    let cwd_str = cwd.to_string_lossy();
    let out = Command::new("tmux")
        .args([
            "new-session",
            "-d",
            "-s",
            tmux_name,
            "-x",
            "200",
            "-y",
            "50",
            "-c",
            cwd_str.as_ref(),
            "env",
            "TERM=dumb",
            "PAGER=cat",
            "GIT_PAGER=cat",
            "HISTFILE=/dev/null",
            bash_bin,
            "--norc",
            "--noprofile",
            "-i",
        ])
        .output()
        .await
        .map_err(|e| TmuxError::Backend(format!("failed to spawn tmux session: {e}")))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(TmuxError::Backend(format!(
            "tmux new-session failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

async fn tmux_set_option(tmux_name: &str, opt: &str, val: &str) -> Result<(), TmuxError> {
    let out = tmux_cmd(&["set-option", "-t", tmux_name, opt, val]).await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(TmuxError::Backend(format!(
            "tmux set-option {opt} failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

async fn tmux_send_key(tmux_name: &str, key: &str) -> Result<(), TmuxError> {
    let out = tmux_cmd(&["send-keys", "-t", tmux_name, key]).await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(TmuxError::Backend(format!(
            "tmux send-keys failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

async fn tmux_send_command(tmux_name: &str, command: &str) -> Result<(), TmuxError> {
    let normalized = command.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    for line in lines {
        if !line.is_empty() {
            let out = Command::new("tmux")
                .args(["send-keys", "-l", "-t", tmux_name, "--", line])
                .output()
                .await
                .map_err(|e| TmuxError::Backend(format!("tmux send-keys failed: {e}")))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                return Err(TmuxError::Backend(format!(
                    "tmux send-keys failed: {}",
                    stderr.trim()
                )));
            }
        }
        tmux_send_key(tmux_name, "Enter").await?;
    }
    Ok(())
}

async fn tmux_capture_pane(tmux_name: &str) -> Result<(Vec<String>, bool, Option<i32>), TmuxError> {
    let state_out = tmux_cmd(&[
        "display-message",
        "-p",
        "-t",
        tmux_name,
        "#{pane_dead}|#{pane_dead_status}",
    ])
    .await?;
    if !state_out.status.success() {
        let stderr = String::from_utf8_lossy(&state_out.stderr);
        return Err(TmuxError::Backend(format!(
            "tmux display-message failed: {}",
            stderr.trim()
        )));
    }

    let state_str = String::from_utf8_lossy(&state_out.stdout);
    let mut parts = state_str.trim().splitn(2, '|');
    let dead = parts.next().unwrap_or("") == "1";
    let dead_status = parts
        .next()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|_| dead);

    let cap_out = tmux_cmd(&[
        "capture-pane",
        "-p",
        "-J",
        "-S",
        CAPTURE_HISTORY_LINES,
        "-t",
        tmux_name,
    ])
    .await?;
    if !cap_out.status.success() {
        let stderr = String::from_utf8_lossy(&cap_out.stderr);
        return Err(TmuxError::Backend(format!(
            "tmux capture-pane failed: {}",
            stderr.trim()
        )));
    }

    let text = String::from_utf8_lossy(&cap_out.stdout);
    let lines: Vec<String> = text.lines().map(ToString::to_string).collect();
    Ok((lines, dead, dead_status))
}

async fn tmux_kill_session(tmux_name: &str) -> Result<(), TmuxError> {
    let _ = tmux_cmd(&["kill-session", "-t", tmux_name]).await?;
    Ok(())
}

pub fn validate_session_id(raw: Option<&str>) -> Result<String, TmuxError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok("default".to_string());
    };
    if val.len() > MAX_SESSION_ID_LEN
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TmuxError::InvalidSession(val.to_string()));
    }
    Ok(val.to_string())
}

pub fn scoped_tmux_session_name(workspace_root: &Path, logical_session: &str) -> String {
    let hash = fnv1a_64(workspace_root.to_string_lossy().as_bytes());
    format!("mcphub_{hash:016x}_{logical_session}")
}

fn next_session_nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let mut bytes = [0u8; 24];
    bytes[..8].copy_from_slice(&nanos.to_le_bytes());
    bytes[8..16].copy_from_slice(&seq.to_le_bytes());
    bytes[16..24].copy_from_slice(&pid.to_le_bytes());
    let mixed = fnv1a_64(&bytes);
    format!("{:012x}", mixed & 0x0000_ffff_ffff_ffff)
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

pub fn build_ps1_init_command(nonce: &str) -> String {
    format!(
        "set +H; bind 'set enable-bracketed-paste off' 2>/dev/null || true; __mh_seq=0; __mh_ec=0; PROMPT_COMMAND='__mh_ec=$?; __mh_seq=$((__mh_seq+1))'; PS1=$'\\n__MH_{nonce}_PS1:${{__mh_seq}}:${{__mh_ec}}__\\n'; PS2=''"
    )
}

pub fn parse_ps1_marker(line: &str, prefix: &str) -> Option<(u64, i32)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix(prefix)?;
    let inner = rest.strip_suffix("__")?;
    let (seq_str, ec_str) = inner.split_once(':')?;
    if seq_str.is_empty() || !seq_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = seq_str.parse::<u64>().ok()?;
    let ec = ec_str.parse::<i32>().ok()?;
    Some((seq, ec))
}

pub fn latest_ps1_marker(lines: &[String], prefix: &str) -> Option<(usize, u64, i32)> {
    for (idx, line) in lines.iter().enumerate().rev() {
        if let Some((seq, ec)) = parse_ps1_marker(line, prefix) {
            return Some((idx, seq, ec));
        }
    }
    None
}

pub fn parse_control_key(cmd: &str, is_input: bool) -> Option<&'static str> {
    let trimmed = cmd.trim();
    match trimmed {
        "C-c" | "^C" | "\\x03" => return Some("C-c"),
        "C-d" | "^D" | "\\x04" => return Some("C-d"),
        "C-z" | "^Z" | "\\x1a" => return Some("C-z"),
        "C-l" | "^L" => return Some("C-l"),
        "C-\\" => return Some("C-\\"),
        _ => {}
    }
    if is_input {
        match trimmed {
            "Enter" => return Some("Enter"),
            "Tab" => return Some("Tab"),
            "BSpace" => return Some("BSpace"),
            "Escape" => return Some("Escape"),
            "Up" => return Some("Up"),
            "Down" => return Some("Down"),
            "Left" => return Some("Left"),
            "Right" => return Some("Right"),
            _ => {}
        }
    }
    None
}

pub fn extract_completed_output(
    lines: &[String],
    prefix: &str,
    prev_seq: u64,
    new_seq: u64,
    sent_command: &str,
) -> Vec<String> {
    let Some(end_idx) = lines
        .iter()
        .rposition(|l| parse_ps1_marker(l, prefix).is_some_and(|(s, _)| s == new_seq))
    else {
        return normalize_lines(lines);
    };

    let start_idx = lines[..end_idx]
        .iter()
        .rposition(|l| parse_ps1_marker(l, prefix).is_some_and(|(s, _)| s == prev_seq))
        .map(|idx| idx + 1)
        .unwrap_or(0);

    let mut slice: Vec<String> = lines[start_idx..end_idx].to_vec();
    while slice.first().is_some_and(|l| l.trim().is_empty()) {
        slice.remove(0);
    }

    if !sent_command.trim().is_empty() {
        let sent_lines: Vec<&str> = sent_command
            .split('\n')
            .map(|l| l.trim_end_matches('\r'))
            .collect();
        if !sent_lines.is_empty() && slice.len() >= sent_lines.len() {
            let matches_echo = sent_lines
                .iter()
                .zip(slice.iter())
                .all(|(expected, actual)| actual.trim() == expected.trim());
            if matches_echo {
                slice.drain(..sent_lines.len());
            }
        }
    }

    normalize_lines(&slice)
}

pub fn compute_delta_lines(prev: &[String], curr: &[String]) -> Vec<String> {
    let prev_t = normalize_lines(prev);
    let curr_t = normalize_lines(curr);

    if prev_t.is_empty() {
        return curr_t;
    }
    if curr_t.is_empty() {
        return Vec::new();
    }

    let max_k = prev_t.len().min(curr_t.len());
    for k in (1..=max_k).rev() {
        if curr_t[..k] == prev_t[prev_t.len() - k..] {
            return curr_t[k..].to_vec();
        }
    }

    // Interactive prompts (e.g. `>>> ` or `msf6 > `) get overwritten in place when input is typed.
    let prev_head = &prev_t[..prev_t.len() - 1];
    let last_prompt = prev_t[prev_t.len() - 1].trim_end();
    if !last_prompt.is_empty() {
        let max_head_k = prev_head.len().min(curr_t.len().saturating_sub(1));
        for k in (0..=max_head_k).rev() {
            if k == 0 && !prev_head.is_empty() {
                continue;
            }
            if curr_t[..k] == prev_head[prev_head.len() - k..] && curr_t[k].starts_with(last_prompt)
            {
                return curr_t[k..].to_vec();
            }
        }
    }

    curr_t
}

fn clean_dead_pane_lines(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter(|l| !l.starts_with("Pane is dead"))
        .cloned()
        .collect()
}

fn normalize_lines(lines: &[String]) -> Vec<String> {
    let mut end = lines.len();
    while end > 0 && lines[end - 1].trim().is_empty() {
        end -= 1;
    }
    lines[..end].to_vec()
}

fn cap_lines(lines: &[String], max_bytes: usize) -> (String, bool) {
    let mut buf = OutputBuffer::default();
    let joined = lines.join("\n");
    buf.push_capped(joined.as_bytes(), max_bytes);
    buf.render(max_bytes)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_session_ids_and_scopes_by_workspace() {
        assert_eq!(validate_session_id(None).unwrap(), "default");
        assert_eq!(validate_session_id(Some("   ")).unwrap(), "default");
        assert_eq!(
            validate_session_id(Some("msf-1_alpha")).unwrap(),
            "msf-1_alpha"
        );

        for bad in ["a:0", "a.b", "../x", "a/b", "has space", &"x".repeat(33)] {
            assert!(
                validate_session_id(Some(bad)).is_err(),
                "expected {bad:?} to fail"
            );
        }

        let n1 = scoped_tmux_session_name(Path::new("/workspace/engagement-alpha"), "msf");
        let n2 = scoped_tmux_session_name(Path::new("/workspace/engagement-beta"), "msf");
        assert_ne!(n1, n2);
        assert!(n1.starts_with("mcphub_") && n1.ends_with("_msf"));
    }

    #[test]
    fn parses_ps1_markers_and_ignores_setup_command_echo() {
        let nonce = "a1b2c3d4e5f6";
        let prefix = format!("__MH_{nonce}_PS1:");
        let setup = build_ps1_init_command(nonce);
        assert!(parse_ps1_marker(&setup, &prefix).is_none());

        let lines = vec![
            setup,
            String::new(),
            format!("__MH_{nonce}_PS1:1:0__"),
            "echo hi && false".to_string(),
            "hi".to_string(),
            String::new(),
            format!("__MH_{nonce}_PS1:2:1__"),
        ];

        let latest = latest_ps1_marker(&lines, &prefix);
        assert_eq!(latest, Some((6, 2, 1)));

        let out = extract_completed_output(&lines, &prefix, 1, 2, "echo hi && false");
        assert_eq!(out, vec!["hi".to_string()]);
    }

    #[test]
    fn computes_delta_across_repl_prompt_mutations_and_caps_output() {
        let prev = vec!["Python 3.12".to_string(), ">>> ".to_string()];
        let curr = vec![
            "Python 3.12".to_string(),
            ">>> print(42)".to_string(),
            "42".to_string(),
            ">>> ".to_string(),
        ];

        let delta = compute_delta_lines(&prev, &curr);
        assert_eq!(
            delta,
            vec![
                ">>> print(42)".to_string(),
                "42".to_string(),
                ">>> ".to_string(),
            ]
        );

        let (text, truncated) = cap_lines(&delta, 8);
        assert!(truncated);
        assert!(text.contains("truncated at 8 bytes"));
    }

    #[test]
    fn maps_control_keys() {
        assert_eq!(parse_control_key("C-c", false), Some("C-c"));
        assert_eq!(parse_control_key("^D", false), Some("C-d"));
        assert_eq!(parse_control_key("Enter", false), None);
        assert_eq!(parse_control_key("Enter", true), Some("Enter"));
        assert_eq!(parse_control_key("echo hi", true), None);
    }
}
