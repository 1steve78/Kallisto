use serde::Serialize;
use std::collections::VecDeque;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::watch;

const POST_KILL_DRAIN_GRACE: Duration = Duration::from_millis(500);
const MAX_TRACKED_COMMANDS: usize = 256;

#[derive(Clone, Debug)]
pub struct ExecConfig {
    pub shell: String,
    pub shell_flag: String,
    pub default_timeout: Duration,
    pub max_timeout: Duration,
    pub max_output_bytes: usize,
}

impl Default for ExecConfig {
    fn default() -> Self {
        #[cfg(windows)]
        let (shell, shell_flag) = ("cmd".to_string(), "/C".to_string());
        #[cfg(not(windows))]
        let (shell, shell_flag) = ("/bin/bash".to_string(), "-c".to_string());

        Self {
            shell,
            shell_flag,
            default_timeout: Duration::from_secs(30),
            max_timeout: Duration::from_secs(300),
            max_output_bytes: 64 * 1024, // 64 KiB per stream
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandStatus {
    Running,
    Completed,
    Failed,
    TimedOut,
    Killed,
}

#[derive(Clone, Debug, Serialize)]
pub struct CommandSnapshot {
    pub command_id: String,
    pub status: CommandStatus,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    pub duration_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("failed to spawn command: {0}")]
    Spawn(#[from] std::io::Error),
}

#[derive(Default)]
pub(crate) struct OutputBuffer {
    bytes: Vec<u8>,
    truncated: bool,
}

impl OutputBuffer {
    pub(crate) fn push_capped(&mut self, chunk: &[u8], max_bytes: usize) {
        if self.bytes.len() < max_bytes {
            let remaining = max_bytes - self.bytes.len();
            let take = chunk.len().min(remaining);
            self.bytes.extend_from_slice(&chunk[..take]);
            if take < chunk.len() {
                self.truncated = true;
            }
        } else if !chunk.is_empty() {
            self.truncated = true;
        }
    }

    pub(crate) fn render(&self, max_bytes: usize) -> (String, bool) {
        let mut text = String::from_utf8_lossy(&self.bytes).into_owned();
        if self.truncated {
            text.push_str(&format!("\n... [output truncated at {} bytes]", max_bytes));
        }
        (text, self.truncated)
    }
}

struct CommandRuntimeState {
    status: CommandStatus,
    exit_code: Option<i32>,
    timed_out: bool,
    duration_ms: Option<u64>,
}

pub struct TrackedCommand {
    id: String,
    started: Instant,
    max_output_bytes: usize,
    stdout: Arc<Mutex<OutputBuffer>>,
    stderr: Arc<Mutex<OutputBuffer>>,
    state: Mutex<CommandRuntimeState>,
    kill_tx: watch::Sender<bool>,
    done_tx: watch::Sender<bool>,
}

impl TrackedCommand {
    pub fn snapshot(&self) -> CommandSnapshot {
        let (stdout, out_trunc) = self.stdout.lock().unwrap().render(self.max_output_bytes);
        let (stderr, err_trunc) = self.stderr.lock().unwrap().render(self.max_output_bytes);
        let state = self.state.lock().unwrap();
        let duration_ms = state.duration_ms.unwrap_or_else(|| {
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
        });

        CommandSnapshot {
            command_id: self.id.clone(),
            status: state.status,
            stdout,
            stderr,
            exit_code: state.exit_code,
            timed_out: state.timed_out,
            truncated: out_trunc || err_trunc,
            duration_ms,
        }
    }

    pub async fn wait_finished(&self) -> CommandSnapshot {
        let mut rx = self.done_tx.subscribe();
        if !*rx.borrow() {
            let _ = rx.changed().await;
        }
        self.snapshot()
    }

    pub async fn kill(&self) -> CommandSnapshot {
        let _ = self.kill_tx.send(true);
        let mut rx = self.done_tx.subscribe();
        if !*rx.borrow() {
            let _ = tokio::time::timeout(Duration::from_secs(3), rx.changed()).await;
        }
        self.snapshot()
    }
}

#[derive(Default)]
pub struct CommandRegistry {
    next_id: AtomicU64,
    entries: Mutex<VecDeque<(String, Arc<TrackedCommand>)>>,
}

impl CommandRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Spawns `command` inside `cwd` using `cfg` and tracks it in the registry until evicted.
    pub fn spawn_tracked(
        &self,
        command: &str,
        cwd: &Path,
        timeout: Duration,
        cfg: &ExecConfig,
    ) -> Result<Arc<TrackedCommand>, ExecError> {
        let started = Instant::now();
        let id_num = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let command_id = format!("cmd-{id_num}");

        let mut cmd = Command::new(&cfg.shell);
        cmd.arg(&cfg.shell_flag)
            .arg(command)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                // Isolate the shell and descendants into their own process group so timeout
                // or explicit kill cleans up pipelines/background children holding pipes open.
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;
        let pid = child.id();
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let (kill_tx, mut kill_rx) = watch::channel(false);
        let (done_tx, _) = watch::channel(false);

        let stdout_buf = Arc::new(Mutex::new(OutputBuffer::default()));
        let stderr_buf = Arc::new(Mutex::new(OutputBuffer::default()));

        let tracked = Arc::new(TrackedCommand {
            id: command_id.clone(),
            started,
            max_output_bytes: cfg.max_output_bytes,
            stdout: Arc::clone(&stdout_buf),
            stderr: Arc::clone(&stderr_buf),
            state: Mutex::new(CommandRuntimeState {
                status: CommandStatus::Running,
                exit_code: None,
                timed_out: false,
                duration_ms: None,
            }),
            kill_tx,
            done_tx,
        });

        self.insert_bounded(command_id, Arc::clone(&tracked));

        let cap = cfg.max_output_bytes;
        let mut stdout_task =
            tokio::spawn(async move { read_into_buffer(stdout_pipe, stdout_buf, cap).await });
        let mut stderr_task =
            tokio::spawn(async move { read_into_buffer(stderr_pipe, stderr_buf, cap).await });

        let driver_tracked = Arc::clone(&tracked);
        tokio::spawn(async move {
            enum Termination {
                Exited(Result<std::process::ExitStatus, std::io::Error>),
                TimedOut,
                Killed,
            }

            let termination = tokio::select! {
                res = child.wait() => Termination::Exited(res),
                _ = tokio::time::sleep(timeout) => Termination::TimedOut,
                _ = wait_for_kill(&mut kill_rx) => Termination::Killed,
            };

            let force_killed = !matches!(termination, Termination::Exited(_));
            if force_killed {
                kill_process_tree(pid).await;
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            }

            join_reader(&mut stdout_task, force_killed).await;
            join_reader(&mut stderr_task, force_killed).await;

            let duration_ms =
                u64::try_from(driver_tracked.started.elapsed().as_millis()).unwrap_or(u64::MAX);

            let (status, exit_code, timed_out) = match termination {
                Termination::TimedOut => (CommandStatus::TimedOut, Some(124), true),
                Termination::Killed => (CommandStatus::Killed, Some(137), false),
                Termination::Exited(Ok(st)) => {
                    let code = extract_exit_code(&st);
                    let status = if code == 0 {
                        CommandStatus::Completed
                    } else {
                        CommandStatus::Failed
                    };
                    (status, Some(code), false)
                }
                Termination::Exited(Err(_)) => (CommandStatus::Failed, Some(-1), false),
            };

            {
                let mut state = driver_tracked.state.lock().unwrap();
                state.status = status;
                state.exit_code = exit_code;
                state.timed_out = timed_out;
                state.duration_ms = Some(duration_ms);
            }
            let _ = driver_tracked.done_tx.send(true);
        });

        Ok(tracked)
    }

    pub fn get(&self, id: &str) -> Option<Arc<TrackedCommand>> {
        let entries = self.entries.lock().unwrap();
        entries
            .iter()
            .rev()
            .find(|(entry_id, _)| entry_id == id)
            .map(|(_, cmd)| Arc::clone(cmd))
    }

    fn insert_bounded(&self, id: String, cmd: Arc<TrackedCommand>) {
        let mut entries = self.entries.lock().unwrap();
        entries.push_back((id, cmd));

        while entries.len() > MAX_TRACKED_COMMANDS {
            if let Some(pos) = entries
                .iter()
                .position(|(_, entry)| entry.state.lock().unwrap().status != CommandStatus::Running)
            {
                entries.remove(pos);
            } else {
                break;
            }
        }
    }
}

/// Runs `command` inside `cwd` to completion (or timeout) and returns its final snapshot.
#[allow(dead_code)]
pub async fn run_command(
    registry: &CommandRegistry,
    command: &str,
    cwd: &Path,
    timeout: Duration,
    cfg: &ExecConfig,
) -> Result<CommandSnapshot, ExecError> {
    let tracked = registry.spawn_tracked(command, cwd, timeout, cfg)?;
    Ok(tracked.wait_finished().await)
}

async fn wait_for_kill(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn join_reader(handle: &mut tokio::task::JoinHandle<()>, force_killed: bool) {
    if !force_killed {
        let _ = handle.await;
        return;
    }

    if tokio::time::timeout(POST_KILL_DRAIN_GRACE, &mut *handle)
        .await
        .is_err()
    {
        handle.abort();
    }
}

async fn read_into_buffer<R: AsyncRead + Unpin>(
    mut reader: Option<R>,
    buf: Arc<Mutex<OutputBuffer>>,
    max_bytes: usize,
) {
    let Some(mut r) = reader.take() else {
        return;
    };

    let mut chunk = [0u8; 4096];
    loop {
        match r.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                buf.lock().unwrap().push_capped(&chunk[..n], max_bytes);
            }
            Err(_) => break,
        }
    }
}

#[cfg(unix)]
async fn kill_process_tree(pid: Option<u32>) {
    if let Some(p) = pid {
        unsafe {
            libc::kill(-(p as libc::pid_t), libc::SIGKILL);
        }
    }
}

#[cfg(windows)]
async fn kill_process_tree(pid: Option<u32>) {
    if let Some(p) = pid {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &p.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
}

#[cfg(unix)]
fn extract_exit_code(status: &std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| status.signal().map(|sig| 128 + sig).unwrap_or(-1))
}

#[cfg(not(unix))]
fn extract_exit_code(status: &std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_cwd() -> TempDirGuard {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("exec_test_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&dir).unwrap();
        TempDirGuard(dir)
    }

    #[tokio::test]
    async fn runs_command_and_captures_exit_code_and_streams() {
        let dir = temp_cwd();
        let cfg = ExecConfig::default();
        let reg = CommandRegistry::new();

        #[cfg(windows)]
        let cmd = "echo hello_out & echo hello_err 1>&2 & exit /b 7";
        #[cfg(not(windows))]
        let cmd = "echo hello_out; echo hello_err >&2; exit 7";

        let out = run_command(&reg, cmd, &dir.0, Duration::from_secs(5), &cfg)
            .await
            .unwrap();
        assert!(!out.timed_out);
        assert!(!out.truncated);
        assert_eq!(out.status, CommandStatus::Failed);
        assert_eq!(out.exit_code, Some(7));
        assert!(out.stdout.contains("hello_out"), "stdout={:?}", out.stdout);
        assert!(out.stderr.contains("hello_err"), "stderr={:?}", out.stderr);
    }

    #[tokio::test]
    async fn enforces_output_cap_and_marks_truncated() {
        let dir = temp_cwd();
        let reg = CommandRegistry::new();
        let cfg = ExecConfig {
            max_output_bytes: 32,
            ..ExecConfig::default()
        };

        #[cfg(windows)]
        let cmd = "echo 01234567890123456789012345678901234567890123456789";
        #[cfg(not(windows))]
        let cmd = "printf '0123456789%.0s' 1 2 3 4 5 6";

        let out = run_command(&reg, cmd, &dir.0, Duration::from_secs(5), &cfg)
            .await
            .unwrap();
        assert!(out.truncated);
        assert!(out.stdout.contains("[output truncated at 32 bytes]"));
    }

    #[tokio::test]
    async fn kills_timed_out_command_and_reports_partial_output() {
        let dir = temp_cwd();
        let reg = CommandRegistry::new();
        let cfg = ExecConfig::default();

        #[cfg(windows)]
        let cmd = "echo started & ping -n 6 127.0.0.1 >nul";
        #[cfg(not(windows))]
        let cmd = "echo started; sleep 5";

        let out = run_command(&reg, cmd, &dir.0, Duration::from_millis(250), &cfg)
            .await
            .unwrap();
        assert!(out.timed_out);
        assert_eq!(out.status, CommandStatus::TimedOut);
        assert_eq!(out.exit_code, Some(124));
        assert!(out.stdout.contains("started"), "stdout={:?}", out.stdout);
    }

    #[tokio::test]
    async fn tracks_background_command_and_supports_kill() {
        let dir = temp_cwd();
        let reg = CommandRegistry::new();
        let cfg = ExecConfig::default();

        #[cfg(windows)]
        let cmd = "echo bg_running & ping -n 10 127.0.0.1 >nul";
        #[cfg(not(windows))]
        let cmd = "echo bg_running; sleep 10";

        let tracked = reg
            .spawn_tracked(cmd, &dir.0, Duration::from_secs(10), &cfg)
            .unwrap();
        let initial = tracked.snapshot();
        assert_eq!(initial.status, CommandStatus::Running);
        assert_eq!(initial.exit_code, None);

        tokio::time::sleep(Duration::from_millis(150)).await;
        let killed = tracked.kill().await;
        assert_eq!(killed.status, CommandStatus::Killed);
        assert_eq!(killed.exit_code, Some(137));
        assert!(
            killed.stdout.contains("bg_running"),
            "stdout={:?}",
            killed.stdout
        );
    }
}
