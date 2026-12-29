mod executor;
mod tmux;
mod workspace;

use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use executor::{CommandRegistry, CommandSnapshot, ExecConfig};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tmux::{TmuxError, TmuxExecuteParams, TmuxManager, TmuxSessionSummary, TmuxSnapshot};
use tracing::{info, warn};
use workspace::{Workspace, WorkspaceError};

const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_TMUX_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
struct AppState {
    workspace: Workspace,
    exec_cfg: ExecConfig,
    commands: Arc<CommandRegistry>,
    tmux: Arc<TmuxManager>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    workspace: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn: Option<VpnHealth>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct VpnHealth {
    configured: bool,
    connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    routes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Deserialize)]
struct ExecuteRequest {
    command: String,
    timeout: Option<u64>,
    cwd: Option<String>,
    engagement: Option<String>,
    #[serde(default)]
    background: bool,
}

#[derive(Deserialize)]
struct TmuxExecuteRequest {
    session: Option<String>,
    #[serde(default)]
    command: String,
    timeout: Option<u64>,
    cwd: Option<String>,
    engagement: Option<String>,
    #[serde(default)]
    is_input: bool,
    #[serde(default)]
    close: bool,
}

#[derive(Deserialize, Default)]
struct TmuxScopeQuery {
    engagement: Option<String>,
}

#[derive(Serialize)]
struct TmuxListResponse {
    sessions: Vec<TmuxSessionSummary>,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
    code: &'static str,
}

enum ApiError {
    BadRequest(&'static str, String),
    Forbidden(&'static str, String),
    NotFound(&'static str, String),
    Conflict(&'static str, String),
    TooManyRequests(&'static str, String),
    ServiceUnavailable(String),
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, msg) = match self {
            ApiError::BadRequest(c, m) => (StatusCode::BAD_REQUEST, c, m),
            ApiError::Forbidden(c, m) => (StatusCode::FORBIDDEN, c, m),
            ApiError::NotFound(c, m) => (StatusCode::NOT_FOUND, c, m),
            ApiError::Conflict(c, m) => (StatusCode::CONFLICT, c, m),
            ApiError::TooManyRequests(c, m) => (StatusCode::TOO_MANY_REQUESTS, c, m),
            ApiError::ServiceUnavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, "unhealthy", m),
            ApiError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error", m),
        };
        (status, Json(ErrorBody { error: msg, code })).into_response()
    }
}

fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/execute", post(execute))
        .route("/commands/{id}", get(command_status))
        .route("/commands/{id}/kill", post(kill_command))
        .route("/execute_tmux", post(execute_tmux))
        .route("/tmux/sessions", get(list_tmux_sessions))
        .route("/tmux/sessions/{session}/kill", post(kill_tmux_session))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "sandbox_worker=info".into()),
        )
        .json()
        .init();

    let workspace_root =
        std::env::var("SANDBOX_WORKSPACE").unwrap_or_else(|_| "/workspace".to_string());
    let listen_addr: SocketAddr = std::env::var("SANDBOX_LISTEN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()?;

    let mut exec_cfg = ExecConfig::default();
    if let Ok(shell) = std::env::var("SANDBOX_SHELL") {
        if !shell.trim().is_empty() {
            exec_cfg.shell = shell;
        }
    }
    if let Ok(flag) = std::env::var("SANDBOX_SHELL_FLAG") {
        if !flag.trim().is_empty() {
            exec_cfg.shell_flag = flag;
        }
    }
    if let Ok(cap) = std::env::var("SANDBOX_MAX_OUTPUT_BYTES") {
        exec_cfg.max_output_bytes = cap.parse()?;
    }
    if let Ok(def_t) = std::env::var("SANDBOX_DEFAULT_TIMEOUT_SECS") {
        exec_cfg.default_timeout = Duration::from_secs(def_t.parse()?);
    }
    if let Ok(max_t) = std::env::var("SANDBOX_MAX_TIMEOUT_SECS") {
        exec_cfg.max_timeout = Duration::from_secs(max_t.parse()?);
    }

    let workspace = Workspace::new(&workspace_root)?;
    info!(
        workspace = %workspace.root().display(),
        listen = %listen_addr,
        "starting sandbox-worker"
    );

    let state = Arc::new(AppState {
        workspace,
        exec_cfg,
        commands: Arc::new(CommandRegistry::new()),
        tmux: Arc::new(TmuxManager::new()),
    });
    let app = build_router(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    state.tmux.shutdown_all().await;

    Ok(())
}

fn resolve_timeout(
    cfg: &ExecConfig,
    requested_secs: Option<u64>,
    default_timeout: Duration,
) -> Result<Duration, ApiError> {
    match requested_secs {
        None => Ok(default_timeout),
        Some(0) => Err(ApiError::BadRequest(
            "invalid_timeout",
            "timeout must be greater than 0 seconds".into(),
        )),
        Some(secs) => {
            let requested = Duration::from_secs(secs);
            if requested > cfg.max_timeout {
                return Err(ApiError::BadRequest(
                    "timeout_exceeds_limit",
                    format!(
                        "timeout {}s exceeds max {}s",
                        secs,
                        cfg.max_timeout.as_secs()
                    ),
                ));
            }
            Ok(requested)
        }
    }
}

fn resolve_engagement_workspace(
    base: &Workspace,
    engagement: Option<&str>,
) -> Result<Workspace, ApiError> {
    match engagement.map(str::trim).filter(|s| !s.is_empty()) {
        Some(eng_id) => base.resolve_engagement(eng_id).map_err(|err| {
            warn!(error = %err, engagement = eng_id, "rejected engagement workspace");
            match err {
                WorkspaceError::PathEscapesRoot(_) => {
                    ApiError::Forbidden("path_escapes_workspace", err.to_string())
                }
                WorkspaceError::InvalidEngagement(_) => {
                    ApiError::BadRequest("invalid_engagement", err.to_string())
                }
                other => ApiError::Internal(other.to_string()),
            }
        }),
        None => Ok(base.clone()),
    }
}

fn resolve_scoped_cwd(
    base: &Workspace,
    engagement: Option<&str>,
    cwd: Option<&str>,
) -> Result<(Workspace, PathBuf), ApiError> {
    let scoped = resolve_engagement_workspace(base, engagement)?;
    let resolved_cwd = scoped.resolve_cwd(cwd).map_err(|err| {
        warn!(error = %err, requested_cwd = ?cwd, "rejected cwd");
        match err {
            WorkspaceError::PathEscapesRoot(_) => {
                ApiError::Forbidden("path_escapes_workspace", err.to_string())
            }
            WorkspaceError::InvalidCwd(_) | WorkspaceError::EmptyPath => {
                ApiError::BadRequest("invalid_cwd", err.to_string())
            }
            other => ApiError::Internal(other.to_string()),
        }
    })?;
    Ok((scoped, resolved_cwd))
}

fn map_tmux_error(err: TmuxError) -> ApiError {
    match err {
        TmuxError::InvalidSession(msg) => ApiError::BadRequest("invalid_session", msg),
        TmuxError::NotFound(s) => {
            ApiError::NotFound("session_not_found", format!("unknown tmux session: {s}"))
        }
        TmuxError::Busy { .. } => ApiError::Conflict("session_busy", err.to_string()),
        TmuxError::TooManySessions(_) => {
            ApiError::TooManyRequests("too_many_sessions", err.to_string())
        }
        TmuxError::Backend(msg) => ApiError::Internal(msg),
    }
}

async fn healthz(
    State(state): State<Arc<AppState>>,
) -> Result<(StatusCode, Json<HealthResponse>), ApiError> {
    let root = state.workspace.root();
    match std::fs::metadata(root) {
        Ok(meta) if meta.is_dir() => {
            let vpn = check_vpn_health();
            let unhealthy_vpn = vpn
                .as_ref()
                .is_some_and(|status| status.configured && !status.connected);
            let (status_code, status_label) = if unhealthy_vpn {
                (StatusCode::SERVICE_UNAVAILABLE, "unhealthy")
            } else {
                (StatusCode::OK, "ok")
            };
            Ok((
                status_code,
                Json(HealthResponse {
                    status: status_label,
                    workspace: root.display().to_string(),
                    vpn,
                }),
            ))
        }
        Ok(_) => Err(ApiError::ServiceUnavailable(
            "workspace root is no longer a directory".into(),
        )),
        Err(e) => Err(ApiError::ServiceUnavailable(format!(
            "workspace root unavailable: {e}"
        ))),
    }
}

fn check_vpn_health() -> Option<VpnHealth> {
    let config_path = std::env::var("HTB_OVPN_CONFIG").ok()?;
    let trimmed = config_path.trim();
    if trimmed.is_empty() {
        return None;
    }

    Some(inspect_vpn_health(
        std::path::Path::new("/run/openvpn.pid"),
        std::path::Path::new("/run/openvpn.log"),
    ))
}

#[cfg(unix)]
fn inspect_vpn_health(pid_path: &std::path::Path, log_path: &std::path::Path) -> VpnHealth {
    let pid_alive = is_pid_alive(pid_path);
    let iface_info = detect_vpn_interface();
    let (interface, ip) = match iface_info {
        Some((iface, cidr)) => (Some(iface), Some(cidr)),
        None => (None, None),
    };
    let routes = interface
        .as_deref()
        .map(detect_vpn_routes)
        .unwrap_or_default();
    let init_completed = std::fs::read_to_string(log_path)
        .map(|body| body.contains("Initialization Sequence Completed"))
        .unwrap_or(false);
    let has_via_route = routes.iter().any(|r| r.contains(" via "));

    let (connected, error) = if !pid_alive {
        (
            false,
            Some("OpenVPN daemon is not running (/run/openvpn.pid missing or exited)".to_string()),
        )
    } else if interface.is_none() || ip.is_none() {
        (
            false,
            Some("no active tun/tap interface with an IPv4 address found".to_string()),
        )
    } else if !init_completed && !has_via_route {
        (
            false,
            Some("OpenVPN tunnel initialization/routes have not completed".to_string()),
        )
    } else {
        (true, None)
    };

    VpnHealth {
        configured: true,
        connected,
        interface,
        ip,
        routes,
        error,
    }
}

#[cfg(not(unix))]
fn inspect_vpn_health(_pid_path: &std::path::Path, _log_path: &std::path::Path) -> VpnHealth {
    VpnHealth {
        configured: true,
        connected: false,
        interface: None,
        ip: None,
        routes: Vec::new(),
        error: Some("OpenVPN TUN inspection is only supported in the Linux container".to_string()),
    }
}

#[cfg(unix)]
fn is_pid_alive(pid_path: &std::path::Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(pid_path) else {
        return false;
    };
    let Ok(pid) = raw.trim().parse::<u32>() else {
        return false;
    };
    let stat_path = format!("/proc/{pid}/stat");
    let Ok(stat) = std::fs::read_to_string(stat_path) else {
        return false;
    };
    if let Some(after_comm) = stat.rsplit_once(')').map(|(_, rest)| rest.trim_start()) {
        return !after_comm.starts_with('Z');
    }
    true
}

#[cfg(unix)]
fn detect_vpn_interface() -> Option<(String, String)> {
    let output = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_ip_addr_for_vpn(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(unix)]
fn detect_vpn_routes(iface: &str) -> Vec<String> {
    let output = match std::process::Command::new("ip")
        .args(["-4", "route", "show", "dev", iface])
        .output()
    {
        Ok(out) if out.status.success() => out,
        _ => return Vec::new(),
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

#[cfg(any(unix, test))]
fn parse_ip_addr_for_vpn(stdout: &str) -> Option<(String, String)> {
    for line in stdout.lines() {
        let mut fields = line.split_whitespace();
        let (Some(_idx), Some(raw_iface), Some(family), Some(cidr)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let iface = raw_iface.split('@').next().unwrap_or(raw_iface);
        let is_tun_or_tap = iface.len() > 3
            && (iface.starts_with("tun") || iface.starts_with("tap"))
            && iface[3..].chars().all(|c| c.is_ascii_digit());
        if !is_tun_or_tap || family != "inet" {
            continue;
        }
        return Some((iface.to_string(), cidr.to_string()));
    }
    None
}

async fn execute(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ExecuteRequest>,
) -> Result<(StatusCode, Json<CommandSnapshot>), ApiError> {
    if req.command.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "empty_command",
            "command cannot be empty".into(),
        ));
    }

    let timeout = resolve_timeout(&state.exec_cfg, req.timeout, state.exec_cfg.default_timeout)?;
    let (_, resolved_cwd) = resolve_scoped_cwd(
        &state.workspace,
        req.engagement.as_deref(),
        req.cwd.as_deref(),
    )?;

    let tracked = state
        .commands
        .spawn_tracked(&req.command, &resolved_cwd, timeout, &state.exec_cfg)
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    if req.background {
        let snapshot = tracked.snapshot();
        info!(
            command_id = %snapshot.command_id,
            cwd = %resolved_cwd.display(),
            "started background command"
        );
        return Ok((StatusCode::ACCEPTED, Json(snapshot)));
    }

    let outcome = tracked.wait_finished().await;
    info!(
        command_id = %outcome.command_id,
        cwd = %resolved_cwd.display(),
        status = ?outcome.status,
        exit_code = ?outcome.exit_code,
        timed_out = outcome.timed_out,
        truncated = outcome.truncated,
        duration_ms = outcome.duration_ms,
        "executed command"
    );

    Ok((StatusCode::OK, Json(outcome)))
}

async fn command_status(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<CommandSnapshot>, ApiError> {
    let Some(tracked) = state.commands.get(&id) else {
        return Err(ApiError::NotFound(
            "command_not_found",
            format!("unknown command id: {id}"),
        ));
    };
    Ok(Json(tracked.snapshot()))
}

async fn kill_command(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<CommandSnapshot>, ApiError> {
    let Some(tracked) = state.commands.get(&id) else {
        return Err(ApiError::NotFound(
            "command_not_found",
            format!("unknown command id: {id}"),
        ));
    };
    let snapshot = tracked.kill().await;
    info!(
        command_id = %snapshot.command_id,
        status = ?snapshot.status,
        exit_code = ?snapshot.exit_code,
        "kill_command completed"
    );
    Ok(Json(snapshot))
}

async fn execute_tmux(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TmuxExecuteRequest>,
) -> Result<(StatusCode, Json<TmuxSnapshot>), ApiError> {
    let timeout = resolve_timeout(&state.exec_cfg, req.timeout, DEFAULT_TMUX_TIMEOUT)?;
    let (scoped_workspace, resolved_cwd) = resolve_scoped_cwd(
        &state.workspace,
        req.engagement.as_deref(),
        req.cwd.as_deref(),
    )?;

    let snapshot = state
        .tmux
        .execute(TmuxExecuteParams {
            session: req.session.as_deref(),
            command: &req.command,
            timeout,
            cwd: &resolved_cwd,
            workspace_root: scoped_workspace.root(),
            shell: &state.exec_cfg.shell,
            max_output_bytes: state.exec_cfg.max_output_bytes,
            is_input: req.is_input,
            close: req.close,
        })
        .await
        .map_err(map_tmux_error)?;

    info!(
        session = %snapshot.session,
        status = ?snapshot.status,
        exit_code = ?snapshot.exit_code,
        prompt_detected = snapshot.prompt_detected,
        timed_out = snapshot.timed_out,
        truncated = snapshot.truncated,
        duration_ms = snapshot.duration_ms,
        "executed tmux step"
    );

    Ok((StatusCode::OK, Json(snapshot)))
}

async fn list_tmux_sessions(
    State(state): State<Arc<AppState>>,
    Query(query): Query<TmuxScopeQuery>,
) -> Result<Json<TmuxListResponse>, ApiError> {
    let scoped = resolve_engagement_workspace(&state.workspace, query.engagement.as_deref())?;
    let sessions = state.tmux.list_sessions(scoped.root()).await;
    Ok(Json(TmuxListResponse { sessions }))
}

async fn kill_tmux_session(
    State(state): State<Arc<AppState>>,
    Path(session): Path<String>,
    Query(query): Query<TmuxScopeQuery>,
) -> Result<Json<TmuxSnapshot>, ApiError> {
    let scoped = resolve_engagement_workspace(&state.workspace, query.engagement.as_deref())?;
    let snapshot = state
        .tmux
        .kill_session(scoped.root(), &session, state.exec_cfg.max_output_bytes)
        .await
        .map_err(map_tmux_error)?;
    info!(session = %snapshot.session, "killed tmux session");
    Ok(Json(snapshot))
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    async fn spawn_test_server() -> (SocketAddr, TempDirGuard, tokio::task::JoinHandle<()>) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ws = std::env::temp_dir().join(format!("srv_test_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(ws.join("sub")).unwrap();

        let state = Arc::new(AppState {
            workspace: Workspace::new(&ws).unwrap(),
            exec_cfg: ExecConfig::default(),
            commands: Arc::new(CommandRegistry::new()),
            tmux: Arc::new(TmuxManager::new()),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, TempDirGuard(ws), handle)
    }

    async fn send_raw_http(addr: SocketAddr, request: String) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8(resp).unwrap();
        let (head, body) = text
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("invalid HTTP response: {text:?}"));
        let status_line = head.lines().next().unwrap();
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, body.to_string())
    }

    #[tokio::test]
    async fn healthz_and_execute_enforce_workspace_boundary() {
        let (addr, _ws, handle) = spawn_test_server().await;

        let (code, body) = send_raw_http(
            addr,
            format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(code, 200);
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["status"], "ok");

        let exec_payload = serde_json::json!({
            "command": "echo sandbox_ok",
            "timeout": 5,
            "cwd": "sub"
        })
        .to_string();
        let (code, body) = send_raw_http(
            addr,
            format!(
                "POST /execute HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                exec_payload.len(),
                exec_payload
            ),
        )
        .await;
        assert_eq!(code, 200);
        let exec_res: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(exec_res["exit_code"], 0);
        assert_eq!(exec_res["status"], "completed");
        assert!(exec_res["command_id"].as_str().unwrap().starts_with("cmd-"));
        assert!(exec_res["stdout"].as_str().unwrap().contains("sandbox_ok"));

        let escape_payload = serde_json::json!({
            "command": "echo nope",
            "cwd": "../../outside"
        })
        .to_string();
        let (code, body) = send_raw_http(
            addr,
            format!(
                "POST /execute HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                escape_payload.len(),
                escape_payload
            ),
        )
        .await;
        assert_eq!(code, 403);
        let err_res: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(err_res["code"], "path_escapes_workspace");

        let empty_payload = serde_json::json!({ "command": "   " }).to_string();
        let (code, body) = send_raw_http(
            addr,
            format!(
                "POST /execute HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                empty_payload.len(),
                empty_payload
            ),
        )
        .await;
        assert_eq!(code, 400);
        let bad_res: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(bad_res["code"], "empty_command");

        handle.abort();
    }

    #[tokio::test]
    async fn background_execute_status_and_kill_endpoints_work() {
        let (addr, _ws, handle) = spawn_test_server().await;

        #[cfg(windows)]
        let bg_cmd = "echo async_hi & ping -n 10 127.0.0.1 >nul";
        #[cfg(not(windows))]
        let bg_cmd = "echo async_hi; sleep 10";

        let payload = serde_json::json!({
            "command": bg_cmd,
            "timeout": 15,
            "background": true
        })
        .to_string();
        let (code, body) = send_raw_http(
            addr,
            format!(
                "POST /execute HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            ),
        )
        .await;
        assert_eq!(code, 202);
        let started: serde_json::Value = serde_json::from_str(&body).unwrap();
        let cmd_id = started["command_id"].as_str().unwrap().to_string();
        assert_eq!(started["status"], "running");

        tokio::time::sleep(Duration::from_millis(150)).await;

        let (code, body) = send_raw_http(
            addr,
            format!("GET /commands/{cmd_id} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(code, 200);
        let polled: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(polled["command_id"], cmd_id);
        assert!(polled["stdout"].as_str().unwrap().contains("async_hi"));

        let (code, body) = send_raw_http(
            addr,
            format!(
                "POST /commands/{cmd_id}/kill HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(code, 200);
        let killed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(killed["status"], "killed");

        let (code, body) = send_raw_http(
            addr,
            format!(
                "GET /commands/cmd-does-not-exist HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(code, 404);
        let not_found: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(not_found["code"], "command_not_found");

        // Engagement isolation: auto-creates /workspace/engagement-alpha and rejects cross-engagement escape.
        let eng_payload = serde_json::json!({
            "command": "echo eng_ok",
            "engagement": "alpha"
        })
        .to_string();
        let (code, body) = send_raw_http(
            addr,
            format!(
                "POST /execute HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                eng_payload.len(),
                eng_payload
            ),
        )
        .await;
        assert_eq!(code, 200);
        let eng_res: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(eng_res["stdout"].as_str().unwrap().contains("eng_ok"));

        let eng_escape = serde_json::json!({
            "command": "ls",
            "engagement": "alpha",
            "cwd": "../engagement-beta"
        })
        .to_string();
        let (code, body) = send_raw_http(
            addr,
            format!(
                "POST /execute HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                eng_escape.len(),
                eng_escape
            ),
        )
        .await;
        assert_eq!(code, 403);
        let eng_err: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(eng_err["code"], "path_escapes_workspace");

        handle.abort();
    }

    #[tokio::test]
    async fn execute_tmux_validates_session_engagement_and_workspace_boundaries() {
        let (addr, _ws, handle) = spawn_test_server().await;

        let bad_session = serde_json::json!({
            "session": "evil:0.1",
            "command": "echo hi"
        })
        .to_string();
        let (code, body) = send_raw_http(
            addr,
            format!(
                "POST /execute_tmux HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                bad_session.len(),
                bad_session
            ),
        )
        .await;
        assert_eq!(code, 400);
        let bad_res: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(bad_res["code"], "invalid_session");

        let escape_cwd = serde_json::json!({
            "session": "recon",
            "command": "pwd",
            "engagement": "alpha",
            "cwd": "../../etc"
        })
        .to_string();
        let (code, body) = send_raw_http(
            addr,
            format!(
                "POST /execute_tmux HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                escape_cwd.len(),
                escape_cwd
            ),
        )
        .await;
        assert_eq!(code, 403);
        let esc_res: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(esc_res["code"], "path_escapes_workspace");

        let (code, body) = send_raw_http(
            addr,
            format!("GET /tmux/sessions?engagement=alpha HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(code, 200);
        let list_res: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(list_res["sessions"].as_array().unwrap().len(), 0);

        let (code, body) = send_raw_http(
            addr,
            format!(
                "POST /tmux/sessions/missing/kill?engagement=alpha HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(code, 404);
        let nf_res: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(nf_res["code"], "session_not_found");

        handle.abort();
    }

    #[test]
    fn parses_vpn_interface_and_serializes_optional_health_vpn() {
        let sample = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0@if65    inet 172.19.0.2/16 brd 172.19.255.255 scope global eth0\\       valid_lft forever preferred_lft forever
3: tun0    inet 10.10.14.140/23 scope global tun0\\       valid_lft forever preferred_lft forever
";
        assert_eq!(
            parse_ip_addr_for_vpn(sample),
            Some(("tun0".to_string(), "10.10.14.140/23".to_string()))
        );
        assert_eq!(
            parse_ip_addr_for_vpn("1: lo    inet 127.0.0.1/8 scope host lo\n\n"),
            None
        );

        let without_vpn = serde_json::to_value(HealthResponse {
            status: "ok",
            workspace: "/workspace".to_string(),
            vpn: None,
        })
        .unwrap();
        assert!(without_vpn.get("vpn").is_none());

        let with_vpn = serde_json::to_value(HealthResponse {
            status: "ok",
            workspace: "/workspace".to_string(),
            vpn: Some(VpnHealth {
                configured: true,
                connected: true,
                interface: Some("tun0".to_string()),
                ip: Some("10.10.14.140/23".to_string()),
                routes: vec!["10.129.0.0/16 via 10.10.14.1".to_string()],
                error: None,
            }),
        })
        .unwrap();
        assert_eq!(with_vpn["vpn"]["interface"], "tun0");
        assert_eq!(with_vpn["vpn"]["connected"], true);
    }
}
