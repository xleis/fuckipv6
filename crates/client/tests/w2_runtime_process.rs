#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use fuckipv6_client::local_ipc::{self, LocalCommand, LocalEndpoint, LocalRequest, LocalResponse};
use fuckipv6_client::node::{NodeCommand, NodeCommandRequest, NodeOperationSnapshot, NodePhase};
use fuckipv6_client::ui::DisplayEnvironment;
use fuckipv6_common::domain::{IdempotencyKey, OperationState};

struct ProcessGuard {
    child: Child,
    runtime_dir: PathBuf,
}

impl ProcessGuard {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        cleanup_test_runtime(&self.runtime_dir);
    }
}

fn cleanup_test_runtime(runtime_dir: &Path) {
    // Headless UI deliberately detaches control into its own process group.
    // Kill by the runtime directory recorded in each process environment so a
    // failed assertion cannot leak the detached control/node pair.
    for lock_name in ["node.lock", "control.lock"] {
        let Ok(pid) = read_pid(&runtime_dir.join(lock_name)) else {
            continue;
        };
        if process_uses_runtime(pid, runtime_dir) {
            let _ = Command::new("kill")
                .arg("-KILL")
                .arg(pid.to_string())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn process_uses_runtime(pid: u32, runtime_dir: &Path) -> bool {
    let expected = format!("FUCKIPV6_RUNTIME_DIR={}", runtime_dir.display());
    std::fs::read(format!("/proc/{pid}/environ")).is_ok_and(|environment| {
        environment
            .split(|byte| *byte == 0)
            .any(|entry| entry == expected.as_bytes())
    })
}

fn temp_dir(label: &str) -> Result<PathBuf> {
    let directory = std::env::temp_dir().join(format!(
        "fuckipv6-w2-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock before Unix epoch")?
            .as_nanos()
    ));
    std::fs::create_dir_all(directory.join("runtime"))?;
    std::fs::create_dir_all(directory.join("config"))?;
    std::fs::create_dir_all(directory.join("home"))?;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
    Ok(directory)
}

fn skip_webui_lifetime_test_on_desktop(test: &str) -> bool {
    if !DisplayEnvironment::detect().has_desktop() {
        return false;
    }
    eprintln!("跳过 {test}: 当前主机存在桌面会话；按产品策略 WebUI 进程只能在隔离的无头主机上测试");
    true
}

fn headless_test_command(directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fuckipv6"));
    command
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("XDG_SESSION_TYPE")
        .env_remove("XDG_CURRENT_DESKTOP")
        .env_remove("DESKTOP_SESSION")
        .env("FUCKIPV6_RUNTIME_DIR", directory.join("runtime"))
        .env("XDG_CONFIG_HOME", directory.join("config"))
        .env("HOME", directory.join("home"))
        .env("RUST_LOG", "error")
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(child_stderr_stdio(directory));
    command
}

fn read_pid(path: &Path) -> Result<u32> {
    std::fs::read_to_string(path)
        .with_context(|| format!("无法读取进程锁 {}", path.display()))?
        .trim()
        .parse()
        .with_context(|| format!("进程锁 {} 不含有效 PID", path.display()))
}

// The workspace test run drives these launchers alongside ~1,500 other tests, so
// every readiness poll needs a budget that survives a saturated four-core runner
// instead of assuming a quiet host. Each loop returns as soon as the condition
// holds, so the longer ceiling costs nothing when the machine is idle.
async fn wait_until_ready(endpoint: &LocalEndpoint) -> Result<()> {
    for _ in 0..600 {
        let request = local_ipc::request(
            endpoint,
            local_ipc::IpcRole::Cli,
            &LocalRequest {
                request_id: 1,
                command: LocalCommand::Snapshot,
            },
        );
        if matches!(
            tokio::time::timeout(Duration::from_millis(250), request).await,
            Ok(Ok(LocalResponse::Snapshot { .. }))
        ) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("控制面未在期限内提供节点快照")
}

async fn wait_for_terminal_operation(
    endpoint: &LocalEndpoint,
    operation_id: &str,
) -> Result<NodeOperationSnapshot> {
    for _ in 0..600 {
        let operation =
            local_ipc::lookup_operation(endpoint, local_ipc::IpcRole::WebUi, operation_id).await?;
        if operation.operation.state.is_terminal() {
            return Ok(operation);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("operation {operation_id} 未在期限内进入终态")
}

async fn wait_for_exit(child: &mut ProcessGuard) -> Result<std::process::ExitStatus> {
    for _ in 0..600 {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("控制面未在期限内退出")
}

fn spawn_control(directory: &Path) -> Result<ProcessGuard> {
    let mut command = headless_test_command(directory);
    Ok(ProcessGuard {
        child: command
            .arg("__control")
            .env(
                "FUCKIPV6_INTERNAL_OPTIONS",
                r#"{"routing_mode":null,"exit_node":null,"is_exit_node":null,"webui_port":0}"#,
            )
            .spawn()
            .context("无法启动 __control 集成测试进程")?,
        runtime_dir: directory.join("runtime"),
    })
}

fn spawn_headless_ui(directory: &Path, port: u16) -> Result<ProcessGuard> {
    let mut command = headless_test_command(directory);
    Ok(ProcessGuard {
        child: command
            .arg("--headless")
            .arg("--webui-port")
            .arg(port.to_string())
            .spawn()
            .context("无法启动无头 WebUI 集成测试进程")?,
        runtime_dir: directory.join("runtime"),
    })
}

fn spawn_service(directory: &Path, port: u16) -> Result<ProcessGuard> {
    let config_dir = directory.join("config/fuckipv6");
    let options_file = directory.join("service.json");
    std::fs::create_dir_all(&config_dir)?;
    std::fs::write(
        &options_file,
        format!(
            r#"{{"routing_mode":null,"exit_node":null,"is_exit_node":null,"webui_port":{port}}}"#
        ),
    )?;
    let mut command = headless_test_command(directory);
    Ok(ProcessGuard {
        child: command
            .arg("__service")
            .arg("--options-file")
            .arg(&options_file)
            .arg("--config-dir")
            .arg(&config_dir)
            .spawn()
            .context("无法启动 __service 集成测试进程")?,
        runtime_dir: directory.join("runtime"),
    })
}

fn spawn_headless_up_ui(directory: &Path, port: u16) -> Result<ProcessGuard> {
    let mut command = headless_test_command(directory);
    Ok(ProcessGuard {
        child: command
            .args(["up", "--all", "--headless", "--webui-port"])
            .arg(port.to_string())
            .spawn()
            .context("无法启动无头命令 UI 集成测试进程")?,
        runtime_dir: directory.join("runtime"),
    })
}

fn send_signal(pid: u32, signal: &str) -> Result<()> {
    let status = Command::new("kill")
        .arg(format!("-{signal}"))
        .arg(pid.to_string())
        .status()
        .context("无法执行 kill")?;
    anyhow::ensure!(status.success(), "kill -{signal} {pid} 失败: {status}");
    Ok(())
}

fn process_alive(pid: u32) -> bool {
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        if stat
            .rsplit_once(") ")
            .and_then(|(_, fields)| fields.chars().next())
            .is_some_and(|state| matches!(state, 'Z' | 'X'))
        {
            return false;
        }
    }
    Command::new("kill")
        .arg("-0")
        .arg(pid.to_string())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

async fn wait_for_pid(path: &Path, expected: u32) -> Result<()> {
    for _ in 0..600 {
        if read_pid(path).is_ok_and(|pid| pid == expected) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("进程锁 {} 未在期限内更新为 PID {expected}", path.display())
}

async fn wait_for_new_pid(path: &Path, previous: u32) -> Result<u32> {
    for _ in 0..600 {
        if let Ok(pid) = read_pid(path) {
            if pid != previous && process_alive(pid) {
                return Ok(pid);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("进程锁 {} 未在期限内出现新 PID", path.display())
}

async fn wait_for_webui(port: u16, guard: &mut ProcessGuard) -> Result<()> {
    for _ in 0..600 {
        if tokio::time::timeout(
            Duration::from_millis(250),
            tokio::net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .is_ok_and(|result| result.is_ok())
        {
            return Ok(());
        }
        if let Some(status) = guard.child.try_wait()? {
            let stderr = drain_stderr(guard);
            anyhow::bail!(
                "WebUI 未在期限内监听 127.0.0.1:{port}：子进程已以 {status} 退出\nstderr:\n{stderr}"
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = guard.child.kill();
    let _ = guard.child.wait();
    let stderr = drain_stderr(guard);
    anyhow::bail!("WebUI 未在期限内监听 127.0.0.1:{port}\nstderr:\n{stderr}")
}

/// A failed handshake is only diagnosable with the child's own words, so the
/// guard is drained once the process is known to be dead.
/// A child spawned here can outlive the direct process (control detaches a node),
/// so its stderr must land in a file: reading a shared pipe would wait for an EOF
/// that the grandchild is still holding and hang the whole test binary.
fn child_stderr_stdio(directory: &Path) -> Stdio {
    match std::fs::File::create(directory.join("node-stderr.log")) {
        Ok(file) => Stdio::from(file),
        Err(_) => Stdio::null(),
    }
}

fn drain_stderr(guard: &mut ProcessGuard) -> String {
    let directory = guard
        .runtime_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| guard.runtime_dir.clone());
    std::fs::read_to_string(directory.join("node-stderr.log")).unwrap_or_default()
}

async fn wait_for_process_exit(pid: u32) -> Result<()> {
    for _ in 0..600 {
        if !process_alive(pid) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("进程 {pid} 未在期限内退出")
}

#[tokio::test]
async fn control_supervises_one_node_and_ui_disconnect_leaves_it_running() -> Result<()> {
    let directory = temp_dir("process")?;
    let runtime_dir = directory.join("runtime");
    let node_endpoint = LocalEndpoint::Path(runtime_dir.join("node.sock"));
    let control_endpoint = LocalEndpoint::Path(runtime_dir.join("control.sock"));

    let mut child = spawn_control(&directory)?;

    wait_until_ready(&node_endpoint).await?;
    let control_pid = read_pid(&runtime_dir.join("control.lock"))?;
    let node_pid = read_pid(&runtime_dir.join("node.lock"))?;
    assert_eq!(control_pid, child.child.id());
    assert_ne!(
        control_pid, node_pid,
        "control and node must be distinct processes"
    );

    // A short-lived client and an idle subscription both represent UI lifetime.
    // Dropping them must not send Shutdown or stop the node socket.
    drop(local_ipc::connect(&node_endpoint, local_ipc::IpcRole::WebUi).await?);
    assert!(matches!(
        local_ipc::request(
            &node_endpoint,
            local_ipc::IpcRole::WebUi,
            &LocalRequest {
                request_id: 2,
                command: LocalCommand::Snapshot,
            },
        )
        .await?,
        LocalResponse::Snapshot { .. }
    ));

    let response = local_ipc::request(
        &node_endpoint,
        local_ipc::IpcRole::Control,
        &LocalRequest {
            request_id: 3,
            command: LocalCommand::StopNode,
        },
    )
    .await?;
    assert!(matches!(response, LocalResponse::Accepted { .. }));
    let status = wait_for_exit(&mut child).await?;

    let output = if status.success() {
        String::new()
    } else {
        let stdout = child
            .child
            .stdout
            .take()
            .map(|mut stream| std::io::read_to_string(&mut stream))
            .transpose()?
            .unwrap_or_default();
        let stderr = drain_stderr(&mut child);
        format!("stdout:\n{stdout}\nstderr:\n{stderr}")
    };
    assert!(status.success(), "control exited with {status}: {output}");
    assert!(!endpoint_path(&node_endpoint).exists());
    assert!(!endpoint_path(&control_endpoint).exists());
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[tokio::test]
async fn service_process_owns_control_and_stops_node_on_termination() -> Result<()> {
    if skip_webui_lifetime_test_on_desktop(
        "service_process_owns_control_and_stops_node_on_termination",
    ) {
        return Ok(());
    }
    let directory = temp_dir("service-lifecycle")?;
    let runtime_dir = directory.join("runtime");
    let node_endpoint = LocalEndpoint::Path(runtime_dir.join("node.sock"));
    let control_lock = runtime_dir.join("control.lock");
    let node_lock = runtime_dir.join("node.lock");
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();

    let mut service = spawn_service(&directory, port)?;
    let service_pid = service.child.id();
    wait_for_webui(port, &mut service).await?;
    wait_until_ready(&node_endpoint).await?;
    assert_eq!(
        read_pid(&control_lock)?,
        service_pid,
        "service manager must supervise the process holding the control lease"
    );
    let node_pid = read_pid(&node_lock)?;
    assert_ne!(
        node_pid, service_pid,
        "node remains an isolated child process"
    );

    send_signal(service_pid, "TERM")?;
    let status = wait_for_exit(&mut service).await?;
    assert!(status.success(), "service exited with {status}");
    wait_for_process_exit(node_pid).await?;
    assert!(
        !runtime_dir.join("node.sock").exists(),
        "service shutdown left the node IPC endpoint behind"
    );
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[tokio::test]
async fn closing_headless_webui_does_not_stop_the_node() -> Result<()> {
    if skip_webui_lifetime_test_on_desktop("closing_headless_webui_does_not_stop_the_node") {
        return Ok(());
    }
    let directory = temp_dir("webui-lifetime")?;
    let runtime_dir = directory.join("runtime");
    let node_endpoint = LocalEndpoint::Path(runtime_dir.join("node.sock"));
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();

    let mut ui = spawn_headless_ui(&directory, port)?;
    let ui_pid = ui.child.id();
    wait_until_ready(&node_endpoint).await?;
    wait_for_webui(port, &mut ui).await?;

    let control_pid = read_pid(&runtime_dir.join("control.lock"))?;
    let node_pid = read_pid(&runtime_dir.join("node.lock"))?;
    assert_ne!(ui_pid, node_pid, "WebUI must not own the node process");

    send_signal(ui_pid, "TERM")?;
    let status = wait_for_exit(&mut ui).await?;
    assert!(status.success(), "headless WebUI exited with {status}");
    assert!(process_alive(node_pid), "closing WebUI stopped the node");
    assert_eq!(
        read_pid(&runtime_dir.join("node.lock"))?,
        node_pid,
        "closing WebUI restarted the node"
    );
    assert!(matches!(
        local_ipc::request(
            &node_endpoint,
            local_ipc::IpcRole::WebUi,
            &LocalRequest {
                request_id: 10,
                command: LocalCommand::Snapshot,
            },
        )
        .await?,
        LocalResponse::Snapshot { .. }
    ));

    send_signal(control_pid, "TERM")?;
    wait_for_process_exit(control_pid).await?;
    wait_for_process_exit(node_pid).await?;
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[tokio::test]
async fn stopping_data_plane_keeps_control_and_webui_available() -> Result<()> {
    if skip_webui_lifetime_test_on_desktop("stopping_data_plane_keeps_control_and_webui_available")
    {
        return Ok(());
    }
    let directory = temp_dir("data-plane-stop")?;
    let runtime_dir = directory.join("runtime");
    let node_endpoint = LocalEndpoint::Path(runtime_dir.join("node.sock"));
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();

    let mut ui = spawn_headless_ui(&directory, port)?;
    wait_until_ready(&node_endpoint).await?;
    wait_for_webui(port, &mut ui).await?;

    let control_pid = read_pid(&runtime_dir.join("control.lock"))?;
    let node_pid = read_pid(&runtime_dir.join("node.lock"))?;
    assert_ne!(
        control_pid, node_pid,
        "control and node must be distinct processes"
    );

    let submitted = local_ipc::submit_operation(
        &node_endpoint,
        local_ipc::IpcRole::WebUi,
        NodeCommandRequest::new(20, NodeCommand::StopNode),
        IdempotencyKey::from_public_key(b"w7-01-stop-data-plane"),
        "w7-01-integration-test".into(),
    )
    .await?;
    let terminal =
        wait_for_terminal_operation(&node_endpoint, submitted.operation.operation_id.as_str())
            .await?;
    assert_eq!(
        terminal.operation.state,
        OperationState::Succeeded,
        "StopNode operation failed: {terminal:?}"
    );

    let response = local_ipc::request(
        &node_endpoint,
        local_ipc::IpcRole::WebUi,
        &LocalRequest {
            request_id: 21,
            command: LocalCommand::Snapshot,
        },
    )
    .await?;
    let LocalResponse::Snapshot { snapshot, .. } = response else {
        anyhow::bail!("停止数据面后未返回节点快照: {response:?}");
    };
    assert_eq!(snapshot.lifecycle.phase, NodePhase::Stopped);
    assert_eq!(snapshot.lifecycle.active_networks, 0);

    assert!(ui.try_wait()?.is_none(), "停止数据面后退出了 WebUI");
    assert!(process_alive(control_pid), "停止数据面后退出了 control");
    assert!(process_alive(node_pid), "停止数据面后退出了 node IPC 进程");
    assert_eq!(
        read_pid(&runtime_dir.join("node.lock"))?,
        node_pid,
        "停止数据面后重启了 node IPC 进程"
    );
    wait_for_webui(port, &mut ui).await?;

    send_signal(control_pid, "TERM")?;
    wait_for_process_exit(control_pid).await?;
    wait_for_process_exit(node_pid).await?;
    let ui_pid = ui.child.id();
    send_signal(ui_pid, "TERM")?;
    let status = wait_for_exit(&mut ui).await?;
    assert!(status.success(), "headless WebUI exited with {status}");
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[tokio::test]
async fn replacement_control_adopts_node_after_control_sigkill() -> Result<()> {
    let directory = temp_dir("control-recovery")?;
    let runtime_dir = directory.join("runtime");
    let node_endpoint = LocalEndpoint::Path(runtime_dir.join("node.sock"));
    let mut first_control = spawn_control(&directory)?;
    wait_until_ready(&node_endpoint).await?;

    let first_control_pid = first_control.child.id();
    let node_pid = read_pid(&runtime_dir.join("node.lock"))?;
    send_signal(first_control_pid, "KILL")?;
    let status = wait_for_exit(&mut first_control).await?;
    assert!(
        !status.success(),
        "SIGKILLed control unexpectedly succeeded"
    );
    assert!(process_alive(node_pid), "node must outlive a control crash");
    wait_until_ready(&node_endpoint).await?;

    let mut replacement_control = spawn_control(&directory)?;
    let replacement_pid = replacement_control.child.id();
    wait_for_pid(&runtime_dir.join("control.lock"), replacement_pid).await?;
    wait_until_ready(&node_endpoint).await?;
    assert_eq!(
        read_pid(&runtime_dir.join("node.lock"))?,
        node_pid,
        "control recovery must adopt, not restart, the live node"
    );
    assert!(
        replacement_control.try_wait()?.is_none(),
        "replacement control must stay resident"
    );

    send_signal(replacement_pid, "TERM")?;
    let status = wait_for_exit(&mut replacement_control).await?;
    assert!(status.success(), "replacement control exited with {status}");
    assert!(!process_alive(node_pid), "node was not stopped");
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[tokio::test]
async fn new_headless_ui_restarts_crashed_control_and_adopts_live_node() -> Result<()> {
    if skip_webui_lifetime_test_on_desktop(
        "new_headless_ui_restarts_crashed_control_and_adopts_live_node",
    ) {
        return Ok(());
    }
    let directory = temp_dir("ui-control-recovery")?;
    let runtime_dir = directory.join("runtime");
    let node_endpoint = LocalEndpoint::Path(runtime_dir.join("node.sock"));
    let control_lock = runtime_dir.join("control.lock");
    let node_lock = runtime_dir.join("node.lock");
    let first_port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();

    let mut first_ui = spawn_headless_ui(&directory, first_port)?;
    wait_until_ready(&node_endpoint).await?;
    wait_for_webui(first_port, &mut first_ui).await?;

    let first_control_pid = read_pid(&control_lock)?;
    let node_pid = read_pid(&node_lock)?;
    send_signal(first_control_pid, "KILL")?;
    wait_for_process_exit(first_control_pid).await?;
    assert!(process_alive(node_pid), "node must outlive a control crash");

    let first_ui_pid = first_ui.child.id();
    send_signal(first_ui_pid, "TERM")?;
    let status = wait_for_exit(&mut first_ui).await?;
    assert!(
        status.success(),
        "first headless WebUI exited with {status}"
    );
    assert_eq!(
        read_pid(&node_lock)?,
        node_pid,
        "closing the first UI restarted the node"
    );

    let second_port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let mut second_ui = spawn_headless_ui(&directory, second_port)?;
    let replacement_control_pid = wait_for_new_pid(&control_lock, first_control_pid).await?;
    wait_for_webui(second_port, &mut second_ui).await?;
    wait_until_ready(&node_endpoint).await?;

    assert!(
        process_alive(replacement_control_pid),
        "new UI did not leave a replacement control resident"
    );
    assert_eq!(
        read_pid(&node_lock)?,
        node_pid,
        "control recovery restarted the data-plane node"
    );
    assert!(matches!(
        local_ipc::request(
            &node_endpoint,
            local_ipc::IpcRole::WebUi,
            &LocalRequest {
                request_id: 11,
                command: LocalCommand::Snapshot,
            },
        )
        .await?,
        LocalResponse::Snapshot { .. }
    ));

    send_signal(replacement_control_pid, "TERM")?;
    wait_for_process_exit(replacement_control_pid).await?;
    wait_for_process_exit(node_pid).await?;
    let second_ui_pid = second_ui.child.id();
    send_signal(second_ui_pid, "TERM")?;
    let status = wait_for_exit(&mut second_ui).await?;
    assert!(
        status.success(),
        "second headless WebUI exited with {status}"
    );
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[tokio::test]
async fn headless_command_entrypoint_reexports_the_same_control() -> Result<()> {
    if skip_webui_lifetime_test_on_desktop("headless_command_entrypoint_reexports_the_same_control")
    {
        return Ok(());
    }
    let directory = temp_dir("command-ui-entrypoint")?;
    let runtime_dir = directory.join("runtime");
    let node_endpoint = LocalEndpoint::Path(runtime_dir.join("node.sock"));
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();

    let mut ui = spawn_headless_up_ui(&directory, port)?;
    wait_until_ready(&node_endpoint).await?;
    wait_for_webui(port, &mut ui).await?;

    let control_pid = read_pid(&runtime_dir.join("control.lock"))?;
    let node_pid = read_pid(&runtime_dir.join("node.lock"))?;

    let ui_pid = ui.child.id();
    send_signal(ui_pid, "TERM")?;
    let status = wait_for_exit(&mut ui).await?;
    assert!(status.success(), "command UI exited with {status}");
    assert!(
        process_alive(control_pid),
        "closing the command UI stopped control"
    );
    assert!(
        process_alive(node_pid),
        "closing the command UI stopped the node"
    );
    assert!(matches!(
        local_ipc::request(
            &node_endpoint,
            local_ipc::IpcRole::WebUi,
            &LocalRequest {
                request_id: 12,
                command: LocalCommand::Snapshot,
            },
        )
        .await?,
        LocalResponse::Snapshot { .. }
    ));

    send_signal(control_pid, "TERM")?;
    wait_for_process_exit(control_pid).await?;
    wait_for_process_exit(node_pid).await?;
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[tokio::test]
async fn desktop_hosts_refuse_webui_before_starting_the_node() -> Result<()> {
    if !DisplayEnvironment::detect().has_desktop() {
        eprintln!("跳过 desktop_hosts_refuse_webui_before_starting_the_node: 当前主机没有桌面会话");
        return Ok(());
    }

    let directory = temp_dir("desktop-webui-rejection")?;
    let runtime_dir = directory.join("runtime");
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let mut ui = spawn_headless_ui(&directory, port)?;
    let status = wait_for_exit(&mut ui).await?;
    assert!(
        !status.success(),
        "desktop host unexpectedly started a WebUI process"
    );

    let stderr = drain_stderr(&mut ui);
    assert!(
        stderr.contains("desktop session") || stderr.contains("桌面会话"),
        "desktop WebUI rejection did not explain the policy: {stderr}"
    );
    assert!(
        !endpoint_path(&LocalEndpoint::Path(runtime_dir.join("node.sock"))).exists(),
        "desktop WebUI rejection started a node before failing"
    );
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[tokio::test]
async fn control_restarts_a_crashed_node_without_exiting() -> Result<()> {
    let directory = temp_dir("node-crash")?;
    let runtime_dir = directory.join("runtime");
    let node_endpoint = LocalEndpoint::Path(runtime_dir.join("node.sock"));
    let mut control = spawn_control(&directory)?;
    wait_until_ready(&node_endpoint).await?;

    let control_pid = control.child.id();
    let old_node_pid = read_pid(&runtime_dir.join("node.lock"))?;
    send_signal(old_node_pid, "KILL")?;
    let new_node_pid = wait_for_new_pid(&runtime_dir.join("node.lock"), old_node_pid).await?;
    assert_ne!(new_node_pid, old_node_pid);
    wait_until_ready(&node_endpoint).await?;
    assert!(
        control.try_wait()?.is_none(),
        "control must remain available while node restarts"
    );

    send_signal(control_pid, "TERM")?;
    let status = wait_for_exit(&mut control).await?;
    assert!(status.success(), "control exited with {status}");
    assert!(
        !process_alive(new_node_pid),
        "replacement node was not stopped"
    );
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[tokio::test]
async fn stopped_node_is_force_killed_by_control_without_manual_cleanup() -> Result<()> {
    let directory = temp_dir("stop-watchdog")?;
    let runtime_dir = directory.join("runtime");
    let node_endpoint = LocalEndpoint::Path(runtime_dir.join("node.sock"));
    let mut control = spawn_control(&directory)?;
    wait_until_ready(&node_endpoint).await?;

    let control_pid = control.child.id();
    let node_pid = read_pid(&runtime_dir.join("node.lock"))?;
    send_signal(node_pid, "STOP")?;
    send_signal(control_pid, "TERM")?;
    let status = wait_for_exit(&mut control).await?;
    assert!(status.success(), "control exited with {status}");
    assert!(
        !process_alive(node_pid),
        "stopped node was not force-killed"
    );
    assert!(
        !endpoint_path(&node_endpoint).exists(),
        "stale node IPC endpoint was not removed"
    );
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[tokio::test]
async fn cold_restart_replaces_stale_runtime_without_manual_cleanup() -> Result<()> {
    let directory = temp_dir("cold-restart")?;
    let runtime_dir = directory.join("runtime");
    let node_endpoint = LocalEndpoint::Path(runtime_dir.join("node.sock"));
    let control_lock = runtime_dir.join("control.lock");
    let node_lock = runtime_dir.join("node.lock");

    let mut first_control = spawn_control(&directory)?;
    wait_until_ready(&node_endpoint).await?;
    let old_control_pid = first_control.child.id();
    let old_node_pid = read_pid(&node_lock)?;

    // Freeze both processes before killing them so control cannot restart the
    // node between the two signals. SIGKILL leaves the Unix socket and lock
    // files behind, matching the process state seen after an abrupt reboot.
    send_signal(old_control_pid, "STOP")?;
    send_signal(old_node_pid, "STOP")?;
    send_signal(old_control_pid, "KILL")?;
    send_signal(old_node_pid, "KILL")?;
    wait_for_exit(&mut first_control).await?;
    wait_for_process_exit(old_node_pid).await?;
    assert!(
        endpoint_path(&node_endpoint).exists(),
        "SIGKILL did not leave the expected stale node socket"
    );

    let mut replacement_control = spawn_control(&directory)?;
    let new_control_pid = replacement_control.child.id();
    let new_node_pid = wait_for_new_pid(&node_lock, old_node_pid).await?;
    wait_until_ready(&node_endpoint).await?;
    wait_for_pid(&control_lock, new_control_pid).await?;

    assert_ne!(new_control_pid, old_control_pid);
    assert_ne!(new_node_pid, old_node_pid);
    assert!(process_alive(new_control_pid));
    assert!(process_alive(new_node_pid));
    assert!(matches!(
        local_ipc::request(
            &node_endpoint,
            local_ipc::IpcRole::Control,
            &LocalRequest {
                request_id: 30,
                command: LocalCommand::Snapshot,
            },
        )
        .await?,
        LocalResponse::Snapshot { .. }
    ));

    send_signal(new_control_pid, "TERM")?;
    let status = wait_for_exit(&mut replacement_control).await?;
    assert!(status.success(), "replacement control exited with {status}");
    wait_for_process_exit(new_node_pid).await?;
    assert!(
        !endpoint_path(&node_endpoint).exists(),
        "replacement runtime left its node IPC endpoint behind"
    );
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

fn endpoint_path(endpoint: &LocalEndpoint) -> &Path {
    match endpoint {
        LocalEndpoint::Path(path) => path,
    }
}
