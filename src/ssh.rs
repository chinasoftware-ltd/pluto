use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
use snafu::ResultExt;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::{Mutex, Semaphore};

use crate::config::NodeMeta;
use crate::error::{BuildError, SshError};
use crate::error::ssh::{ControlDirSnafu, IoSnafu, SpawnSnafu};
use crate::events::{EventSender, LogStream, PlutoEvent};

static CONTROL_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Remote host connection target resolved from `NodeMeta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTarget {
    pub name: String,
    pub host: String,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub proxy_jump: Option<String>,
    pub ssh_opts: Vec<String>,
}

impl SshTarget {
    /// Builds an `SshTarget` from a node's name and evaluated `NodeMeta`.
    pub fn from_node(name: &str, meta: &NodeMeta) -> Self {
        Self {
            name: name.to_string(),
            host: meta.host.clone(),
            user: meta.user.clone(),
            port: meta.port,
            proxy_jump: meta.proxy_jump.clone(),
            ssh_opts: meta.ssh_opts.clone(),
        }
    }

    /// Formats the SSH destination (`user@host` or `host`).
    pub fn destination(&self) -> String {
        match &self.user {
            Some(user) if !user.is_empty() => format!("{user}@{}", self.host),
            _ => self.host.clone(),
        }
    }

    /// Formats the `ssh-ng://` store URI for `nix copy`.
    pub fn ssh_ng_uri(&self) -> String {
        format!("ssh-ng://{}", self.destination())
    }

    /// Formats SSH options suitable for `NIX_SSHOPTS` (space-separated, as Nix tokenizes on whitespace).
    pub fn nix_ssh_opts(&self, control_dir: Option<&Path>) -> String {
        let mut opts = ssh_option_args(self, SshMode::Multiplexed, control_dir);
        if let Some(jump) = &self.proxy_jump
            && !jump.is_empty()
        {
            opts.push("-J".to_string());
            opts.push(jump.clone());
        }
        opts.extend(self.ssh_opts.iter().cloned());
        opts.join(" ")
    }

    pub(crate) fn enrich_stderr(&self, exit_code: i32, privileged: bool, mut stderr: String) -> String {
        if exit_code == 255 && stderr.contains("Host key verification failed") {
            let dest = self.destination();
            if !stderr.is_empty() && !stderr.ends_with('\n') {
                stderr.push('\n');
            }
            stderr.push_str(&format!(
                "hint: run 'ssh {dest}' once to accept the host key, or add deployment.sshOpts = [ \"-o\" \"StrictHostKeyChecking=accept-new\" ]"
            ));
        } else if privileged
            && exit_code != 0
            && (stderr.contains("sudo: a password is required")
                || stderr.contains("sudo: no tty present"))
        {
            if !stderr.is_empty() && !stderr.ends_with('\n') {
                stderr.push('\n');
            }
            stderr.push_str(
                "hint: configure passwordless sudo on the target (security.sudo.wheelNeedsPassword = false) or connect with deployment.user = \"root\"",
            );
        }
        stderr
    }
}

/// Parses a builder SSH target (`ssh://`, `ssh-ng://`, or plain `[user@]host[:port]` / SSH alias).
pub fn parse_ssh_uri(uri: &str) -> Result<SshTarget, BuildError> {
    let invalid = || BuildError::InvalidBuilderUri {
        uri: uri.to_string(),
    };
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(invalid());
    }

    let rest = if let Some(after) = trimmed.strip_prefix("ssh-ng://") {
        after
    } else if let Some(after) = trimmed.strip_prefix("ssh://") {
        after
    } else if trimmed.contains("://") {
        return Err(invalid());
    } else {
        trimmed
    };

    let host_port = rest.split('/').next().unwrap_or("");
    if host_port.is_empty() || host_port.chars().any(char::is_whitespace) {
        return Err(invalid());
    }

    let (user, authority) = match host_port.split_once('@') {
        Some((u, a)) if !u.is_empty() && !a.is_empty() => (Some(u.to_string()), a),
        Some(_) => return Err(invalid()),
        None => (None, host_port),
    };

    let (host, port) = split_host_port(authority).ok_or_else(invalid)?;
    if host.is_empty() {
        return Err(invalid());
    }

    Ok(SshTarget {
        name: host.clone(),
        host,
        user,
        port,
        proxy_jump: None,
        ssh_opts: Vec::new(),
    })
}

fn split_host_port(authority: &str) -> Option<(String, Option<u16>)> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let (bracketed, tail) = after_open.split_once(']')?;
        let port = if tail.is_empty() {
            None
        } else {
            Some(tail.strip_prefix(':')?.parse::<u16>().ok()?)
        };
        return Some((bracketed.to_string(), port));
    }

    if authority.matches(':').count() == 1 {
        let (h, p) = authority.split_once(':')?;
        if h.is_empty() {
            return None;
        }
        return Some((h.to_string(), Some(p.parse::<u16>().ok()?)));
    }

    Some((authority.to_string(), None))
}

/// Connection mode for an SSH invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SshMode {
    #[default]
    Multiplexed,
    Fresh,
}

/// Execution options for running a command over SSH.
#[derive(Debug, Clone, Copy, Default)]
pub struct SshExecOpts {
    pub mode: SshMode,
    pub timeout: Option<Duration>,
    pub stream_logs: bool,
    pub privileged: bool,
}

/// Captured result of a completed SSH command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Default)]
struct HostConnState {
    established: bool,
    is_root: Option<bool>,
}

struct ControlDirGuard(PathBuf);

impl Drop for ControlDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// OpenSSH client managing ControlMaster sockets, auth touch serialization, and implicit sudo.
#[derive(Clone)]
pub struct SshClient {
    ssh_cmd: Vec<String>,
    control_dir: Arc<ControlDirGuard>,
    auth_semaphore: Option<Arc<Semaphore>>,
    events: Option<EventSender>,
    hosts: Arc<Mutex<HashMap<String, Arc<Mutex<HostConnState>>>>>,
    isolate_process_group: bool,
}

struct AuthTouchGuard {
    events: Option<EventSender>,
    host: String,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for AuthTouchGuard {
    fn drop(&mut self) {
        if let Some(events) = &self.events {
            events.emit(PlutoEvent::AuthTouchCleared {
                host: self.host.clone(),
            });
        }
    }
}

impl SshClient {
    /// Creates an `SshClient` with an isolated short control socket directory.
    pub fn new(
        max_concurrent_auth: Option<usize>,
        events: Option<EventSender>,
    ) -> Result<Self, SshError> {
        Self::with_command(vec!["ssh".to_string()], max_concurrent_auth, events)
    }

    /// Returns a handle sharing sockets and state that isolates child SSH process groups from SIGINT.
    pub fn with_isolated_process_group(&self) -> Self {
        let mut cloned = self.clone();
        cloned.isolate_process_group = true;
        cloned
    }

    #[cfg(test)]
    pub(crate) fn with_sh_script(
        script_path: PathBuf,
        events: Option<EventSender>,
    ) -> Result<Self, SshError> {
        Self::with_command(
            vec![
                "/bin/sh".to_string(),
                script_path.to_string_lossy().to_string(),
            ],
            None,
            events,
        )
    }

    fn with_command(
        ssh_cmd: Vec<String>,
        max_concurrent_auth: Option<usize>,
        events: Option<EventSender>,
    ) -> Result<Self, SshError> {
        let seq = CONTROL_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let control_dir = PathBuf::from(format!("/tmp/pluto-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&control_dir).context(ControlDirSnafu {
            path: control_dir.clone(),
        })?;
        let auth_semaphore = max_concurrent_auth.map(|n| Arc::new(Semaphore::new(n.max(1))));
        Ok(Self {
            ssh_cmd,
            control_dir: Arc::new(ControlDirGuard(control_dir)),
            auth_semaphore,
            events,
            hosts: Arc::new(Mutex::new(HashMap::new())),
            isolate_process_group: false,
        })
    }

    /// Returns the path of the ControlMaster socket directory.
    pub fn control_dir(&self) -> &Path {
        &self.control_dir.0
    }

    /// Runs a remote command according to `opts`.
    pub async fn run(
        &self,
        target: &SshTarget,
        remote_cmd: &str,
        opts: SshExecOpts,
    ) -> Result<SshOutput, SshError> {
        let effective_cmd = if opts.privileged {
            let is_root = self.ensure_uid_known(target).await?;
            wrap_privileged_cmd(remote_cmd, is_root)
        } else {
            remote_cmd.to_string()
        };

        self.execute_ssh(target, &effective_cmd, opts, None).await
    }

    /// Runs a remote command and broadcasts streamed stdout/stderr lines to `log_hosts`.
    pub async fn run_broadcast(
        &self,
        target: &SshTarget,
        remote_cmd: &str,
        mut opts: SshExecOpts,
        log_hosts: &[String],
    ) -> Result<SshOutput, SshError> {
        opts.stream_logs = true;
        let effective_cmd = if opts.privileged {
            let is_root = self.ensure_uid_known(target).await?;
            wrap_privileged_cmd(remote_cmd, is_root)
        } else {
            remote_cmd.to_string()
        };

        self.execute_ssh(target, &effective_cmd, opts, Some(log_hosts.to_vec()))
            .await
    }

    /// Runs a privileged remote command, using `sudo -n` automatically when not root.
    pub async fn run_privileged(
        &self,
        target: &SshTarget,
        remote_cmd: &str,
        mut opts: SshExecOpts,
    ) -> Result<SshOutput, SshError> {
        opts.privileged = true;
        self.run(target, remote_cmd, opts).await
    }

    async fn host_mutex(&self, name: &str) -> Arc<Mutex<HostConnState>> {
        let mut map = self.hosts.lock().await;
        Arc::clone(
            map.entry(name.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(HostConnState::default()))),
        )
    }

    async fn ensure_uid_known(&self, target: &SshTarget) -> Result<bool, SshError> {
        let host_lock = self.host_mutex(&target.name).await;
        let mut guard = host_lock.lock().await;
        if let Some(is_root) = guard.is_root {
            return Ok(is_root);
        }

        let probe_opts = SshExecOpts {
            mode: SshMode::Multiplexed,
            timeout: Some(Duration::from_secs(20)),
            stream_logs: false,
            privileged: false,
        };
        let out = self
            .run_ssh_command(target, "id -u", probe_opts, !guard.established, None)
            .await?;
        if out.exit_code != 0 {
            return Err(SshError::CommandFailed {
                host: target.name.clone(),
                code: out.exit_code,
                stderr: out.stderr.trim().to_string(),
            });
        }
        guard.established = true;
        let is_root = out.stdout.trim() == "0";
        guard.is_root = Some(is_root);
        Ok(is_root)
    }

    async fn execute_ssh(
        &self,
        target: &SshTarget,
        remote_cmd: &str,
        opts: SshExecOpts,
        log_hosts: Option<Vec<String>>,
    ) -> Result<SshOutput, SshError> {
        if opts.mode == SshMode::Fresh {
            return self
                .run_ssh_command(target, remote_cmd, opts, true, log_hosts)
                .await;
        }

        let host_lock = self.host_mutex(&target.name).await;
        let mut guard = host_lock.lock().await;
        if !guard.established {
            let out = self
                .run_ssh_command(target, remote_cmd, opts, true, log_hosts)
                .await?;
            guard.established = true;
            return Ok(out);
        }
        drop(guard);

        self.run_ssh_command(target, remote_cmd, opts, false, log_hosts)
            .await
    }

    async fn run_ssh_command(
        &self,
        target: &SshTarget,
        remote_cmd: &str,
        opts: SshExecOpts,
        needs_auth_slot: bool,
        log_hosts: Option<Vec<String>>,
    ) -> Result<SshOutput, SshError> {
        let _touch_guard = if needs_auth_slot {
            if let Some(sem) = &self.auth_semaphore {
                let permit = Arc::clone(sem)
                    .acquire_owned()
                    .await
                    .expect("semaphore not closed");
                if let Some(events) = &self.events {
                    events.emit(PlutoEvent::AuthTouchRequired {
                        host: target.name.clone(),
                        started_at: Utc::now(),
                    });
                }
                Some(AuthTouchGuard {
                    events: self.events.clone(),
                    host: target.name.clone(),
                    _permit: permit,
                })
            } else {
                None
            }
        } else {
            None
        };

        self.spawn_and_collect(target, remote_cmd, opts, log_hosts)
            .await
    }

    async fn spawn_and_collect(
        &self,
        target: &SshTarget,
        remote_cmd: &str,
        opts: SshExecOpts,
        log_hosts: Option<Vec<String>>,
    ) -> Result<SshOutput, SshError> {
        let control_arg = match opts.mode {
            SshMode::Multiplexed => Some(self.control_dir()),
            SshMode::Fresh => None,
        };
        let args = build_ssh_args(target, opts.mode, control_arg, remote_cmd);

        let started = Instant::now();
        let mut cmd = Command::new(&self.ssh_cmd[0]);
        cmd.args(&self.ssh_cmd[1..])
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        if self.isolate_process_group {
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().context(SpawnSnafu {
            host: target.name.clone(),
        })?;

        let stdout = child.stdout.take().expect("stdout piped");
        let stderr = child.stderr.take().expect("stderr piped");

        let events_out = if opts.stream_logs {
            self.events.clone()
        } else {
            None
        };
        let events_err = events_out.clone();
        let hosts_out = log_hosts.unwrap_or_else(|| vec![target.name.clone()]);
        let hosts_err = hosts_out.clone();

        let out_task = tokio::spawn(async move {
            read_stream(stdout, hosts_out, LogStream::Stdout, events_out).await
        });
        let err_task = tokio::spawn(async move {
            read_stream(stderr, hosts_err, LogStream::Stderr, events_err).await
        });

        let status = match opts.timeout {
            Some(dur) => match tokio::time::timeout(dur, child.wait()).await {
                Ok(res) => res.context(IoSnafu {
                    host: target.name.clone(),
                })?,
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    out_task.abort();
                    err_task.abort();
                    return Err(SshError::Timeout {
                        host: target.name.clone(),
                        secs: dur.as_secs(),
                    });
                }
            },
            None => child.wait().await.context(IoSnafu {
                host: target.name.clone(),
            })?,
        };

        let stdout_text = out_task
            .await
            .map_err(|e| SshError::Io {
                host: target.name.clone(),
                source: std::io::Error::other(e),
            })?
            .context(IoSnafu {
                host: target.name.clone(),
            })?;
        let stderr_text = err_task
            .await
            .map_err(|e| SshError::Io {
                host: target.name.clone(),
                source: std::io::Error::other(e),
            })?
            .context(IoSnafu {
                host: target.name.clone(),
            })?;

        let exit_code = status.code().unwrap_or(1);
        let stderr = target.enrich_stderr(exit_code, opts.privileged, stderr_text);

        Ok(SshOutput {
            exit_code,
            stdout: stdout_text,
            stderr,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

async fn read_stream<R: AsyncRead + Unpin>(
    reader: R,
    hosts: Vec<String>,
    stream: LogStream,
    events: Option<EventSender>,
) -> Result<String, std::io::Error> {
    let mut lines = BufReader::new(reader).lines();
    let mut collected = String::new();
    while let Some(line) = lines.next_line().await? {
        if let Some(ev) = &events
            && !is_internal_protocol_line(&line)
        {
            for host in &hosts {
                ev.emit_log(host, stream, &line);
            }
        }
        if !collected.is_empty() {
            collected.push('\n');
        }
        collected.push_str(&line);
    }
    Ok(collected)
}

fn is_internal_protocol_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("PLUTO_WATCHDOG_")
        || trimmed.starts_with("PLUTO_CONTROLLER_ROLLBACK_")
        || trimmed.starts_with("PLUTO_ALREADY_")
        || trimmed.starts_with("PLUTO_COMMIT_FAILED:")
        || trimmed.starts_with("PLUTO_LOCK_TAKEN")
        || trimmed.starts_with("PLUTO_PROBE=")
}

/// Builds the argument vector passed to `ssh`.
pub fn build_ssh_args(
    target: &SshTarget,
    mode: SshMode,
    control_dir: Option<&Path>,
    remote_cmd: &str,
) -> Vec<String> {
    let mut args = ssh_option_args(target, mode, control_dir);

    if let Some(jump) = &target.proxy_jump
        && !jump.is_empty()
    {
        args.push("-J".to_string());
        args.push(jump.clone());
    }
    args.extend(target.ssh_opts.iter().cloned());

    args.push("--".to_string());
    args.push(target.destination());
    args.push(remote_cmd.to_string());
    args
}

fn ssh_option_args(
    target: &SshTarget,
    mode: SshMode,
    control_dir: Option<&Path>,
) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(port) = target.port {
        args.push("-p".to_string());
        args.push(port.to_string());
    }
    args.extend([
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=15".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
    ]);

    match mode {
        SshMode::Multiplexed => {
            let path_pattern = control_dir
                .map(|d| format!("{}/%C", d.display()))
                .unwrap_or_else(|| "/tmp/pluto-%C".to_string());
            args.extend([
                "-o".to_string(),
                "ControlMaster=auto".to_string(),
                "-o".to_string(),
                "ControlPersist=60s".to_string(),
                "-o".to_string(),
                format!("ControlPath={path_pattern}"),
            ]);
        }
        SshMode::Fresh => {
            args.extend([
                "-o".to_string(),
                "ControlMaster=no".to_string(),
                "-o".to_string(),
                "ControlPath=none".to_string(),
            ]);
        }
    }

    args
}

/// Wraps `remote_cmd` in `sudo -n -- sh -c` when the remote session is non-root.
pub fn wrap_privileged_cmd(remote_cmd: &str, is_root: bool) -> String {
    if is_root {
        remote_cmd.to_string()
    } else {
        format!("sudo -n -- sh -c {}", shell_quote(remote_cmd))
    }
}

/// Quotes a single shell argument using POSIX single-quote escaping.
pub fn shell_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Joins an argument slice into a safely quoted remote shell command string.
pub fn join_shell_args(args: &[String]) -> String {
    args.iter()
        .map(|a| shell_quote(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_and_joins_shell_arguments_safely() {
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("simple"), "'simple'");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), "'it'\"'\"'s'");
        assert_eq!(shell_quote("$HOME`id`\n"), "'$HOME`id`\n'");

        let joined = join_shell_args(&[
            "systemctl".to_string(),
            "status".to_string(),
            "foo bar".to_string(),
        ]);
        assert_eq!(joined, "'systemctl' 'status' 'foo bar'");
    }

    #[test]
    fn formats_target_destination_with_and_without_user() {
        let no_user = SshTarget {
            name: "nuc-01".to_string(),
            host: "nuc-01.vpn.internal".to_string(),
            user: None,
            port: None,
            proxy_jump: None,
            ssh_opts: Vec::new(),
        };
        assert_eq!(no_user.destination(), "nuc-01.vpn.internal");
        let default_args = build_ssh_args(&no_user, SshMode::Fresh, None, "true");
        assert!(!default_args.contains(&"-p".to_string()));

        let with_user = SshTarget {
            name: "nuc-01".to_string(),
            host: "nuc-01.vpn.internal".to_string(),
            user: Some("root".to_string()),
            port: Some(2222),
            proxy_jump: None,
            ssh_opts: Vec::new(),
        };
        assert_eq!(with_user.destination(), "root@nuc-01.vpn.internal");
    }

    #[test]
    fn builds_multiplexed_and_fresh_ssh_args() {
        let target = SshTarget {
            name: "raspi-01".to_string(),
            host: "10.0.0.5".to_string(),
            user: Some("ops".to_string()),
            port: Some(2222),
            proxy_jump: Some("root@jump.example.com".to_string()),
            ssh_opts: vec!["-o".to_string(), "StrictHostKeyChecking=accept-new".to_string()],
        };
        let control_dir = Path::new("/tmp/pluto-999-0");
        let mux = build_ssh_args(&target, SshMode::Multiplexed, Some(control_dir), "uname -a");
        assert!(mux.contains(&"-p".to_string()));
        assert!(mux.contains(&"2222".to_string()));
        assert!(mux.contains(&"ControlMaster=auto".to_string()));
        let cp = mux
            .iter()
            .find(|a| a.starts_with("ControlPath="))
            .unwrap();
        assert!(cp.len() < 100);
        let jump_idx = mux.iter().position(|a| a == "-J").unwrap();
        assert_eq!(mux[jump_idx + 1], "root@jump.example.com");
        assert_eq!(
            &mux[mux.len() - 5..],
            &[
                "-o",
                "StrictHostKeyChecking=accept-new",
                "--",
                "ops@10.0.0.5",
                "uname -a"
            ]
        );

        let fresh = build_ssh_args(&target, SshMode::Fresh, None, "true");
        assert!(fresh.contains(&"ControlMaster=no".to_string()));
        assert!(fresh.contains(&"ControlPath=none".to_string()));
        assert!(fresh.contains(&"-J".to_string()));
    }

    #[test]
    fn wraps_privileged_commands_only_for_non_root() {
        assert_eq!(wrap_privileged_cmd("rm -f /run/pluto.lock", true), "rm -f /run/pluto.lock");
        assert_eq!(
            wrap_privileged_cmd("rm -f /run/pluto.lock", false),
            "sudo -n -- sh -c 'rm -f /run/pluto.lock'"
        );
    }

    #[test]
    fn formats_nix_ssh_opts_and_parses_ssh_uris() {
        let target = SshTarget {
            name: "vm-01".to_string(),
            host: "10.100.0.241".to_string(),
            user: Some("ops".to_string()),
            port: Some(2222),
            proxy_jump: Some("root@jump.internal".to_string()),
            ssh_opts: vec!["-o".to_string(), "StrictHostKeyChecking=accept-new".to_string()],
        };
        assert_eq!(target.ssh_ng_uri(), "ssh-ng://ops@10.100.0.241");
        let opts = target.nix_ssh_opts(Some(Path::new("/tmp/pluto-ctrl")));
        assert!(opts.contains("-p 2222"));
        assert!(opts.contains("-J root@jump.internal"));
        assert!(opts.contains("StrictHostKeyChecking=accept-new"));
        assert!(opts.contains("ControlPath=/tmp/pluto-ctrl/%C"));

        let parsed = parse_ssh_uri("ssh://builder@build.internal:2202").unwrap();
        assert_eq!(parsed.user.as_deref(), Some("builder"));
        assert_eq!(parsed.host, "build.internal");
        assert_eq!(parsed.port, Some(2202));

        let parsed_ng = parse_ssh_uri("ssh-ng://build.internal").unwrap();
        assert_eq!(parsed_ng.user, None);
        assert_eq!(parsed_ng.host, "build.internal");
        assert_eq!(parsed_ng.port, None);

        let parsed_alias = parse_ssh_uri("my-builder").unwrap();
        assert_eq!(parsed_alias.user, None);
        assert_eq!(parsed_alias.host, "my-builder");
        assert_eq!(parsed_alias.port, None);

        let parsed_user_host = parse_ssh_uri("root@10.100.0.240:2222").unwrap();
        assert_eq!(parsed_user_host.user.as_deref(), Some("root"));
        assert_eq!(parsed_user_host.host, "10.100.0.240");
        assert_eq!(parsed_user_host.port, Some(2222));

        let parsed_ipv6 = parse_ssh_uri("ssh://[2001:db8::1]:2222").unwrap();
        assert_eq!(parsed_ipv6.host, "2001:db8::1");
        assert_eq!(parsed_ipv6.port, Some(2222));

        assert!(parse_ssh_uri("https://example.com").is_err());
        assert!(parse_ssh_uri("ssh://").is_err());
        assert!(parse_ssh_uri("").is_err());
    }

    #[test]
    fn adds_onboarding_hints_on_host_key_and_sudo_errors() {
        let target = SshTarget {
            name: "vm-01".to_string(),
            host: "10.100.0.241".to_string(),
            user: Some("ops".to_string()),
            port: None,
            proxy_jump: None,
            ssh_opts: Vec::new(),
        };

        let hk = target.enrich_stderr(255, false, "Host key verification failed.".into());
        assert!(hk.contains("hint: run 'ssh ops@10.100.0.241'"));

        let sudo = target.enrich_stderr(1, true, "sudo: a password is required".into());
        assert!(sudo.contains("security.sudo.wheelNeedsPassword = false"));
    }
}
