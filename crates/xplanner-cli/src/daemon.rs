//! Daemon process management, PID advisory locking, size-based log rotation, and OS service templates (`BL-CLI-005`).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;

/// Default log rotation threshold size (10 MiB).
pub(crate) const DEFAULT_MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

/// Default number of rotated log backups to keep (`.1`, `.2`).
pub(crate) const DEFAULT_LOG_BACKUPS: usize = 2;

/// Daemon start, stop, reload, and log rotation errors.
#[derive(Debug, Error)]
pub(crate) enum DaemonError {
    #[error("Server process is already running (pid={pid:?}, lock={path})")]
    AlreadyRunning { pid: Option<u32>, path: PathBuf },

    #[error("No running server process found (pid_file={0})")]
    NotRunning(PathBuf),

    #[error("Daemon failed to become ready within {secs}s; inspect logs at {log_path}")]
    StartupTimeout { secs: u64, log_path: PathBuf },

    #[error("Failed to send process signal: {0}")]
    SignalFailed(String),

    #[error("Daemon reload config validation failed: {0}")]
    ConfigValidationFailed(String),

    #[error("Daemon I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Size-based log rotation settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LogRotationConfig {
    pub max_log_bytes: u64,
    pub max_backups: usize,
}

impl Default for LogRotationConfig {
    fn default() -> Self {
        Self {
            max_log_bytes: DEFAULT_MAX_LOG_BYTES,
            max_backups: DEFAULT_LOG_BACKUPS,
        }
    }
}

/// Outcome of `server reload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReloadOutcome {
    /// Sent `SIGHUP` on Unix and verified daemon stayed alive.
    #[cfg(unix)]
    Signaled { pid: u32, log_rotated: bool },
    /// Clean restart required on platforms without `SIGHUP` support.
    #[cfg(not(unix))]
    RestartRequired { pid: u32 },
}

/// PID file + OS advisory lock (`File::try_lock`) guard.
///
/// Holds the file lock for the lifetime of the server process to prevent stale PIDs and double starts.
#[derive(Debug)]
pub(crate) struct PidLock {
    path: PathBuf,
    _file: File,
}

impl PidLock {
    pub(crate) fn acquire(path: &Path) -> Result<Self, DaemonError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;

        match file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                let existing_pid = read_pid_from_file(&mut file);
                return Err(DaemonError::AlreadyRunning {
                    pid: existing_pid,
                    path: path.to_path_buf(),
                });
            }
            Err(fs::TryLockError::Error(err)) => return Err(DaemonError::Io(err)),
        }

        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        writeln!(file, "{}", std::process::id())?;
        file.sync_all()?;

        Ok(Self {
            path: path.to_path_buf(),
            _file: file,
        })
    }
}

impl Drop for PidLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn read_pid_from_file(file: &mut File) -> Option<u32> {
    let mut raw = String::new();
    let _ = file.seek(SeekFrom::Start(0));
    if file.read_to_string(&mut raw).is_ok() {
        raw.trim().parse::<u32>().ok()
    } else {
        None
    }
}

/// Inspects the PID file lock state and returns the running PID, if any.
pub(crate) fn running_pid(pid_file: &Path) -> Result<Option<u32>, DaemonError> {
    if !pid_file.exists() {
        return Ok(None);
    }
    let mut file = OpenOptions::new().read(true).write(true).open(pid_file)?;
    match file.try_lock() {
        Ok(()) => {
            // Immediate lock acquisition means the previous process exited abnormally (stale PID file).
            drop(file);
            Ok(None)
        }
        Err(fs::TryLockError::WouldBlock) => Ok(read_pid_from_file(&mut file)),
        Err(fs::TryLockError::Error(err)) => Err(DaemonError::Io(err)),
    }
}

/// Builds a rotated backup log path (`<log_path>.<index>`).
pub(crate) fn backup_log_path(log_path: &Path, index: usize) -> PathBuf {
    let mut os = log_path.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

/// Immediately rotates the log file into `.1`, `.2`, ... backups.
fn force_rotate_log(log_path: &Path, config: LogRotationConfig) -> Result<bool, DaemonError> {
    if config.max_backups == 0 || !log_path.exists() {
        return Ok(false);
    }

    // Evict the oldest backup
    let oldest = backup_log_path(log_path, config.max_backups);
    if oldest.exists() {
        fs::remove_file(&oldest)?;
    }

    // Shift .(N-1) -> .N in reverse order
    for idx in (1..config.max_backups).rev() {
        let src = backup_log_path(log_path, idx);
        let dst = backup_log_path(log_path, idx + 1);
        if src.exists() {
            fs::rename(&src, &dst)?;
        }
    }

    // Move current log -> .1
    let first = backup_log_path(log_path, 1);
    fs::rename(log_path, &first)?;
    Ok(true)
}

/// Rotates the log file into `.1`, `.2`, ... when its size reaches `config.max_log_bytes`.
///
/// Returns `Ok(true)` if rotated, or `Ok(false)` if still below the threshold.
pub(crate) fn rotate_log_if_needed(
    log_path: &Path,
    config: LogRotationConfig,
) -> Result<bool, DaemonError> {
    if config.max_log_bytes == 0 || config.max_backups == 0 {
        return Ok(false);
    }
    let metadata = match fs::metadata(log_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(DaemonError::Io(err)),
    };
    if metadata.len() < config.max_log_bytes {
        return Ok(false);
    }
    force_rotate_log(log_path, config)
}

/// Log file writer that automatically rotates when writes exceed the configured size threshold.
#[derive(Debug)]
pub(crate) struct RotatingLogFile {
    path: PathBuf,
    config: LogRotationConfig,
    file: File,
    current_size: u64,
}

impl RotatingLogFile {
    pub(crate) fn open(
        path: impl Into<PathBuf>,
        config: LogRotationConfig,
    ) -> Result<Self, DaemonError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let _ = rotate_log_if_needed(&path, config)?;
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let current_size = file.metadata()?.len();
        Ok(Self {
            path,
            config,
            file,
            current_size,
        })
    }

    fn rotate_now(&mut self) -> std::io::Result<()> {
        self.file.flush()?;
        let _ = force_rotate_log(&self.path, self.config)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.current_size = self.file.metadata()?.len();
        Ok(())
    }
}

impl Write for RotatingLogFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let incoming = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if self.config.max_log_bytes > 0
            && self.current_size > 0
            && self.current_size.saturating_add(incoming) > self.config.max_log_bytes
        {
            self.rotate_now()?;
        }
        let written = self.file.write(buf)?;
        self.current_size = self
            .current_size
            .saturating_add(u64::try_from(written).unwrap_or(0));
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// Starts the background daemon (`xplan serve`) via self-reexec.
pub(crate) fn start_daemon(
    config_path: &Path,
    pid_file: &Path,
    log_dir: &Path,
    host: &str,
    port: u16,
    rotation: LogRotationConfig,
) -> Result<(u32, PathBuf), DaemonError> {
    if let Some(pid) = running_pid(pid_file)? {
        return Err(DaemonError::AlreadyRunning {
            pid: Some(pid),
            path: pid_file.to_path_buf(),
        });
    }

    fs::create_dir_all(log_dir)?;
    let log_path = log_dir.join("xplanflow-server.log");
    let _ = rotate_log_if_needed(&log_path, rotation)?;

    let stdout_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    let stderr_file = stdout_file.try_clone()?;

    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.arg("--config")
        .arg(config_path)
        .arg("serve")
        .env("XPLAN_DAEMON_LOG_PATH", &log_path)
        .env("XPLAN_MAX_LOG_BYTES", rotation.max_log_bytes.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let child = cmd.spawn()?;
    let child_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(10);
    let probe_addr = format!("{host}:{port}");
    while Instant::now() < deadline {
        if TcpStream::connect(&probe_addr).is_ok() {
            return Ok((child_pid, log_path));
        }
        thread::sleep(Duration::from_millis(150));
    }

    Err(DaemonError::StartupTimeout { secs: 10, log_path })
}

/// Validates the config file before sending `SIGHUP` to the running daemon.
pub(crate) fn reload_daemon(
    config_path: &Path,
    pid_file: &Path,
    log_dir: &Path,
    rotation: LogRotationConfig,
) -> Result<ReloadOutcome, DaemonError> {
    // Validate the config before signaling to avoid reloading a broken configuration.
    xplanner_service::AppConfig::load_from_path(config_path)
        .map_err(|e| DaemonError::ConfigValidationFailed(e.to_string()))?;

    let Some(pid) = running_pid(pid_file)? else {
        return Err(DaemonError::NotRunning(pid_file.to_path_buf()));
    };

    let log_path = log_dir.join("xplanflow-server.log");
    let log_rotated = rotate_log_if_needed(&log_path, rotation)?;

    #[cfg(unix)]
    {
        let status = Command::new("kill")
            .arg("-HUP")
            .arg(pid.to_string())
            .status()?;
        if !status.success() {
            return Err(DaemonError::SignalFailed(format!(
                "kill -HUP {pid} exited with status {status}"
            )));
        }

        // Briefly verify that the daemon handled SIGHUP and remained running.
        thread::sleep(Duration::from_millis(150));
        if running_pid(pid_file)? != Some(pid) {
            return Err(DaemonError::SignalFailed(format!(
                "pid={pid} did not remain running after SIGHUP"
            )));
        }

        Ok(ReloadOutcome::Signaled { pid, log_rotated })
    }

    #[cfg(not(unix))]
    {
        let _ = log_rotated;
        Ok(ReloadOutcome::RestartRequired { pid })
    }
}

/// Sends a termination signal to the running daemon and waits for the PID lock to release.
pub(crate) fn stop_daemon(
    pid_file: &Path,
    force: bool,
    wait_secs: u64,
) -> Result<u32, DaemonError> {
    let Some(pid) = running_pid(pid_file)? else {
        return Err(DaemonError::NotRunning(pid_file.to_path_buf()));
    };

    #[cfg(unix)]
    {
        let sig = if force { "-KILL" } else { "-TERM" };
        let status = Command::new("kill")
            .arg(sig)
            .arg(pid.to_string())
            .status()?;
        if !status.success() {
            return Err(DaemonError::SignalFailed(format!(
                "kill {sig} {pid} exited with status {status}"
            )));
        }
    }

    #[cfg(windows)]
    {
        let mut cmd = Command::new("taskkill");
        cmd.arg("/PID").arg(pid.to_string());
        if force {
            cmd.arg("/F");
        }
        let status = cmd.status()?;
        if !status.success() {
            return Err(DaemonError::SignalFailed(format!(
                "taskkill failed with status {status}"
            )));
        }
    }

    let deadline = Instant::now() + Duration::from_secs(wait_secs.max(1));
    while Instant::now() < deadline {
        if running_pid(pid_file)?.is_none() {
            return Ok(pid);
        }
        thread::sleep(Duration::from_millis(150));
    }

    Err(DaemonError::SignalFailed(format!(
        "pid={pid} did not stop within {wait_secs}s (consider passing --force)"
    )))
}

fn escape_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Renders an OS-native service unit template (`systemd` or `launchd`).
pub(crate) fn render_service_template(
    target: &str,
    exe_path: &Path,
    config_path: &Path,
    log_dir: &Path,
) -> String {
    let work_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stdout_log = log_dir.join("xplanflow-server.log");
    let stderr_log = log_dir.join("xplanflow-server.err.log");

    if target == "launchd" {
        let exe = escape_xml(&exe_path.display().to_string());
        let cfg = escape_xml(&config_path.display().to_string());
        let wd = escape_xml(&work_dir.display().to_string());
        let out_log = escape_xml(&stdout_log.display().to_string());
        let err_log = escape_xml(&stderr_log.display().to_string());
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.xplanflow.server</string>
  <key>WorkingDirectory</key>
  <string>{wd}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>--config</string>
    <string>{cfg}</string>
    <string>serve</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{out_log}</string>
  <key>StandardErrorPath</key>
  <string>{err_log}</string>
</dict>
</plist>
"#
        )
    } else {
        let exe = exe_path.display();
        let cfg = config_path.display();
        let wd = work_dir.display();
        format!(
            r"[Unit]
Description=XPlanFlow v2 Backend API Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={wd}
ExecStart={exe} --config {cfg} serve
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assertions for log rotation verification"
    )]
    fn size_based_log_rotation_keeps_two_backups_and_evicts_oldest(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let log_path = dir.path().join("xplanflow-server.log");
        let cfg = LogRotationConfig {
            max_log_bytes: 16,
            max_backups: 2,
        };

        let mut writer = RotatingLogFile::open(&log_path, cfg)?;
        writer.write_all(b"aaaaaaaaaaaa")?; // 12 bytes
        writer.flush()?;
        assert!(!backup_log_path(&log_path, 1).exists());

        // 12 + 10 > 16 -> rotates first chunk into .1
        writer.write_all(b"bbbbbbbbbb")?; // 10 bytes
        writer.flush()?;
        assert_eq!(
            fs::read_to_string(backup_log_path(&log_path, 1))?,
            "aaaaaaaaaaaa"
        );
        assert_eq!(fs::read_to_string(&log_path)?, "bbbbbbbbbb");

        // 10 + 10 > 16 -> rotates .1 -> .2, current -> .1
        writer.write_all(b"cccccccccc")?;
        writer.flush()?;
        assert_eq!(
            fs::read_to_string(backup_log_path(&log_path, 2))?,
            "aaaaaaaaaaaa"
        );
        assert_eq!(
            fs::read_to_string(backup_log_path(&log_path, 1))?,
            "bbbbbbbbbb"
        );
        assert_eq!(fs::read_to_string(&log_path)?, "cccccccccc");

        // 10 + 10 > 16 -> evicts oldest ("aaaa..."), keeps .2 ("bbbb...") & .1 ("cccc...")
        writer.write_all(b"dddddddddd")?;
        writer.flush()?;
        assert_eq!(
            fs::read_to_string(backup_log_path(&log_path, 2))?,
            "bbbbbbbbbb"
        );
        assert_eq!(
            fs::read_to_string(backup_log_path(&log_path, 1))?,
            "cccccccccc"
        );
        assert_eq!(fs::read_to_string(&log_path)?, "dddddddddd");
        assert!(!backup_log_path(&log_path, 3).exists());

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assertions for reload validation"
    )]
    fn reload_rejects_invalid_config_before_touching_daemon(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let bad_cfg = dir.path().join("bad.toml");
        fs::write(&bad_cfg, "[server]\nport = 0\n")?;
        let pid_file = dir.path().join("xplanflow.pid");

        let err = reload_daemon(
            &bad_cfg,
            &pid_file,
            dir.path(),
            LogRotationConfig::default(),
        );
        assert!(
            matches!(err, Err(DaemonError::ConfigValidationFailed(_))),
            "expected ConfigValidationFailed, got {err:?}"
        );
        Ok(())
    }

    #[test]
    fn renders_ready_to_install_systemd_and_launchd_descriptors() {
        let exe = Path::new("/usr/local/bin/xplan");
        let cfg = Path::new("/etc/xplanflow/xplanflow.toml");
        let logs = Path::new("/var/log/xplanflow");

        let systemd = render_service_template("systemd", exe, cfg, logs);
        assert!(systemd.contains(
            "ExecStart=/usr/local/bin/xplan --config /etc/xplanflow/xplanflow.toml serve"
        ));
        assert!(systemd.contains("ExecReload=/bin/kill -HUP $MAINPID"));
        assert!(systemd.contains("WorkingDirectory=/etc/xplanflow"));
        assert!(systemd.contains("WantedBy=multi-user.target"));

        let launchd = render_service_template(
            "launchd",
            exe,
            Path::new("/opt/xplanflow/A&B/xplanflow.toml"),
            logs,
        );
        assert!(launchd.contains("<string>com.xplanflow.server</string>"));
        assert!(launchd.contains("/opt/xplanflow/A&amp;B/xplanflow.toml"));
        assert!(launchd.contains("<key>StandardOutPath</key>"));
        assert!(launchd.contains("<key>StandardErrorPath</key>"));
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assertions for PID lock"
    )]
    fn pid_lock_prevents_double_acquire_and_releases_on_drop(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let pid_path = dir.path().join("xplanflow.pid");

        let lock = PidLock::acquire(&pid_path)?;
        assert_eq!(running_pid(&pid_path)?, Some(std::process::id()));
        assert!(matches!(
            PidLock::acquire(&pid_path),
            Err(DaemonError::AlreadyRunning { .. })
        ));

        drop(lock);
        assert_eq!(running_pid(&pid_path)?, None);
        Ok(())
    }
}
