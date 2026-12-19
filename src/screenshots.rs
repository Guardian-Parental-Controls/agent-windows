use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout};

use crate::screenshot;

const CAPTURE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_PENDING_CAPTURES: usize = 32;

static SCREENSHOT_POLICY: std::sync::OnceLock<screenshot::SharedScreenshotPolicy> =
    std::sync::OnceLock::new();
static SCREENSHOT_TRIGGER_TX: Mutex<Option<mpsc::UnboundedSender<Option<String>>>> =
    Mutex::new(None);
static SCREENSHOT_SCHEDULER_WAKE_TX: Mutex<Option<mpsc::UnboundedSender<()>>> = Mutex::new(None);

pub fn get_screenshot_policy_handle() -> &'static screenshot::SharedScreenshotPolicy {
    SCREENSHOT_POLICY.get_or_init(screenshot::new_shared_screenshot_policy)
}

pub fn set_screenshot_trigger_tx(sender: mpsc::UnboundedSender<Option<String>>) {
    if let Ok(mut guard) = SCREENSHOT_TRIGGER_TX.lock() {
        *guard = Some(sender);
    }
}

pub fn clear_screenshot_handles() {
    if let Ok(mut guard) = SCREENSHOT_TRIGGER_TX.lock() {
        *guard = None;
    }
    if let Ok(mut guard) = SCREENSHOT_SCHEDULER_WAKE_TX.lock() {
        *guard = None;
    }
}

pub fn wake_screenshot_scheduler() {
    if let Ok(guard) = SCREENSHOT_SCHEDULER_WAKE_TX.lock() {
        if let Some(sender) = guard.as_ref() {
            let _ = sender.send(());
        }
    }
}

/// Runs in a disposable child process, never in the agent's blocking thread pool.
/// Keep stdout reserved for reports; capture diagnostics belong on stderr.
pub fn run_capture_helper(linux_username: Option<&str>) {
    let captures = screenshot::capture_screenshots(linux_username);
    for capture in captures {
        match screenshot::build_screenshot_report(&capture) {
            Ok(serialized) => println!("{serialized}"),
            Err(error) => {
                eprintln!("Failed to build screenshot report: {error}");
            }
        }
    }
}

fn capture_command(username: Option<&str>) -> std::io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.arg("--screenshot-helper");
    if let Some(username) = username {
        command.arg(username);
    }
    Ok(command)
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
}

// Killing only runuser (or its helper parent) leaves desktop tools running with
// inherited stdout pipes. Give the entire capture its own process group.
#[cfg(target_os = "linux")]
struct CaptureProcessGroup(u32);

#[cfg(target_os = "linux")]
impl Drop for CaptureProcessGroup {
    fn drop(&mut self) {
        // SAFETY: this PID was assigned to the private group at spawn; the
        // negative PID targets that group, never the agent's own process group.
        unsafe {
            libc::kill(-(self.0 as i32), libc::SIGKILL);
        }
    }
}

async fn collect_capture(
    mut command: Command,
    report_tx: &mpsc::UnboundedSender<String>,
    shutdown: &mut watch::Receiver<bool>,
    limit: Duration,
) -> bool {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        command.as_std_mut().process_group(0);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            eprintln!("Failed to start screenshot helper: {error}");
            return true;
        }
    };
    #[cfg(target_os = "linux")]
    let process_group = CaptureProcessGroup(child.id().expect("spawned capture PID"));
    let mut stdout = child.stdout.take().expect("piped capture stdout");
    let mut output = Vec::new();
    let result = {
        // Drain stdout concurrently: a screenshot is larger than a pipe buffer.
        let collect = async {
            tokio::try_join!(child.wait(), stdout.read_to_end(&mut output))
                .map(|(status, _)| status)
        };
        tokio::select! {
            biased;
            _ = wait_for_shutdown(shutdown) => None,
            result = timeout(limit, collect) => Some(result),
        }
    };
    #[cfg(target_os = "linux")]
    drop(process_group);
    // Explicitly terminate and reap on timeout/shutdown. Unlike spawn_blocking,
    // this does not leave an uncancellable task holding the websocket sender.
    if child.id().is_some() {
        let _ = child.kill().await;
    }
    match result {
        None => return false,
        Some(Err(_)) => eprintln!("Screenshot capture timed out; the next request will retry"),
        Some(Ok(Err(error))) => eprintln!("Screenshot helper failed: {error}"),
        Some(Ok(Ok(status))) if !status.success() => {
            eprintln!("Screenshot helper exited with {status}");
        }
        Some(Ok(Ok(_))) => {
            for report in String::from_utf8_lossy(&output).lines() {
                if report_tx.send(report.to_owned()).is_err() {
                    return false;
                }
            }
        }
    }
    true
}

fn queue_capture(pending: &mut VecDeque<Option<String>>, username: Option<String>) {
    if username.is_none() {
        // A whole-device capture covers all queued per-user requests.
        pending.clear();
    } else if pending
        .iter()
        .any(|target| target.is_none() || *target == username)
    {
        return;
    }
    if pending.len() < MAX_PENDING_CAPTURES {
        pending.push_back(username);
    } else {
        eprintln!("Screenshot request queue is full; skipping capture request");
    }
}

pub fn spawn_screenshot_capture_worker(
    trigger_rx: mpsc::UnboundedReceiver<Option<String>>,
    report_tx: mpsc::UnboundedSender<String>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_capture_worker(
        trigger_rx,
        report_tx,
        shutdown,
        capture_command,
        CAPTURE_TIMEOUT,
    )
}

fn spawn_capture_worker(
    mut trigger_rx: mpsc::UnboundedReceiver<Option<String>>,
    report_tx: mpsc::UnboundedSender<String>,
    mut shutdown: watch::Receiver<bool>,
    command_for: impl Fn(Option<&str>) -> std::io::Result<Command> + Send + 'static,
    limit: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut pending: VecDeque<Option<String>> = VecDeque::new();
        let mut triggers_open = true;
        loop {
            if *shutdown.borrow() {
                break;
            }
            if let Some(username) = pending.pop_front() {
                let command = match command_for(username.as_deref()) {
                    Ok(command) => command,
                    Err(error) => {
                        eprintln!("Failed to prepare screenshot helper: {error}");
                        continue;
                    }
                };
                let capture = collect_capture(command, &report_tx, &mut shutdown, limit);
                tokio::pin!(capture);
                loop {
                    tokio::select! {
                        done = &mut capture => {
                            if !done {
                                return;
                            }
                            break;
                        }
                        trigger = trigger_rx.recv(), if triggers_open => {
                            match trigger {
                                Some(username) => queue_capture(&mut pending, username),
                                None => triggers_open = false,
                            }
                        }
                    }
                }
                continue;
            }
            if !triggers_open {
                break;
            }
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown) => break,
                maybe_trigger = trigger_rx.recv() => {
                    match maybe_trigger {
                        Some(username) => queue_capture(&mut pending, username),
                        None => break,
                    }
                }
            }
        }
    })
}

pub fn spawn_screenshot_scheduler(
    trigger_tx: mpsc::UnboundedSender<Option<String>>,
    policy: screenshot::SharedScreenshotPolicy,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let (wake_tx, wake_rx) = mpsc::unbounded_channel::<()>();
    if let Ok(mut guard) = SCREENSHOT_SCHEDULER_WAKE_TX.lock() {
        *guard = Some(wake_tx);
    }

    spawn_scheduler(trigger_tx, policy, shutdown, wake_rx)
}

fn effective_policy(policy: &screenshot::SharedScreenshotPolicy) -> (bool, u64) {
    let guard = policy.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    (guard.enabled, guard.interval_seconds.clamp(60, 3600))
}

fn spawn_scheduler(
    trigger_tx: mpsc::UnboundedSender<Option<String>>,
    policy: screenshot::SharedScreenshotPolicy,
    mut shutdown: watch::Receiver<bool>,
    mut wake_rx: mpsc::UnboundedReceiver<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut current = effective_policy(&policy);
        let mut deadline = Instant::now() + Duration::from_secs(current.1);
        loop {
            let updated = effective_policy(&policy);
            if updated != current {
                current = updated;
                deadline = Instant::now() + Duration::from_secs(current.1);
            }
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown) => break,
                _ = sleep_until(deadline), if current.0 => {
                    if effective_policy(&policy).0 && trigger_tx.send(None).is_err() {
                        break;
                    }
                    deadline = Instant::now() + Duration::from_secs(current.1);
                }
                wake = wake_rx.recv() => {
                    if wake.is_none() {
                        break;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn unchanged_policy_wakes_do_not_postpone_repeated_captures() {
        let policy = screenshot::new_shared_screenshot_policy();
        {
            let mut policy = policy.lock().unwrap();
            policy.enabled = true;
            policy.interval_seconds = 60;
        }
        let (trigger_tx, mut triggers) = mpsc::unbounded_channel();
        let (wake, wake_rx) = mpsc::unbounded_channel();
        let (stop, shutdown) = watch::channel(false);
        let scheduler = spawn_scheduler(trigger_tx, policy, shutdown, wake_rx);
        tokio::task::yield_now().await;
        for _ in 0..4 {
            tokio::time::advance(Duration::from_secs(59)).await;
            wake.send(()).unwrap();
            tokio::task::yield_now().await;
            assert!(triggers.try_recv().is_err());
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            assert_eq!(triggers.try_recv().unwrap(), None);
        }
        stop.send(true).unwrap();
        scheduler.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn changed_policy_reschedules_and_disabled_policy_stops_captures() {
        let policy = screenshot::new_shared_screenshot_policy();
        let (trigger_tx, mut triggers) = mpsc::unbounded_channel();
        let (wake, wake_rx) = mpsc::unbounded_channel();
        let (stop, shutdown) = watch::channel(false);
        let scheduler = spawn_scheduler(trigger_tx, policy.clone(), shutdown, wake_rx);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(600)).await;
        assert!(triggers.try_recv().is_err());
        {
            let mut policy = policy.lock().unwrap();
            policy.enabled = true;
            policy.interval_seconds = 60;
        }
        wake.send(()).unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(triggers.try_recv().unwrap(), None);
        policy.lock().unwrap().interval_seconds = 120;
        wake.send(()).unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert!(triggers.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(triggers.try_recv().unwrap(), None);
        policy.lock().unwrap().enabled = false;
        wake.send(()).unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(600)).await;
        tokio::task::yield_now().await;
        assert!(triggers.try_recv().is_err());
        stop.send(true).unwrap();
        scheduler.await.unwrap();
    }

    #[test]
    fn pending_requests_are_bounded_and_coalesced() {
        let mut pending = VecDeque::new();
        for _ in 0..1000 {
            queue_capture(&mut pending, Some("child".into()));
        }
        assert_eq!(pending.len(), 1);
        queue_capture(&mut pending, Some("other".into()));
        queue_capture(&mut pending, None);
        queue_capture(&mut pending, Some("child".into()));
        assert_eq!(pending, VecDeque::from([None]));
        pending.clear();
        for index in 0..MAX_PENDING_CAPTURES {
            queue_capture(&mut pending, Some(index.to_string()));
        }
        queue_capture(&mut pending, Some("overflow".into()));
        assert_eq!(pending.len(), MAX_PENDING_CAPTURES);
    }

    #[cfg(unix)]
    fn test_command(username: Option<&str>) -> std::io::Result<Command> {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            if username == Some("hang") {
                "exec sleep 30"
            } else {
                "printf 'captured\\n'"
            },
        ]);
        Ok(command)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timed_out_capture_does_not_block_the_next_request() {
        let (trigger_tx, triggers) = mpsc::unbounded_channel();
        let (reports, mut report_rx) = mpsc::unbounded_channel();
        let (stop, shutdown) = watch::channel(false);
        let worker = spawn_capture_worker(
            triggers, reports, shutdown, test_command, Duration::from_millis(100),
        );
        trigger_tx.send(Some("first".into())).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), report_rx.recv()).await.unwrap(),
            Some("captured".into()),
        );
        trigger_tx.send(Some("hang".into())).unwrap();
        trigger_tx.send(Some("next".into())).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), report_rx.recv()).await.unwrap(),
            Some("captured".into()),
        );
        stop.send(true).unwrap();
        timeout(Duration::from_secs(1), worker).await.unwrap().unwrap();
        assert_eq!(report_rx.recv().await, None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_interrupts_inflight_capture_and_releases_report_sender() {
        let (reports, mut report_rx) = mpsc::unbounded_channel();
        let (stop, mut shutdown) = watch::channel(false);
        let capture = tokio::spawn(async move {
            collect_capture(
                test_command(Some("hang")).unwrap(), &reports, &mut shutdown,
                Duration::from_secs(30),
            ).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.send(true).unwrap();
        assert!(!timeout(Duration::from_secs(1), capture).await.unwrap().unwrap());
        assert_eq!(report_rx.recv().await, None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn capture_output_larger_than_a_pipe_is_drained() {
        let (reports, mut report_rx) = mpsc::unbounded_channel();
        let (_stop, mut shutdown) = watch::channel(false);
        let mut command = Command::new("sh");
        command.args(["-c", "i=0; while [ $i -lt 20000 ]; do printf 12345678; i=$((i+1)); done"]);
        assert!(collect_capture(
            command, &reports, &mut shutdown, Duration::from_secs(5),
        ).await);
        assert_eq!(report_rx.try_recv().unwrap().len(), 160000);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn shutdown_also_terminates_descendants_holding_stdout() {
        let pid_file = std::env::temp_dir().join(format!(
            "guardian-screenshot-test-{}-{}.pid",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
        ));
        let (reports, _report_rx) = mpsc::unbounded_channel();
        let (stop, mut shutdown) = watch::channel(false);
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 30 & echo $! > \"$1\"; wait", "--"]);
        command.arg(&pid_file);
        let capture = tokio::spawn(async move {
            collect_capture(command, &reports, &mut shutdown, Duration::from_secs(30)).await
        });
        let pid = timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(text) = std::fs::read_to_string(&pid_file) {
                    if let Ok(pid) = text.trim().parse::<u32>() {
                        break pid;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.unwrap();
        stop.send(true).unwrap();
        assert!(!timeout(Duration::from_secs(1), capture).await.unwrap().unwrap());
        timeout(Duration::from_secs(2), async {
            loop {
                // A zombie is terminated and awaiting the system reaper.
                match std::fs::read_to_string(format!("/proc/{pid}/status")) {
                    Err(_) => break,
                    Ok(status) if status.lines().any(|line| line.starts_with("State:\tZ")) => break,
                    _ => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        }).await.unwrap();
        std::fs::remove_file(pid_file).unwrap();
    }
}
