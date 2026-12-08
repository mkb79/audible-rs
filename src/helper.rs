//! Version 1 of the external helper protocol. One child serves one session.
//!
//! Each request and reply is one UTF-8 JSON object followed by a newline.
//! A helper flushes each reply before waiting for the next request. Only one
//! exchange is outstanding at a time. Both peers send `version: 1`, a
//! nonempty `message` type, an object `data`, and optionally opaque `state`.
//! The caller defines the message types and which reply finishes its workflow.
//! The bridge neither interprets the state nor sends it back automatically.
//! A missing or null state means there is no state to return.
//! Each line is limited to 1 MiB including the newline. Each exchange and the
//! final shutdown have a 30-second deadline; time between exchanges is unbounded.
//!
//! A helper can end an exchange with `{"version":1,"message":"error",
//! "error_code":"unavailable","error":"Service unavailable"}` on stdout.
//! Only the code is required in addition to the version and message type.
//! The optional text is for the user and must be safe to display. Stderr is
//! discarded. An error, including cancellation in flight, ends the session.
//! After the last successful reply the caller invokes [`Session::finish`]:
//! EOF on stdin tells the helper to exit successfully without further output.

use std::io;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdout, Command};
use tokio::time::timeout;

const VERSION: u32 = 1;
// Includes the terminating newline. Bound reads even if a helper never sends it.
const MAX_LINE_BYTES: usize = 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
// A stuck `taskkill` must not itself become the hang it is meant to clear.
#[cfg(windows)]
const KILL_TREE_TIMEOUT: Duration = Duration::from_secs(5);

/// A request or a successful reply. Payload and state may be sensitive.
#[derive(Serialize)]
pub struct Message {
    /// Application-defined message type. `error` is reserved for failed replies.
    pub message: String,
    /// Fields defined by the sender and receiver for this message type.
    pub data: Map<String, Value>,
    /// Optional per-session value whose contents are opaque to the bridge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<Value>,
}

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("could not start the helper")]
    Start(#[source] io::Error),
    #[error("helper I/O failed")]
    Io(#[from] io::Error),
    #[error("helper timed out")]
    Timeout(#[from] tokio::time::error::Elapsed),
    #[error("helper exited with {0}")]
    Exit(ExitStatus),
    #[error("helper session has ended")]
    Closed,
    #[error("unsupported helper protocol version {0}")]
    Version(u32),
    #[error("helper protocol: {0}")]
    Protocol(&'static str),
    /// Only the helper's explicit error fields are exposed to the caller.
    #[error("helper reported {code}")]
    Reported {
        code: String,
        message: Option<String>,
    },
}

#[derive(Serialize)]
struct Request<'a> {
    version: u32,
    #[serde(flatten)]
    body: &'a Message,
}

#[derive(Deserialize)]
struct Reply {
    version: u32,
    message: String,
    data: Option<Map<String, Value>>,
    state: Option<Value>,
    error_code: Option<String>,
    error: Option<String>,
}

fn decode_reply(line: &[u8]) -> Result<Message, BridgeError> {
    // Serde diagnostics can contain the offending input. Keep it off stderr.
    let reply: Reply = serde_json::from_slice(line)
        .map_err(|_| BridgeError::Protocol("invalid JSON reply or field type"))?;
    if reply.version != VERSION {
        return Err(BridgeError::Version(reply.version));
    }
    if reply.message == "error" {
        let code = reply
            .error_code
            .filter(|code| !code.trim().is_empty())
            .ok_or(BridgeError::Protocol("error reply requires error_code"))?;
        return Err(BridgeError::Reported {
            code,
            message: reply.error,
        });
    }
    if reply.message.trim().is_empty() || reply.error_code.is_some() || reply.error.is_some() {
        return Err(BridgeError::Protocol("invalid success reply"));
    }
    Ok(Message {
        message: reply.message,
        data: reply.data.ok_or(BridgeError::Protocol(
            "success reply requires a data object",
        ))?,
        state: reply.state,
    })
}

struct Process {
    child: Child,
    stdout: BufReader<ChildStdout>,
}

impl Process {
    async fn exchange(&mut self, frame: &[u8]) -> Result<Message, BridgeError> {
        // A broken pipe means the helper closed its input: it has exited or is
        // exiting. Keep that error rather than return it, and fall through to
        // read any reply and then the exit status. A helper that dies before it
        // reads — a command that is not runnable, say — is then reported by that
        // status (e.g. exit 127), not as a bare write error, whichever side of
        // the write/exit race wins. Only a broken pipe is softened this way; any
        // other write fault is a genuine I/O error.
        let write_err = match self.write_frame(frame).await {
            Ok(()) => None,
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Some(err),
            Err(err) => return Err(BridgeError::Io(err)),
        };

        // The reply line can carry the content key; hold it in a zeroizing
        // buffer so the assembled line is wiped on drop rather than left in
        // freed heap. (A reply that outgrows the buffer may still leave
        // reallocated copies — transport-wide key hygiene is tracked in
        // AUD-347.)
        let mut line = zeroize::Zeroizing::new(Vec::new());
        (&mut self.stdout)
            .take(MAX_LINE_BYTES as u64)
            .read_until(b'\n', &mut line)
            .await?;
        if line.is_empty() {
            return Err(self.exit_error().await);
        }
        if !line.ends_with(b"\n") {
            return Err(BridgeError::Protocol(
                "reply is too long or missing its newline",
            ));
        }
        let reply = decode_reply(&line)?;
        match write_err {
            None => Ok(reply),
            // The request was not fully written, so a success reply (perhaps a
            // stale one from a past exchange) cannot be trusted to answer it;
            // surface the pipe failure instead. A reported error has already
            // propagated above through `decode_reply`.
            Some(err) => Err(BridgeError::Io(err)),
        }
    }

    /// Writes one framed request to the helper's stdin and flushes it.
    async fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        let stdin = self.child.stdin.as_mut().expect("stdin was piped");
        stdin.write_all(frame).await?;
        stdin.flush().await
    }

    /// Reaps the child and classifies its exit when no reply came back: a clean
    /// exit is a protocol breach (it owed a reply), a nonzero one is its status.
    async fn exit_error(&mut self) -> BridgeError {
        match self.child.wait().await {
            Ok(status) if status.success() => {
                BridgeError::Protocol("helper exited before replying")
            }
            Ok(status) => BridgeError::Exit(status),
            Err(err) => BridgeError::Io(err),
        }
    }

    async fn finish(&mut self) -> Result<(), BridgeError> {
        drop(self.child.stdin.take());
        if !self.stdout.fill_buf().await?.is_empty() {
            return Err(BridgeError::Protocol(
                "unexpected output after the final reply",
            ));
        }
        let status = self.child.wait().await?;
        if !status.success() {
            return Err(BridgeError::Exit(status));
        }
        Ok(())
    }
}

/// Ends the helper's whole process group on Unix when the process is dropped,
/// so a helper the shell forked is not orphaned past the deadline (AUD-347 B).
/// The group was created in [`Session::start`] and is led by the shell, whose
/// pid is the group id. Only a still-running child is signalled: a child a
/// clean [`Process::finish`] (or [`Process::exit_error`]) has already reaped
/// reports no pid, so nothing is sent. `kill_on_drop` still reaps the shell;
/// this adds the rest of the group. Windows uses `kill_tree` instead.
#[cfg(unix)]
impl Drop for Process {
    fn drop(&mut self) {
        let Some(pid) = self.child.id() else { return };
        let Ok(pgid) = i32::try_from(pid) else { return };
        // SAFETY: `kill(2)` with no borrowed state; `-pgid` targets the process
        // group the child leads, which `Session::start` created for it.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

/// A single helper process. Dropping the session terminates a still-running child.
pub struct Session {
    process: Option<Process>,
}

impl Session {
    /// Start the supplied executable and arguments once. No shell or mode argument
    /// is added. A fresh request deadline starts with each call to [`Self::exchange`].
    pub fn start(mut command: Command) -> Result<Self, BridgeError> {
        // Put the helper in its own process group, so the drop path can signal
        // the whole group. When the configured command is not exec-replaced (it
        // carries an env-var prefix, say) the shell stays the parent and forks
        // the real helper; `kill_on_drop` alone reaps only the shell and would
        // orphan that helper past the deadline (AUD-347 B). The group leader is
        // the shell, so its pid is the group id the `Drop` for `Process`
        // signals. Windows tracks the same cleanup via `kill_tree` (AUD-340).
        #[cfg(unix)]
        command.process_group(0);
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(BridgeError::Start)?;
        let stdout = BufReader::new(child.stdout.take().expect("stdout was piped"));
        Ok(Self {
            process: Some(Process { child, stdout }),
        })
    }

    /// Send one message and receive one reply. Only a successful exchange
    /// returns the process to the session. A cancelled read can never leave
    /// a stale reply queued for a later request.
    pub async fn exchange(&mut self, request: &Message) -> Result<Message, BridgeError> {
        let mut process = self.process.take().ok_or(BridgeError::Closed)?;
        if request.message.trim().is_empty() || request.message == "error" {
            return Err(BridgeError::Protocol("invalid request message type"));
        }
        let mut frame = serde_json::to_vec(&Request {
            version: VERSION,
            body: request,
        })
        .map_err(|_| BridgeError::Protocol("request cannot be serialized"))?;
        frame.push(b'\n');
        if frame.len() > MAX_LINE_BYTES {
            return Err(BridgeError::Protocol("request exceeds the line limit"));
        }
        match timeout(IO_TIMEOUT, process.exchange(&frame)).await {
            Ok(result) => {
                let reply = result?;
                self.process = Some(process);
                Ok(reply)
            }
            // The helper neither replied nor closed its output within the
            // deadline. On Windows a descendant of the shell can hold the
            // output pipe open and keep tokio's blocking reader parked, which
            // stalls the runtime at shutdown; end the whole tree while the
            // shell is still alive so that read can finish (AUD-340).
            // `kill_on_drop` ends the shell itself as `process` drops here; on
            // Unix that drop also ends the shell's process group, so a forked
            // helper is not left orphaned past the deadline (AUD-347 B).
            Err(elapsed) => {
                #[cfg(windows)]
                kill_tree(process.child.id()).await;
                Err(elapsed.into())
            }
        }
    }

    /// Close stdin, reject unsolicited output, and verify the exit status.
    pub async fn finish(mut self) -> Result<(), BridgeError> {
        let mut process = self.process.take().ok_or(BridgeError::Closed)?;
        match timeout(IO_TIMEOUT, process.finish()).await {
            Ok(result) => result,
            // As in `exchange`: a helper that never closes its output in time
            // can keep a Windows reader parked, so end its tree before dropping.
            Err(elapsed) => {
                #[cfg(windows)]
                kill_tree(process.child.id()).await;
                Err(elapsed.into())
            }
        }
    }
}

/// Ends a shell and every process it started. On Windows, killing the shell
/// alone leaves the program it launched holding the output pipe open, which
/// keeps tokio's blocking reader parked and stalls the runtime at shutdown
/// (AUD-340); `/T` ends the whole tree. Best effort: if `taskkill` cannot run,
/// nothing changes. Unix needs none of this reader-unparking dance — its child
/// reads are truly async — but it still ends the helper's process group when the
/// process drops; see the `Drop` for [`Process`].
///
/// Bounded by its own deadline: a wedged `taskkill` must not keep the pending
/// `Timeout` from ever reaching the caller. If that deadline fires, the dropped
/// future's `kill_on_drop` reaps the `taskkill` child in turn.
#[cfg(windows)]
async fn kill_tree(pid: Option<u32>) {
    let Some(pid) = pid else { return };
    let mut command = Command::new("taskkill");
    command
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let _ = timeout(KILL_TREE_TIMEOUT, command.status()).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ping() -> Message {
        Message {
            message: "ping".into(),
            data: Map::new(),
            state: None,
        }
    }

    #[test]
    fn verifies_envelopes_without_exposing_raw_replies() {
        let reported =
            br#"{"version":1,"message":"error","error_code":"busy","error":"Try later"}"#;
        assert!(matches!(decode_reply(reported),
            Err(BridgeError::Reported { code, message: Some(text) })
                if code == "busy" && text == "Try later"));
        assert!(matches!(
            decode_reply(br#"{"version":1,"message":"error","error_code":"busy"}"#),
            Err(BridgeError::Reported { message: None, .. })
        ));
        assert!(matches!(
            decode_reply(br#"{"version":2,"message":"done","data":{}}"#),
            Err(BridgeError::Version(2))
        ));
        for invalid in [
            r#"{"version":1,"message":"error","error":"sensitive"}"#,
            r#"{"version":1,"message":"done","data":{"private":"sensitive"},"error_code":"conflict"}"#,
            r#"{"version":1,"message":"done"}"#,
            r#"{"version":1,"message":"done","data":"sensitive"}"#,
            r#"{"version":1,"message":"  ","data":{}}"#,
        ] {
            let Err(err) = decode_reply(invalid.as_bytes()) else {
                panic!("accepted invalid reply")
            };
            assert!(matches!(err, BridgeError::Protocol(_)));
            assert!(!format!("{err:?}").contains("sensitive"));
        }
    }

    #[tokio::test]
    async fn two_exchanges_share_a_process_and_finish_on_eof() {
        // The helper remembers the first request. Its second reply must be that
        // saved request even though the second request has a different type.
        #[cfg(unix)]
        let command = {
            let mut cmd = Command::new("sh");
            cmd.args([
                "-c",
                r#"
                IFS= read -r first || exit 1
                printf '%s\n' "$first"
                IFS= read -r second || exit 2
                printf '%s\n' "$first"
                if IFS= read -r extra; then exit 3; fi
            "#,
            ]);
            cmd
        };
        #[cfg(windows)]
        let command = {
            let mut cmd = Command::new("cmd");
            cmd.args(["/D", "/Q", "/V:ON", "/C"])
                .raw_arg("set /p first= & echo(!first!& set /p second= & echo(!first!& exit /b 0");
            cmd
        };
        let mut session = Session::start(command).unwrap();
        let mut first = ping();
        first
            .data
            .insert("text".into(), json!("line one\nline two"));
        first.state = Some(json!({"offset": 42}));
        let ack = session.exchange(&first).await.unwrap();
        assert_eq!(ack.data, first.data);
        assert_eq!(ack.state, first.state);
        let second = Message {
            message: "finish".into(),
            ..ping()
        };
        let remembered = session.exchange(&second).await.unwrap();
        assert_eq!(remembered.message, first.message);
        assert_eq!(remembered.state, first.state);
        session.finish().await.unwrap();
    }

    #[cfg(unix)]
    fn shell(script: &str) -> Session {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        Session::start(cmd).unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reported_error_ends_the_session() {
        let mut session =
            shell(r#"read -r line && echo '{"version":1,"message":"error","error_code":"busy"}'"#);
        assert!(matches!(
            session.exchange(&ping()).await,
            Err(BridgeError::Reported { .. })
        ));
        assert!(matches!(
            session.exchange(&ping()).await,
            Err(BridgeError::Closed)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn distinguishes_premature_eof_and_nonzero_exit() {
        let mut session = shell("read -r line && exit 0");
        assert!(matches!(
            session.exchange(&ping()).await,
            Err(BridgeError::Protocol(_))
        ));
        let mut session = shell("read -r line && exit 17");
        assert!(
            matches!(session.exchange(&ping()).await, Err(BridgeError::Exit(s)) if s.code()==Some(17))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exits_before_reading_are_reported_by_status_not_a_write_error() {
        // The helper exits 17 without reading stdin. Whether our write reaches
        // the pipe before the exit closes it, or the exit wins and the write
        // sees a broken pipe, the error is the exit status, never a bare write
        // error. Repeated to exercise both sides of the race.
        for _ in 0..50 {
            let mut session = shell("exit 17");
            assert!(
                matches!(session.exchange(&ping()).await, Err(BridgeError::Exit(s)) if s.code() == Some(17)),
                "a pre-read exit must surface as its status"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_truncated_oversized_and_unsolicited_replies() {
        let mut session = shell(r#"IFS= read -r line && printf '%s' "$line""#);
        assert!(matches!(
            session.exchange(&ping()).await,
            Err(BridgeError::Protocol(_))
        ));
        let mut session = shell("read -r line && printf '%1048577s' ' '");
        assert!(matches!(
            session.exchange(&ping()).await,
            Err(BridgeError::Protocol(_))
        ));
        let mut session = shell(r#"IFS= read -r line && printf '%s\n%s\n' "$line" "$line""#);
        session.exchange(&ping()).await.unwrap();
        assert!(matches!(
            session.finish().await,
            Err(BridgeError::Protocol(_))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_exchange_cannot_be_reused() {
        let mut session = shell("read -r first && read -r second");
        assert!(
            timeout(Duration::from_millis(50), session.exchange(&ping()))
                .await
                .is_err()
        );
        assert!(matches!(
            session.exchange(&ping()).await,
            Err(BridgeError::Closed)
        ));
    }

    #[cfg(unix)]
    fn process_alive(pid: i32) -> bool {
        // A process the group signal killed may briefly linger as an unreaped
        // zombie, for which `kill(pid, 0)` still succeeds; count a zombie as gone
        // so the test does not hinge on how fast the reaper runs (a container's
        // PID 1 may be no reaper at all). `/proc` is Linux-only; elsewhere fall
        // back to the bare liveness probe.
        #[cfg(target_os = "linux")]
        {
            // Read as bytes: `comm` is arbitrary and need not be UTF-8, so
            // `read_to_string` could fail on a valid entry.
            match std::fs::read(format!("/proc/{pid}/stat")) {
                // `stat` is `pid (comm) state …`; `comm` may hold spaces or
                // parens, so take the state as the first non-space byte after
                // the last ')'. 'Z' is a zombie — dead, awaiting reaping.
                Ok(stat) => {
                    let state = stat
                        .iter()
                        .rposition(|&b| b == b')')
                        .map(|close| &stat[close + 1..])
                        .and_then(|rest| rest.iter().find(|&&b| b != b' '));
                    !matches!(state, None | Some(&b'Z'))
                }
                // Only a missing entry means reaped, so gone. Any other error is
                // unexpected; treat the process as still present rather than
                // risk passing the cleanup assertion on a live helper.
                Err(err) => err.kind() != std::io::ErrorKind::NotFound,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            unsafe { libc::kill(pid, 0) == 0 }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_the_session_kills_a_shell_forked_helper() {
        // The shell is not exec-replaced: it forks a background "helper" (a long
        // sleep) and reports that child's pid, then waits. `kill_on_drop` would
        // reap only the shell and leave the forked helper running; the process
        // group `start` creates lets the drop take the whole group (AUD-347 B).
        let mut session = shell(
            r#"sleep 300 & printf '{"version":1,"message":"pong","data":{"pid":%d}}\n' "$!"; read -r _"#,
        );
        let reply = session.exchange(&ping()).await.unwrap();
        let pid = reply
            .data
            .get("pid")
            .and_then(Value::as_i64)
            .expect("pid in reply") as i32;
        assert!(process_alive(pid), "the forked helper should be running");

        drop(session);

        // The group SIGKILL is synchronous in `Drop`, but the kernel still needs
        // a moment to tear the process down and reap it, so poll briefly. Without
        // the group kill the sleep would outlive the session for its full 300 s.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while process_alive(pid) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !process_alive(pid),
            "the forked helper survived the session drop"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelling_a_future_that_owns_the_session_kills_the_group() {
        // The interrupt guard cancels work by letting another `select!` arm win,
        // which drops the work future. When that future owns the helper session,
        // the drop must end the helper's process group — the mechanism the
        // download / `until_signal` path relies on (AUD-347 B). Shown here
        // without raising a real signal, which would be process-wide.
        let mut session = shell(
            r#"sleep 300 & printf '{"version":1,"message":"pong","data":{"pid":%d}}\n' "$!"; read -r _"#,
        );
        let reply = session.exchange(&ping()).await.unwrap();
        let pid = reply
            .data
            .get("pid")
            .and_then(Value::as_i64)
            .expect("pid in reply") as i32;
        assert!(process_alive(pid), "the forked helper should be running");

        // `parked` owns the session and never completes; the ready arm wins, so
        // `select!` drops `parked` — and the session with it — a cancellation.
        let parked = async move {
            let _session = session;
            std::future::pending::<()>().await;
        };
        tokio::select! {
            _ = parked => unreachable!("the parked future never completes"),
            _ = std::future::ready(()) => {}
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while process_alive(pid) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !process_alive(pid),
            "the forked helper survived cancellation of the owning future"
        );
    }
}
