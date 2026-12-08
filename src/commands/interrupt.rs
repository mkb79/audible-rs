//! Cancel a helper-running command on an interrupt signal, so an external DRM
//! helper is never orphaned by the default signal action killing the CLI
//! before its destructors run (AUD-347 B).
//!
//! On Unix the helper runs in its own process group (see
//! [`crate::helper::Session::start`]); dropping its session ends that group.
//! But `kill_on_drop` and the session's `Drop` only fire while the process is
//! alive to run them. A plain `#[tokio::main]` CLI installs no signal handler,
//! so a terminal Ctrl-C (SIGINT) or a `kill` (SIGTERM) would end it by the
//! default action, skipping every destructor and leaving a hung helper — one
//! not currently reading stdin, so blind to the closed pipe — orphaned until
//! it happens to read again (a conformant helper), or forever (one that hangs).
//! This runs a command's work under a guard that, on SIGINT or SIGTERM, cancels
//! the work — dropping the sessions it owns, which ends their process groups —
//! and returns an error so the normal exit path still runs.
//!
//! Registering a tokio signal handler replaces the default SIGINT/SIGTERM
//! disposition for the rest of the process; once the guarded work returns and
//! its receivers drop, a later signal is still caught but has no listener, so it
//! is swallowed rather than ending the process. The work that follows a guard
//! here is brief — a progress-bar teardown and table print after a download, a
//! config write after the `account fairplay set` probe — so the only cost is the
//! interruptibility of a rare contended config-file lock, never an orphaned
//! helper, which is already gone by then.

use std::future::Future;

use anyhow::Result;

/// Runs `work`, cancelling it if the process receives SIGINT or SIGTERM. On a
/// signal the `work` future is dropped — ending any helper process group it
/// owns — and an error is returned instead of its result; so the work future
/// (not a detached task) must own the sessions, or the drop would not reach
/// them. Non-Unix targets run `work` unguarded.
#[cfg(unix)]
pub(crate) async fn until_signal<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    use tokio::signal::unix::{SignalKind, signal};

    // Register both signals before the work is first polled: an interrupt that
    // arrives at once is then caught rather than racing the first poll, and a
    // registration failure surfaces before any helper is started.
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = work => result,
        _ = interrupt.recv() => anyhow::bail!("interrupted"),
        _ = terminate.recv() => anyhow::bail!("terminated"),
    }
}

/// Runs `work` unguarded: the Unix process-group cleanup this guards does not
/// apply, and the Windows helper tree is ended by `kill_tree` instead.
#[cfg(not(unix))]
pub(crate) async fn until_signal<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    work.await
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    // When no signal arrives, the work's own result passes through unchanged —
    // both an `Ok` value and an `Err`.
    #[tokio::test]
    async fn passes_the_work_result_through_without_a_signal() {
        let ok = until_signal(async { Ok::<_, anyhow::Error>(7) }).await;
        assert_eq!(ok.unwrap(), 7);

        let err = until_signal(async { anyhow::bail!("work failed") as Result<()> }).await;
        assert_eq!(err.unwrap_err().to_string(), "work failed");
    }
}
