//! Operator-driven E2EE recovery seam.
//!
//! The agent's live Matrix client runs inside the supervised channel
//! orchestrator task, while the HTTP gateway (which exposes the operator's
//! `POST /admin/recover` endpoint) runs in a *separate* task. Neither owns the
//! other's state. This module defines the one narrow, purpose-built seam that
//! lets the gateway drive an E2EE recovery restore on the live client without
//! either side gaining a general handle on the other.
//!
//! - [`AgentRecoverer`] — object-safe async trait implemented by the Matrix
//!   channel. Its single method runs the 4S recovery restore against the live,
//!   already-logged-in client (imports cross-signing keys, self-signs the
//!   device so it can decrypt again, then best-effort downloads historical
//!   room keys). The passphrase is borrowed, never stored, never logged.
//! - [`RecoveryHandle`] — a cheap, cloneable shared slot. Constructed once at
//!   daemon startup, written by the channel orchestrator when the Matrix
//!   client comes up, and read by the gateway's recover handler. Optional
//!   end-to-end: a standalone gateway (no channels) leaves it unset and the
//!   route reports "recovery unavailable".

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::OnceCell;

/// Drives an E2EE recovery restore on a live agent client.
///
/// Implemented by the Matrix channel. Object-safe so the gateway can hold a
/// `dyn AgentRecoverer` without depending on `matrix-sdk`.
#[async_trait]
pub trait AgentRecoverer: Send + Sync {
    /// Run the recovery restore using the supplied 4S recovery passphrase (or
    /// base58 recovery key). On success the agent's device is trusted again
    /// and can decrypt new — and, best-effort, historical — messages.
    ///
    /// Implementations MUST NOT log or otherwise echo the passphrase; treat it
    /// as sensitive key material and redact it from every error.
    async fn recover(&self, passphrase: &str) -> anyhow::Result<()>;
}

/// A cloneable shared slot holding the agent's recoverer once it is live.
///
/// Cheap to clone (`Arc` inside). Write-once: the first `set` wins, later
/// writes are ignored so a channel reload does not clobber a live handle with
/// a half-built one.
#[derive(Clone, Default)]
pub struct RecoveryHandle {
    inner: Arc<OnceCell<Arc<dyn AgentRecoverer>>>,
}

impl RecoveryHandle {
    /// Create an empty handle. The recoverer is installed later by whichever
    /// subsystem owns the live client.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Install the recoverer. First writer wins; subsequent calls are no-ops
    /// and return `false` so a reload cannot replace a live handle.
    pub fn set(&self, recoverer: Arc<dyn AgentRecoverer>) -> bool {
        self.inner.set(recoverer).is_ok()
    }

    /// Return the installed recoverer, or `None` if no client is live yet.
    #[must_use]
    pub fn get(&self) -> Option<Arc<dyn AgentRecoverer>> {
        self.inner.get().cloned()
    }
}

impl std::fmt::Debug for RecoveryHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryHandle")
            .field("installed", &self.inner.get().is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Counting {
        calls: AtomicUsize,
        fail: bool,
    }

    #[async_trait]
    impl AgentRecoverer for Counting {
        async fn recover(&self, _passphrase: &str) -> anyhow::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                anyhow::bail!("boom");
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn empty_handle_returns_none() {
        let h = RecoveryHandle::new();
        assert!(h.get().is_none());
    }

    #[tokio::test]
    async fn set_then_get_drives_recover() {
        let h = RecoveryHandle::new();
        let rec = Arc::new(Counting {
            calls: AtomicUsize::new(0),
            fail: false,
        });
        assert!(h.set(rec.clone()));
        let got = h.get().expect("installed");
        got.recover("pass phrase words").await.unwrap();
        assert_eq!(rec.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn first_writer_wins() {
        let h = RecoveryHandle::new();
        let a = Arc::new(Counting {
            calls: AtomicUsize::new(0),
            fail: false,
        });
        let b = Arc::new(Counting {
            calls: AtomicUsize::new(0),
            fail: true,
        });
        assert!(h.set(a.clone()));
        assert!(!h.set(b.clone()), "second set must be a no-op");
        h.get().unwrap().recover("x").await.unwrap();
        assert_eq!(a.calls.load(Ordering::SeqCst), 1);
        assert_eq!(b.calls.load(Ordering::SeqCst), 0);
    }
}
