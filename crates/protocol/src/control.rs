use anyhow::{Result, bail};
use std::{future::Future, sync::Arc};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::Instrument;

/// Cloneable close handle. Cancellation follows carrier ancestry; completion includes
/// registered descendant tasks. A handle does not own or lock an I/O state machine.
#[derive(Clone, Debug)]
pub struct Scope {
    token: CancellationToken,
    trackers: Arc<Vec<TaskTracker>>,
    /// Index in `trackers` where this scope's true cancellation ancestry begins.
    /// Entries before it belong only to `tracked_by` callers.
    ancestry_start: usize,
}

/// Owns the request to close a scope when dropped, unless disarmed.
#[must_use]
pub struct CloseScope(Option<Scope>);

impl CloseScope {
    pub fn is_closed(&self) -> bool {
        self.0.as_ref().is_some_and(Scope::is_closed)
    }

    /// Release the guard without closing the scope.
    pub fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for CloseScope {
    fn drop(&mut self) {
        if let Some(scope) = &self.0 {
            scope.close();
        }
    }
}

/// Keeps synchronous work included in scope completion until its owner drops it.
pub struct WorkGuard {
    _tokens: Vec<tokio_util::task::task_tracker::TaskTrackerToken>,
}

impl Default for Scope {
    fn default() -> Self {
        Self::new()
    }
}

impl Scope {
    pub fn new() -> Self {
        let tracker = TaskTracker::new();
        tracker.close();

        Self {
            token: CancellationToken::new(),
            trackers: Arc::new(vec![tracker]),
            ancestry_start: 0,
        }
    }

    pub fn child(&self) -> Self {
        let mut trackers = self.trackers.as_ref().clone();
        let tracker = TaskTracker::new();
        tracker.close();
        trackers.push(tracker);

        Self {
            token: self.token.child_token(),
            trackers: Arc::new(trackers),
            ancestry_start: self.ancestry_start,
        }
    }

    /// Create a child scope included in `caller`'s completion notification in one allocation.
    pub fn child_tracked_by(&self, caller: &Scope) -> Self {
        let mut extra = Vec::new();
        for tracker in caller.trackers.iter() {
            if !self
                .trackers
                .iter()
                .any(|existing| TaskTracker::ptr_eq(existing, tracker))
            {
                extra.push(tracker.clone());
            }
        }
        let added = extra.len();
        let mut trackers = Vec::with_capacity(added + self.trackers.len() + 1);
        trackers.extend(extra);
        trackers.extend(self.trackers.iter().cloned());
        let own = TaskTracker::new();
        own.close();
        trackers.push(own);

        Self {
            token: self.token.child_token(),
            trackers: Arc::new(trackers),
            ancestry_start: self.ancestry_start + added,
        }
    }

    /// Include this connection's work in the caller's completion notification.
    /// This does not change carrier cancellation ancestry or create a new owner.
    pub fn tracked_by(mut self, caller: &Scope) -> Self {
        let mut extra = Vec::new();
        for tracker in caller.trackers.iter() {
            if !self
                .trackers
                .iter()
                .any(|existing| TaskTracker::ptr_eq(existing, tracker))
            {
                extra.push(tracker.clone());
            }
        }
        if !extra.is_empty() {
            let added = extra.len();
            let mut trackers = Vec::with_capacity(added + self.trackers.len());
            trackers.extend(extra);
            trackers.extend(self.trackers.iter().cloned());
            self.ancestry_start += added;
            self.trackers = Arc::new(trackers);
        }
        self
    }

    fn own_tracker(&self) -> &TaskTracker {
        debug_assert!(self.ancestry_start < self.trackers.len());
        #[expect(
            clippy::expect_used,
            reason = "new creates a tracker; child appends one and tracked_by only prepends"
        )]
        self.trackers.last().expect("scope tracker")
    }

    /// True when both handles belong to the same scope instance.
    pub fn same_scope(&self, other: &Scope) -> bool {
        TaskTracker::ptr_eq(self.own_tracker(), other.own_tracker())
    }

    /// True when `other` is a strict cancellation descendant of `self`, meaning
    /// closing `self` cancels `other`, while closing `other` does not close `self`.
    pub fn is_strict_ancestor_of(&self, other: &Scope) -> bool {
        let own = self.own_tracker();
        // SAFETY: new starts with one tracker at ancestry_start = 0, child appends
        // a tracker, and tracked_by prepends one tracker per ancestry_start increment,
        // so ancestry_start < trackers.len() always holds and trackers.len() >= 1.
        debug_assert!(other.ancestry_start < other.trackers.len());
        let ancestors = &other.trackers[other.ancestry_start..other.trackers.len() - 1];
        ancestors
            .iter()
            .any(|tracker| TaskTracker::ptr_eq(tracker, own))
    }

    /// Request abort of this scope and its descendants; completion is separate.
    pub fn close(&self) {
        self.token.cancel();
    }

    pub fn close_on_drop(self) -> CloseScope {
        CloseScope(Some(self))
    }

    pub fn is_closed(&self) -> bool {
        self.token.is_cancelled()
    }

    pub async fn cancelled(&self) {
        self.token.cancelled().await;
    }

    /// Observe registered work releasing its resources after drain or abort.
    pub async fn wait(&self) {
        self.own_tracker().wait().await;
    }

    pub async fn run<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::select! {
            biased;
            _ = self.cancelled() => bail!("connection closed"),
            result = work => result,
        }
    }
    /// Register worker-owned work before exposing it to other tasks.
    pub fn track(&self) -> Result<WorkGuard> {
        let tokens = self.trackers.iter().map(TaskTracker::token).collect();
        if self.is_closed() {
            bail!("connection scope closed");
        }
        Ok(WorkGuard { _tokens: tokens })
    }

    pub fn spawn(&self, work: impl Future<Output = Result<()>> + Send + 'static) -> Result<()> {
        let guard = self.track()?;
        // Keep large driver futures out of the surrounding cancellation task.
        // The driver has one allocation for its lifetime, independent of the
        // number of supervision layers that retain its completion state.
        let work = Box::pin(work);

        let scope = self.clone();
        tokio::spawn(
            async move {
                let _guard = guard;
                if let Err(error) = scope.run(work).await
                    && !scope.is_closed()
                {
                    tracing::warn!(error = %format_args!("{error:#}"), "connection");
                }
            }
            .in_current_span(),
        );

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_identity_and_strict_ancestry_exclude_tracked_by_callers() {
        let root = Scope::new();
        let child = root.child();
        let grandchild = child.child();
        let caller = Scope::new();
        let tracked = grandchild.clone().tracked_by(&caller);

        assert!(root.same_scope(&root));
        assert!(grandchild.same_scope(&tracked));
        assert!(!root.same_scope(&child));

        assert!(!root.is_strict_ancestor_of(&root));
        assert!(root.is_strict_ancestor_of(&child));
        assert!(root.is_strict_ancestor_of(&grandchild));
        assert!(root.is_strict_ancestor_of(&tracked));
        assert!(child.is_strict_ancestor_of(&tracked));
        assert!(!child.is_strict_ancestor_of(&root));
        assert!(!caller.is_strict_ancestor_of(&tracked));

        let unrelated = Scope::new().tracked_by(&root);
        assert!(!root.is_strict_ancestor_of(&unrelated));
    }

    #[test]
    fn close_scope_disarm_leaves_scope_open() {
        let scope = Scope::new();
        let guard = scope.clone().close_on_drop();
        guard.disarm();
        assert!(!scope.is_closed());

        let guard = scope.clone().close_on_drop();
        drop(guard);
        assert!(scope.is_closed());
    }
}
