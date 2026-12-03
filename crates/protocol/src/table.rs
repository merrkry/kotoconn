//! Keyed table with O(log N) activity refresh and O(expired) idle eviction.
use std::{
    collections::{BTreeSet, HashMap},
    hash::Hash,
    time::Duration,
};
use tokio::time::Instant;

/// Maintains one activity index entry per key so expiry never scans active entries.
pub struct ExpiringTable<K, V> {
    entries: HashMap<K, (V, Instant)>,
    activity: BTreeSet<(Instant, K)>,
}

impl<K, V> Default for ExpiringTable<K, V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            activity: BTreeSet::new(),
        }
    }
}

impl<K: Copy + Eq + Hash + Ord, V> ExpiringTable<K, V> {
    pub fn insert(&mut self, key: K, value: V, now: Instant) -> Option<V> {
        let previous = self.remove(&key);
        self.activity.insert((now, key));
        self.entries.insert(key, (value, now));
        previous
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let (value, active) = self.entries.remove(key)?;
        let removed = self.activity.remove(&(active, *key));
        debug_assert!(removed);
        Some(value)
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key).map(|(value, _)| value)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key).map(|(value, _)| value)
    }

    pub fn len(&self) -> usize {
        debug_assert_eq!(self.entries.len(), self.activity.len());
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Update the entry's last activity timestamp if present.
    pub fn touch(&mut self, key: &K, now: Instant) -> bool {
        let Some((_, active)) = self.entries.get_mut(key) else {
            return false;
        };
        let removed = self.activity.remove(&(*active, *key));
        debug_assert!(removed);
        *active = now;
        self.activity.insert((now, *key));
        true
    }

    pub fn next_expiry(&self, retention: Duration) -> Option<Instant> {
        self.activity
            .first()
            .and_then(|(active, _)| active.checked_add(retention))
    }

    /// Remove all entries whose last activity is older than or equal to `now - retention`.
    pub fn expire(&mut self, retention: Duration, now: Instant) -> usize {
        self.expire_with_activity(retention, now, |_| {
            now.checked_sub(retention).unwrap_or(now)
        })
    }

    /// Remove entries older than `retention`, consulting `last_activity` before
    /// evicting so entries with out-of-band activity advance their timestamp.
    pub fn expire_with_activity(
        &mut self,
        retention: Duration,
        now: Instant,
        mut last_activity: impl FnMut(&V) -> Instant,
    ) -> usize {
        let mut expired = 0;
        while let Some(&(active, key)) = self.activity.first() {
            if active > now || now.saturating_duration_since(active) < retention {
                break;
            }
            if let Some(latest) = self
                .entries
                .get(&key)
                .map(|(value, _)| last_activity(value))
                && latest > active
                && now.saturating_duration_since(latest) < retention
            {
                self.touch(&key, latest);
            } else {
                self.remove(&key);
                expired += 1;
            }
        }
        debug_assert_eq!(self.entries.len(), self.activity.len());
        expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CloseScope, Scope};

    fn entry() -> (CloseScope, Scope) {
        let scope = Scope::new();
        (scope.clone().close_on_drop(), scope)
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_tracks_refreshes_replacements_and_equal_deadlines() {
        let retention = Duration::from_secs(10);
        let mut table = ExpiringTable::default();
        let (first, first_scope) = entry();
        let (second, second_scope) = entry();
        let start = Instant::now();
        table.insert(1u32, first, start);
        table.insert(2u32, second, start);
        let original = table.next_expiry(retention).unwrap();

        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(table.touch(&1, Instant::now()));
        assert!(!table.touch(&99, Instant::now()));
        assert_eq!(table.next_expiry(retention), Some(original));

        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(table.expire(retention, Instant::now()), 1);
        assert!(second_scope.is_closed());
        assert!(!first_scope.is_closed());
        assert_eq!(table.len(), 1);

        let (replacement, replacement_scope) = entry();
        table.insert(1, replacement, Instant::now());
        assert!(first_scope.is_closed());
        assert_eq!(table.len(), 1);

        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(table.expire(retention, Instant::now()), 0);
        assert!(!replacement_scope.is_closed());

        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(table.expire(retention, Instant::now()), 1);
        assert!(replacement_scope.is_closed());
        assert!(table.next_expiry(retention).is_none());
        assert!(table.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn max_retention_does_not_overflow_next_expiry_or_expire() {
        let mut table = ExpiringTable::default();
        let now = Instant::now();
        table.insert(1u32, (), now);
        assert_eq!(table.next_expiry(Duration::MAX), None);
        assert_eq!(table.expire(Duration::MAX, now), 0);
        assert_eq!(table.len(), 1);
    }
}
