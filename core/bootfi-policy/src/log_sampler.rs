use std::collections::HashMap;
use std::hash::Hash;

/// Suppresses repetitive error/block log storms using power-of-two logarithmic sampling
/// while retaining exact total counters.
#[derive(Debug, Default)]
pub struct IngressStormSampler<K: Eq + Hash> {
    counts: HashMap<K, u64>,
}

impl<K: Eq + Hash> IngressStormSampler<K> {
    pub fn new() -> Self {
        Self {
            counts: HashMap::new(),
        }
    }

    /// Records an occurrence for `key` and returns `(should_emit_log, total_count)`.
    pub fn record(&mut self, key: K) -> (bool, u64) {
        let entry = self.counts.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);
        let count = *entry;
        let should_log = count <= 2 || count.is_power_of_two();
        (should_log, count)
    }

    pub fn count(&self, key: &K) -> u64 {
        self.counts.get(key).copied().unwrap_or(0)
    }

    pub fn reset(&mut self) {
        self.counts.clear();
    }
}
