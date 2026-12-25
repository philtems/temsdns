use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct ServerStats {
    queries_total: AtomicU64,
    local_queries: AtomicU64,
    forwarded_queries: AtomicU64,
    recursive_queries: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    refusals: AtomicU64,
    rate_limited: AtomicU64,
    forward_denied: AtomicU64,
    denied: AtomicU64,
    delayed: AtomicU64,
    servfail: AtomicU64,
    form_err: AtomicU64,
    malformed: AtomicU64,
    domain_blocked: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ServerStatsSnapshot {
    pub queries_total: u64,
    pub local_queries: u64,
    pub forwarded_queries: u64,
    pub recursive_queries: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub refusals: u64,
    pub rate_limited: u64,
    pub forward_denied: u64,
    pub denied: u64,
    pub delayed: u64,
    pub servfail: u64,
    pub form_err: u64,
    pub malformed: u64,
    pub domain_blocked: u64,
}

impl ServerStats {
    pub fn inc_queries(&self) {
        self.queries_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_local(&self) {
        self.local_queries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_forwarded(&self) {
        self.forwarded_queries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_recursive(&self) {
        self.recursive_queries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_cache_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_refusal(&self) {
        self.refusals.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rate_limited(&self) {
        self.rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_forward_denied(&self) {
        self.forward_denied.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_denied(&self) {
        self.denied.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_delayed(&self) {
        self.delayed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_servfail(&self) {
        self.servfail.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_form_err(&self) {
        self.form_err.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_malformed(&self) {
        self.malformed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_domain_blocked(&self) {
        self.domain_blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> ServerStatsSnapshot {
        ServerStatsSnapshot {
            queries_total: self.queries_total.load(Ordering::Relaxed),
            local_queries: self.local_queries.load(Ordering::Relaxed),
            forwarded_queries: self.forwarded_queries.load(Ordering::Relaxed),
            recursive_queries: self.recursive_queries.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            refusals: self.refusals.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            forward_denied: self.forward_denied.load(Ordering::Relaxed),
            denied: self.denied.load(Ordering::Relaxed),
            delayed: self.delayed.load(Ordering::Relaxed),
            servfail: self.servfail.load(Ordering::Relaxed),
            form_err: self.form_err.load(Ordering::Relaxed),
            malformed: self.malformed.load(Ordering::Relaxed),
            domain_blocked: self.domain_blocked.load(Ordering::Relaxed),
        }
    }
}
