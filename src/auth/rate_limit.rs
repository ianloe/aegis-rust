use axum::http::HeaderMap;
use dashmap::DashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::config::AppConfig;

pub const DEFAULT_MAX_BUCKETS: usize = 100_000;

#[derive(Clone, Debug)]
struct Bucket {
    count: u32,
    reset_at: Instant,
}

pub struct RateLimiter {
    buckets: DashMap<String, Bucket>,
    max_buckets: usize,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

pub struct RateLimitResult {
    pub allowed: bool,
    pub retry_after_seconds: u64,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::with_max_buckets(DEFAULT_MAX_BUCKETS)
    }

    pub fn with_max_buckets(max_buckets: usize) -> Self {
        Self {
            buckets: DashMap::new(),
            max_buckets: max_buckets.max(1),
        }
    }

    fn evict_one_if_full(&self, key: &str) {
        if self.buckets.contains_key(key) || self.buckets.len() < self.max_buckets {
            return;
        }
        self.purge_expired();
        if self.buckets.len() < self.max_buckets {
            return;
        }
        if let Some(evict_key) = self
            .buckets
            .iter()
            .min_by_key(|entry| entry.value().reset_at)
            .map(|entry| entry.key().clone())
        {
            self.buckets.remove(&evict_key);
            tracing::warn!(
                max_buckets = self.max_buckets,
                "RateLimiter at capacity; evicted earliest-reset bucket"
            );
        }
    }

    pub fn check(&self, key: &str, max_attempts: u32, window_ms: u64) -> RateLimitResult {
        let now = Instant::now();
        let window = Duration::from_millis(window_ms);

        self.evict_one_if_full(key);

        let mut entry = self.buckets.entry(key.to_string()).or_insert(Bucket {
            count: 0,
            reset_at: now + window,
        });

        if now >= entry.reset_at {
            entry.count = 0;
            entry.reset_at = now + window;
        }

        if entry.count >= max_attempts {
            let remaining = entry.reset_at.saturating_duration_since(now);
            return RateLimitResult {
                allowed: false,
                retry_after_seconds: remaining.as_secs().max(1),
            };
        }

        entry.count += 1;
        RateLimitResult {
            allowed: true,
            retry_after_seconds: 0,
        }
    }

    /// Increment a counter within `window_ms` and return the updated hit count.
    pub fn record_hit(&self, key: &str, window_ms: u64) -> u32 {
        let now = Instant::now();
        let window = Duration::from_millis(window_ms);
        self.evict_one_if_full(key);
        let mut entry = self.buckets.entry(key.to_string()).or_insert(Bucket {
            count: 0,
            reset_at: now + window,
        });
        if now >= entry.reset_at {
            entry.count = 0;
            entry.reset_at = now + window;
        }
        entry.count = entry.count.saturating_add(1);
        entry.count
    }

    pub fn peek(&self, key: &str, max_attempts: u32) -> RateLimitResult {
        let now = Instant::now();
        if let Some(entry) = self.buckets.get(key)
            && now < entry.reset_at
            && entry.count >= max_attempts
        {
            let remaining = entry.reset_at.saturating_duration_since(now);
            return RateLimitResult {
                allowed: false,
                retry_after_seconds: remaining.as_secs().max(1),
            };
        }
        RateLimitResult {
            allowed: true,
            retry_after_seconds: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.buckets.contains_key(key)
    }

    /// Remove all buckets whose window has elapsed and return the number evicted.
    pub fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let before = self.buckets.len();
        self.buckets.retain(|_, bucket| bucket.reset_at > now);
        before.saturating_sub(self.buckets.len())
    }
}

/// Extract client IP from `X-Forwarded-For` taking the entry `trusted_proxy_hops`
/// from the right so client-supplied left-hand entries cannot spoof the address.
pub fn parse_xff_client_ip(headers: &HeaderMap, trusted_proxy_hops: usize) -> Option<String> {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let entries: Vec<&str> = xff
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let hops = trusted_proxy_hops.max(1);
        if let Some(idx) = entries.len().checked_sub(hops) {
            return Some(entries[idx].to_string());
        }
    }
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

/// Key IPv6 addresses by their `/64` prefix so rotating interface IDs cannot bypass limits.
pub fn normalize_ip_for_rate_limit(ip_str: &str) -> String {
    match ip_str.trim().parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            let prefix = Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
            format!("{prefix}/64")
        }
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Err(_) => ip_str.trim().to_string(),
    }
}

pub fn resolve_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    cfg: &AppConfig,
) -> Option<String> {
    let raw = if cfg.trust_proxy {
        parse_xff_client_ip(headers, cfg.trusted_proxy_hops)
            .or_else(|| peer_addr.map(|a| a.ip().to_string()))
    } else {
        peer_addr.map(|a| a.ip().to_string())
    };
    raw.map(|ip| normalize_ip_for_rate_limit(&ip))
}

pub fn get_client_ip(headers: &HeaderMap, trust_proxy: bool) -> Option<String> {
    if !trust_proxy {
        return None;
    }
    parse_xff_client_ip(headers, 1)
}
