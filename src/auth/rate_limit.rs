use axum::http::HeaderMap;
use dashmap::DashMap;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
struct Bucket {
    count: u32,
    reset_at: Instant,
}

#[derive(Default)]
pub struct RateLimiter {
    buckets: DashMap<String, Bucket>,
}

pub struct RateLimitResult {
    pub allowed: bool,
    pub retry_after_seconds: u64,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
        }
    }

    pub fn check(&self, key: &str, max_attempts: u32, window_ms: u64) -> RateLimitResult {
        let now = Instant::now();
        let window = Duration::from_millis(window_ms);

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
}

pub fn get_client_ip(headers: &HeaderMap, trust_proxy: bool) -> Option<String> {
    if !trust_proxy {
        return None;
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return Some(first.to_string());
    }
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}
