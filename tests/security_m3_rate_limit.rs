use aegis_rust::auth::rate_limit::{RateLimiter, parse_xff_client_ip};
use axum::http::{HeaderMap, HeaderValue};

#[test]
fn test_m3_xff_parsing_ignores_spoofed_left_entries() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("198.51.100.99, 203.0.113.5, 10.0.0.2"),
    );

    assert_eq!(
        parse_xff_client_ip(&headers, 1).as_deref(),
        Some("10.0.0.2")
    );
    assert_eq!(
        parse_xff_client_ip(&headers, 2).as_deref(),
        Some("203.0.113.5")
    );
}

#[test]
fn test_m3_rate_limiter_purges_expired_and_caps_buckets() {
    let limiter = RateLimiter::with_max_buckets(3);
    assert!(limiter.check("k1", 5, 1).allowed);
    assert!(limiter.check("k2", 5, 1).allowed);
    assert!(limiter.check("k3", 5, 60_000).allowed);
    // 4th distinct key exceeds max_buckets=3 while k1/k2/k3 are present.
    assert!(!limiter.check("k4", 5, 60_000).allowed);

    std::thread::sleep(std::time::Duration::from_millis(10));
    let purged = limiter.purge_expired();
    assert_eq!(purged, 2);
    assert!(limiter.check("k4", 5, 60_000).allowed);
}
