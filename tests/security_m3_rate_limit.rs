use aegis_rust::auth::rate_limit::{
    RateLimiter, normalize_ip_for_rate_limit, parse_xff_client_ip,
};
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

    std::thread::sleep(std::time::Duration::from_millis(10));
    let purged = limiter.purge_expired();
    assert_eq!(purged, 2);
    assert!(limiter.check("k4", 5, 60_000).allowed);
}

#[test]
fn test_r2_m5_evicts_earliest_reset_and_groups_ipv6_slash_64() {
    let limiter = RateLimiter::with_max_buckets(10);
    // Insert k0 with shortest window so it has the earliest reset_at.
    assert!(limiter.check("k0", 5, 1_000).allowed);
    for i in 1..10 {
        assert!(limiter.check(&format!("k{i}"), 5, 60_000).allowed);
    }
    assert_eq!(limiter.len(), 10);

    // 11th key must be allowed and k0 (earliest reset) must be evicted.
    assert!(limiter.check("k10", 5, 60_000).allowed);
    assert_eq!(limiter.len(), 10);
    assert!(!limiter.contains_key("k0"));
    assert!(limiter.contains_key("k10"));

    // Two IPv6 addresses in the same /64 must share the same normalized bucket key.
    let ip1 = normalize_ip_for_rate_limit("2001:db8:abcd:0012::1");
    let ip2 = normalize_ip_for_rate_limit("2001:db8:abcd:0012:ffff:ffff:ffff:9999");
    assert_eq!(ip1, ip2);
    assert_eq!(ip1, "2001:db8:abcd:12::/64");
}
