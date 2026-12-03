![Laravel Rust Visitor Fingerprint](banners/laravel-rust-visitor-fingerprint.png)

# Laravel Rust Visitor Fingerprint

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-visitor-fingerprint?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-visitor-fingerprint/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-visitor-fingerprint/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-visitor-fingerprint/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-visitor-fingerprint?style=flat-square)](LICENSE.md)

Privacy-first visitor fingerprinting for [Laravel for Rust](https://laravel.com/rust). It covers:

- user-agent parsing (browser, OS and device) and bot detection;
- IP anonymization and salted hashing;
- the preferred language and the referer's source type;
- geo-IP, from CDN headers or ip-api.com;
- VPN, proxy, Tor and datacenter detection via ip-api.com or proxycheck.io, cached.

Rust port of [jeffersongoncalves/laravel-visitor-fingerprint](https://github.com/jeffersongoncalves/laravel-visitor-fingerprint). The MaxMind driver, its database download command and the database-backed personal-data exporter aren't ported. The base for the `laravel-rust-scanner-guard` family.

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-visitor-fingerprint = { git = "https://github.com/jeffersongoncalves/laravel-rust-visitor-fingerprint" }
```

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider);
    })
```

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `VISITOR_FINGERPRINT_HASH_SALT` | `APP_KEY` | Salt for `hash_ip` |
| `VISITOR_FINGERPRINT_GEOIP_DRIVER` | `headers` | `headers` (Cloudflare/CloudFront) or `ip_api` |
| `VISITOR_FINGERPRINT_VPN_DRIVER` | `ip_api` | `ip_api` or `proxycheck` |
| `VISITOR_FINGERPRINT_PROXYCHECK_API_KEY` | — | Optional, raises proxycheck.io limits |
| `VISITOR_FINGERPRINT_VPN_CACHE_TTL` | `3600` | Seconds a verdict is cached per IP |

## Usage

```rust
use laravel::container::Inject;
use laravel::http::Request;
use laravel_rust_visitor_fingerprint::*;

async fn track(vf: Inject<VisitorFingerprint>, request: Request) {
    let ua = request.header("user-agent").unwrap_or_default();
    if is_bot(ua) {
        return;
    }

    let parsed = parse_user_agent(ua);   // browser, browser_version, operating_system, operating_system_version
    let device = device_type(ua);        // "desktop" | "mobile" | "tablet"
    let ip = request.ip().to_string();
    let stored_ip = anonymize_ip(&ip);   // 203.0.113.0 / 2001:0db8:85a3::
    let ip_hash = vf.hash_ip(&ip);       // sha256(salt + ip)
    let language = preferred_language(request.header("accept-language"));
    let source = vf.classify_referer(request.header("referer"), "example.com"); // direct|internal|social|email|search
    let geo = vf.geo_locate(&ip, |name| request.header(name)).await;
    let threat = vf.check_threat(&ip).await; // is_vpn, is_proxy, is_tor, is_datacenter, confidence
}
```

## Bot detection

A user agent counts as a bot when any of these hold:

- it's empty;
- it contains a crawler or script signature (Googlebot, curl, python-requests, headless browsers…);
- it claims an obsolete browser (IE, Chrome < 80, Firefox < 70);
- it names a rendering engine without a browser product, as truncated scraper strings do.

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
