//! Visitor fingerprinting for Laravel for Rust: user-agent parsing, bot detection, IP
//! anonymization/hashing, preferred language, referer classification, geo-IP (CDN headers or
//! ip-api.com) and VPN/proxy/datacenter detection (ip-api.com or proxycheck.io), cached.

mod support;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::client::PendingRequest;
use serde_json::Value;

pub use support::{
    RefererDomains, UserAgent, anonymize_ip, classify_referer, device_type, hash_ip, is_bot,
    operating_system, parse_user_agent, preferred_language,
};

/// Where geo-IP data comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoIpDriver {
    /// Cloudflare / CloudFront request headers (free, no lookup).
    Headers,
    /// ip-api.com (free tier, HTTP, 45 req/min).
    IpApi,
}

/// Which VPN detection service to ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnDriver {
    IpApi,
    ProxyCheck,
}

/// Package config, read from `VISITOR_FINGERPRINT_*` env vars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisitorFingerprintConfig {
    /// `VISITOR_FINGERPRINT_HASH_SALT` (falls back to `APP_KEY`).
    pub hash_salt: String,
    /// `VISITOR_FINGERPRINT_GEOIP_DRIVER` (`headers` | `ip_api`), default `headers`.
    pub geoip: GeoIpDriver,
    /// `VISITOR_FINGERPRINT_VPN_DRIVER` (`ip_api` | `proxycheck`), default `ip_api`.
    pub vpn: VpnDriver,
    /// `VISITOR_FINGERPRINT_PROXYCHECK_API_KEY`.
    pub proxycheck_api_key: Option<String>,
    /// `VISITOR_FINGERPRINT_VPN_CACHE_TTL` (seconds), default 3600.
    pub vpn_cache_ttl: Duration,
    /// Extra referer domains.
    pub referer_domains: RefererDomains,
}

impl Default for VisitorFingerprintConfig {
    fn default() -> Self {
        Self {
            hash_salt: String::new(),
            geoip: GeoIpDriver::Headers,
            vpn: VpnDriver::IpApi,
            proxycheck_api_key: None,
            vpn_cache_ttl: Duration::from_secs(3600),
            referer_domains: RefererDomains::default(),
        }
    }
}

/// Where a visitor is.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GeoLocation {
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub timezone: Option<String>,
    pub isp: Option<String>,
    pub asn: Option<String>,
}

/// VPN/proxy verdict.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ThreatResult {
    pub is_vpn: bool,
    pub is_proxy: bool,
    pub is_tor: bool,
    pub is_datacenter: bool,
    pub confidence: Option<f64>,
    pub provider: Option<&'static str>,
}

/// CDN headers the `Headers` driver reads.
pub const GEO_HEADERS: [&str; 9] = [
    "CF-IPCountry-Name",
    "CF-IPCountry",
    "CloudFront-Viewer-Country-Name",
    "CloudFront-Viewer-Country",
    "CloudFront-Viewer-Country-Region-Name",
    "CloudFront-Viewer-City",
    "CloudFront-Viewer-Latitude",
    "CloudFront-Viewer-Longitude",
    "CloudFront-Viewer-Time-Zone",
];

/// Geo-location from Cloudflare/CloudFront headers (`header` looks one up by name).
pub fn geo_from_headers<'a>(header: impl Fn(&str) -> Option<&'a str>) -> GeoLocation {
    let get = |name: &str| header(name).map(str::to_owned);
    GeoLocation {
        country: get("CF-IPCountry-Name").or_else(|| get("CloudFront-Viewer-Country-Name")),
        country_code: get("CF-IPCountry").or_else(|| get("CloudFront-Viewer-Country")),
        region: get("CloudFront-Viewer-Country-Region-Name"),
        city: get("CloudFront-Viewer-City"),
        latitude: header("CloudFront-Viewer-Latitude").and_then(|v| v.parse().ok()),
        longitude: header("CloudFront-Viewer-Longitude").and_then(|v| v.parse().ok()),
        timezone: get("CloudFront-Viewer-Time-Zone"),
        ..GeoLocation::default()
    }
}

/// The fingerprinting service.
#[derive(Debug, Clone, Default)]
pub struct VisitorFingerprint {
    config: VisitorFingerprintConfig,
    // ponytail: per-process VPN cache; move to laravel cache to share across workers.
    vpn_cache: Arc<Mutex<HashMap<String, (ThreatResult, Instant)>>>,
}

impl VisitorFingerprint {
    #[must_use]
    pub fn new(config: VisitorFingerprintConfig) -> Self {
        Self {
            config,
            vpn_cache: Arc::default(),
        }
    }

    #[must_use]
    pub fn config(&self) -> &VisitorFingerprintConfig {
        &self.config
    }

    #[must_use]
    pub fn hash_ip(&self, ip: &str) -> String {
        hash_ip(ip, &self.config.hash_salt)
    }

    #[must_use]
    pub fn classify_referer(&self, referer: Option<&str>, app_host: &str) -> &'static str {
        classify_referer(referer, app_host, &self.config.referer_domains)
    }

    /// Geo-locate with the configured driver; `headers` reads the given request headers.
    pub async fn geo_locate<'a>(
        &self,
        ip: &str,
        header: impl Fn(&str) -> Option<&'a str>,
    ) -> GeoLocation {
        match self.config.geoip {
            GeoIpDriver::Headers => geo_from_headers(header),
            GeoIpDriver::IpApi => ip_api_geo(ip).await,
        }
    }

    /// VPN/proxy/datacenter check with the configured driver, cached per IP.
    pub async fn check_threat(&self, ip: &str) -> ThreatResult {
        let ttl = self.config.vpn_cache_ttl;
        if let Some((result, at)) = self.vpn_cache.lock().ok().and_then(|c| c.get(ip).cloned())
            && at.elapsed() < ttl
        {
            return result;
        }
        let result = match self.config.vpn {
            VpnDriver::IpApi => ip_api_threat(ip).await,
            VpnDriver::ProxyCheck => {
                proxycheck_threat(ip, self.config.proxycheck_api_key.as_deref()).await
            }
        };
        if let Ok(mut cache) = self.vpn_cache.lock() {
            cache.insert(ip.to_owned(), (result.clone(), Instant::now()));
        }
        result
    }
}

async fn get_json(request: PendingRequest) -> Option<Value> {
    let response = request.send().await.ok().filter(|r| !r.failed())?;
    response.json().ok()
}

async fn ip_api_geo(ip: &str) -> GeoLocation {
    let request = PendingRequest::new()
        .timeout(Duration::from_secs(1))
        .get(format!("http://ip-api.com/json/{ip}"))
        .query([(
            "fields",
            "status,country,countryCode,regionName,city,lat,lon,timezone,isp,as",
        )]);
    let Some(body) = get_json(request).await.filter(|b| b["status"] == "success") else {
        return GeoLocation::default();
    };
    let text = |key: &str| body[key].as_str().map(str::to_owned);
    GeoLocation {
        country: text("country"),
        country_code: text("countryCode"),
        region: text("regionName"),
        city: text("city"),
        latitude: body["lat"].as_f64(),
        longitude: body["lon"].as_f64(),
        timezone: text("timezone"),
        isp: text("isp"),
        asn: text("as"),
    }
}

async fn ip_api_threat(ip: &str) -> ThreatResult {
    let empty = ThreatResult {
        provider: Some("ip_api"),
        ..ThreatResult::default()
    };
    let request = PendingRequest::new()
        .timeout(Duration::from_secs(2))
        .get(format!("http://ip-api.com/json/{ip}"))
        .query([("fields", "status,proxy,hosting")]);
    let Some(body) = get_json(request).await.filter(|b| b["status"] == "success") else {
        return empty;
    };
    let is_proxy = body["proxy"].as_bool().unwrap_or(false);
    let is_datacenter = body["hosting"].as_bool().unwrap_or(false);
    ThreatResult {
        is_proxy,
        is_datacenter,
        confidence: Some(if is_proxy || is_datacenter { 0.6 } else { 0.0 }),
        ..empty
    }
}

async fn proxycheck_threat(ip: &str, api_key: Option<&str>) -> ThreatResult {
    let empty = ThreatResult {
        provider: Some("proxycheck_io"),
        ..ThreatResult::default()
    };
    let mut query = vec![("vpn", "1"), ("asn", "1")];
    if let Some(key) = api_key.filter(|k| !k.is_empty()) {
        query.push(("key", key));
    }
    let request = PendingRequest::new()
        .timeout(Duration::from_secs(2))
        .get(format!("https://proxycheck.io/v2/{ip}"))
        .query(query);
    let Some(body) = get_json(request).await else {
        return empty;
    };
    let data = &body[ip];
    if data["proxy"] != "yes" {
        return empty;
    }
    let kind = data["type"].as_str().unwrap_or_default().to_lowercase();
    ThreatResult {
        is_vpn: kind == "vpn",
        is_proxy: true,
        is_tor: kind == "tor",
        confidence: Some(0.8),
        ..empty
    }
}

/// Reads `VISITOR_FINGERPRINT_*` env vars and registers a shared [`VisitorFingerprint`].
pub struct VisitorFingerprintServiceProvider;

impl ServiceProvider for VisitorFingerprintServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let defaults = VisitorFingerprintConfig::default();
        config.set(VisitorFingerprintConfig {
            hash_salt: env
                .get("VISITOR_FINGERPRINT_HASH_SALT")
                .or_else(|| env.get("APP_KEY"))
                .unwrap_or_default(),
            geoip: match env
                .get::<String>("VISITOR_FINGERPRINT_GEOIP_DRIVER")
                .as_deref()
            {
                Some("ip_api") => GeoIpDriver::IpApi,
                _ => GeoIpDriver::Headers,
            },
            vpn: match env
                .get::<String>("VISITOR_FINGERPRINT_VPN_DRIVER")
                .as_deref()
            {
                Some("proxycheck") => VpnDriver::ProxyCheck,
                _ => VpnDriver::IpApi,
            },
            proxycheck_api_key: env
                .get::<String>("VISITOR_FINGERPRINT_PROXYCHECK_API_KEY")
                .filter(|k| !k.is_empty()),
            vpn_cache_ttl: env
                .get::<u64>("VISITOR_FINGERPRINT_VPN_CACHE_TTL")
                .map_or(defaults.vpn_cache_ttl, Duration::from_secs),
            ..defaults
        });
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<VisitorFingerprintConfig>().clone();
        app.instance(VisitorFingerprint::new(config));
    }
}
