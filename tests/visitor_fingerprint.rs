use laravel::Application;
use laravel::config::Env;
use laravel::http::client;
use laravel_rust_visitor_fingerprint::{
    RefererDomains, VisitorFingerprint, VisitorFingerprintConfig, VpnDriver, anonymize_ip,
    classify_referer, device_type, geo_from_headers, hash_ip, is_bot, parse_user_agent,
    preferred_language,
};
use serde_json::json;

const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1";

#[test]
fn user_agents_and_bots() {
    let ua = parse_user_agent(CHROME);
    assert_eq!(ua.browser, Some("Chrome"));
    assert_eq!(ua.browser_version.as_deref(), Some("131.0.0.0"));
    assert_eq!(ua.operating_system, Some("Windows"));
    assert_eq!(ua.operating_system_version.as_deref(), Some("10.0"));
    let ios = parse_user_agent(IPHONE);
    assert_eq!(
        (ios.browser, ios.operating_system),
        (Some("Safari"), Some("iOS"))
    );
    assert_eq!(ios.operating_system_version.as_deref(), Some("17.4"));
    assert_eq!(device_type(IPHONE), "mobile");
    assert_eq!(device_type(CHROME), "desktop");

    assert!(!is_bot(CHROME) && !is_bot(IPHONE));
    for bot in [
        "",
        "Googlebot/2.1",
        "curl/8.0",
        "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/49.0 Safari/537.36",
        "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
        "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101",
    ] {
        assert!(is_bot(bot), "{bot:?} should be a bot");
    }
}

#[test]
fn ips_languages_referers() {
    assert_eq!(anonymize_ip("203.0.113.42"), "203.0.113.0");
    assert_eq!(
        anonymize_ip("2001:db8:85a3::8a2e:370:7334"),
        "2001:0db8:85a3::"
    );
    assert_eq!(hash_ip("1.2.3.4", "salt").len(), 64);
    assert_ne!(hash_ip("1.2.3.4", "a"), hash_ip("1.2.3.4", "b"));
    assert_eq!(
        preferred_language(Some("pt-BR,pt;q=0.9")).as_deref(),
        Some("pt-BR")
    );
    assert_eq!(preferred_language(None), None);

    let none = RefererDomains::default();
    assert_eq!(classify_referer(None, "app.test", &none), "direct");
    assert_eq!(
        classify_referer(Some("https://www.app.test/x"), "app.test", &none),
        "internal"
    );
    assert_eq!(
        classify_referer(Some("https://m.facebook.com/"), "app.test", &none),
        "social"
    );
    assert_eq!(
        classify_referer(Some("https://mail.google.com/"), "app.test", &none),
        "email"
    );
    assert_eq!(
        classify_referer(Some("https://www.google.com.br/"), "app.test", &none),
        "search"
    );
    let custom = RefererDomains {
        search: vec!["kagi.com".into()],
        ..RefererDomains::default()
    };
    assert_eq!(
        classify_referer(Some("https://kagi.com/q"), "app.test", &custom),
        "search"
    );
}

#[test]
fn geo_from_cdn_headers() {
    let geo = geo_from_headers(|name| match name {
        "CF-IPCountry" => Some("BR"),
        "CloudFront-Viewer-City" => Some("São Paulo"),
        "CloudFront-Viewer-Latitude" => Some("-23.5"),
        _ => None,
    });
    assert_eq!(geo.country_code.as_deref(), Some("BR"));
    assert_eq!(geo.city.as_deref(), Some("São Paulo"));
    assert_eq!(geo.latitude, Some(-23.5));
}

#[tokio::test]
async fn threat_checks_are_cached() {
    Application::configure()
        .replace_env(Env::default())
        .create()
        .scope(async || {
            let http = client::fake()
                .with(
                    "https://proxycheck.io/v2/1.2.3.4*",
                    json!({ "1.2.3.4": { "proxy": "yes", "type": "VPN" } }),
                )
                .with(
                    "http://ip-api.com/json/5.6.7.8*",
                    json!({ "status": "success", "proxy": false, "hosting": true }),
                );

            let proxycheck = VisitorFingerprint::new(VisitorFingerprintConfig {
                vpn: VpnDriver::ProxyCheck,
                ..VisitorFingerprintConfig::default()
            });
            let result = proxycheck.check_threat("1.2.3.4").await;
            assert!(result.is_vpn && result.is_proxy);
            assert_eq!(result.provider, Some("proxycheck_io"));
            proxycheck.check_threat("1.2.3.4").await;

            let ip_api = VisitorFingerprint::default().check_threat("5.6.7.8").await;
            assert!(ip_api.is_datacenter && !ip_api.is_proxy);
            assert_eq!(ip_api.confidence, Some(0.6));

            assert_eq!(http.sent().len(), 2, "proxycheck result cached");
        })
        .await;
}
