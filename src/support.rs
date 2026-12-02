//! Pure helpers: user agents, bots, IPs, languages, referers.

use std::net::IpAddr;
use std::sync::LazyLock;

use regex::Regex;
use sha2::{Digest, Sha256};

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid pattern")
}

const BOT_SIGNATURES: [&str; 26] = [
    "bot",
    "spider",
    "crawl",
    "slurp",
    "facebookexternalhit",
    "preview",
    "headless",
    "phantomjs",
    "curl/",
    "wget/",
    "python-requests",
    "axios/",
    "googlebot",
    "bingbot",
    "yandexbot",
    "duckduckbot",
    "baiduspider",
    "discordbot",
    "telegrambot",
    "whatsapp",
    "linkedinbot",
    "pingdom",
    "uptimerobot",
    "ahrefsbot",
    "semrushbot",
    "mj12bot",
];

/// Minimum plausible major version per evergreen browser token (real visitors auto-update).
const MIN_MAJOR_VERSIONS: [(&str, u32); 2] = [("chrome", 80), ("firefox", 70)];

/// Crawlers, scripts, headless browsers, empty/obsolete/truncated user agents.
#[must_use]
pub fn is_bot(user_agent: &str) -> bool {
    if user_agent.trim().is_empty() {
        return true;
    }
    let ua = user_agent.to_lowercase();
    BOT_SIGNATURES.iter().any(|s| ua.contains(s))
        || claims_obsolete_browser(&ua)
        || lacks_browser_product(&ua)
}

fn claims_obsolete_browser(ua: &str) -> bool {
    static VERSION: LazyLock<Vec<(Regex, u32)>> = LazyLock::new(|| {
        MIN_MAJOR_VERSIONS
            .iter()
            .map(|(token, min)| (re(&format!(r"\b{token}/(\d+)")), *min))
            .collect()
    });
    ua.contains("msie ")
        || ua.contains("trident/")
        || VERSION.iter().any(|(pattern, min)| {
            pattern
                .captures(ua)
                .and_then(|m| m[1].parse::<u32>().ok())
                .is_some_and(|major| major < *min)
        })
}

fn lacks_browser_product(ua: &str) -> bool {
    static PRODUCT: LazyLock<Regex> =
        LazyLock::new(|| re("chrome/|crios/|safari/|version/|mobile/"));
    static GECKO: LazyLock<Regex> = LazyLock::new(|| re(r"gecko/\d"));
    static FIREFOX: LazyLock<Regex> = LazyLock::new(|| re("firefox/|fxios/"));
    // ponytail: Macintosh exempt wholesale (macOS WKWebView), so truncated Mac scraper UAs pass.
    (ua.contains("applewebkit/") && !ua.contains("macintosh") && !PRODUCT.is_match(ua))
        || (GECKO.is_match(ua) && !FIREFOX.is_match(ua))
}

/// `tablet`, `mobile` or `desktop`.
#[must_use]
pub fn device_type(user_agent: &str) -> &'static str {
    static TABLET: LazyLock<Regex> = LazyLock::new(|| re("(?i)tablet|ipad"));
    static MOBILE: LazyLock<Regex> = LazyLock::new(|| re("(?i)mobile|android|iphone|ipod"));
    if TABLET.is_match(user_agent) {
        "tablet"
    } else if MOBILE.is_match(user_agent) {
        "mobile"
    } else {
        "desktop"
    }
}

/// Parsed user agent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserAgent {
    pub browser: Option<&'static str>,
    pub browser_version: Option<String>,
    pub operating_system: Option<&'static str>,
    pub operating_system_version: Option<String>,
}

#[must_use]
pub fn operating_system(user_agent: &str) -> Option<&'static str> {
    static RULES: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
        [
            ("(?i)iphone|ipad|ipod", "iOS"),
            ("(?i)windows", "Windows"),
            ("(?i)mac os x|macintosh", "macOS"),
            ("(?i)android", "Android"),
            ("(?i)linux", "Linux"),
        ]
        .map(|(p, name)| (re(p), name))
        .to_vec()
    });
    RULES
        .iter()
        .find(|(p, _)| p.is_match(user_agent))
        .map(|(_, n)| *n)
}

/// Browser + version and OS + version, by ordered regex rules (Edge before Chrome, etc.).
#[must_use]
pub fn parse_user_agent(user_agent: &str) -> UserAgent {
    static BROWSERS: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
        [
            (r"(?i)edg/([\d.]+)", "Edge"),
            (r"(?i)(?:opr|opera)/([\d.]+)", "Opera"),
            (r"(?i)chrome/([\d.]+)", "Chrome"),
            (r"(?i)firefox/([\d.]+)", "Firefox"),
            (r"(?i)version/([\d.]+).*safari", "Safari"),
            (r"(?i)(?:msie |trident.*rv:)([\d.]+)", "Internet Explorer"),
        ]
        .map(|(p, name)| (re(p), name))
        .to_vec()
    });
    static OS_VERSIONS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
        [
            r"(?i)windows nt ([\d.]+)",
            r"(?i)mac os x ([\d_.]+)",
            r"(?i)android ([\d.]+)",
            r"(?i)os ([\d_]+) like mac os x",
        ]
        .map(re)
        .to_vec()
    });
    let browser = BROWSERS
        .iter()
        .find_map(|(p, name)| p.captures(user_agent).map(|m| (*name, m[1].to_owned())));
    let os_version = OS_VERSIONS
        .iter()
        .find_map(|p| p.captures(user_agent).map(|m| m[1].replace('_', ".")));
    UserAgent {
        browser: browser.as_ref().map(|(name, _)| *name),
        browser_version: browser.map(|(_, version)| version),
        operating_system: operating_system(user_agent),
        operating_system_version: os_version,
    }
}

/// IPv4 → last octet zeroed; IPv6 → first 3 groups + `::`. Invalid input is returned as is.
#[must_use]
pub fn anonymize_ip(ip: &str) -> String {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0")
        }
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:04x}:{:04x}:{:04x}::", s[0], s[1], s[2])
        }
        Err(_) => ip.to_owned(),
    }
}

/// `sha256(salt + ip)` as hex.
#[must_use]
pub fn hash_ip(ip: &str, salt: &str) -> String {
    hex::encode(Sha256::digest(format!("{salt}{ip}")))
}

/// First tag of an `Accept-Language` header (`pt-BR,pt;q=0.9` → `pt-BR`).
#[must_use]
pub fn preferred_language(accept_language: Option<&str>) -> Option<String> {
    let first = accept_language?
        .split(',')
        .next()?
        .split(';')
        .next()?
        .trim();
    (!first.is_empty()).then(|| first.to_owned())
}

const SOCIAL: [&str; 15] = [
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "t.co",
    "linkedin.com",
    "lnkd.in",
    "tiktok.com",
    "pinterest.com",
    "reddit.com",
    "whatsapp.com",
    "telegram.org",
    "t.me",
    "threads.net",
    "youtube.com",
];
const SEARCH: [&str; 22] = [
    "google.com",
    "google.com.br",
    "google.co.uk",
    "google.ca",
    "google.de",
    "google.fr",
    "google.es",
    "google.it",
    "google.pt",
    "google.com.mx",
    "google.com.ar",
    "google.co.jp",
    "google.co.in",
    "google.com.au",
    "bing.com",
    "yahoo.com",
    "duckduckgo.com",
    "baidu.com",
    "yandex.ru",
    "yandex.com",
    "ecosia.org",
    "search.brave.com",
];
const EMAIL: [&str; 5] = [
    "mail.google.com",
    "outlook.live.com",
    "outlook.office.com",
    "outlook.office365.com",
    "mail.yahoo.com",
];

/// Extra domains per referer type, merged with the built-in lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefererDomains {
    pub social: Vec<String>,
    pub search: Vec<String>,
    pub email: Vec<String>,
}

fn normalize_host(host: &str) -> String {
    let host = host.to_lowercase();
    host.strip_prefix("www.").map(str::to_owned).unwrap_or(host)
}

/// `direct`, `internal`, `social`, `email` or `search` (email is checked before search, so
/// `mail.google.com` isn't "search").
#[must_use]
pub fn classify_referer(
    referer: Option<&str>,
    app_host: &str,
    extra: &RefererDomains,
) -> &'static str {
    let Some(referer) = referer.filter(|r| !r.trim().is_empty()) else {
        return "direct";
    };
    let host = referer
        .split_once("://")
        .map_or(referer, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host = normalize_host(
        host.rsplit('@')
            .next()
            .unwrap_or(host)
            .split(':')
            .next()
            .unwrap_or(host),
    );
    if host == normalize_host(app_host) {
        return "internal";
    }
    let lists: [(&str, &[&str], &[String]); 3] = [
        ("social", &SOCIAL, &extra.social),
        ("email", &EMAIL, &extra.email),
        ("search", &SEARCH, &extra.search),
    ];
    for (kind, builtin, custom) in lists {
        let matches = |domain: &str| {
            let domain = normalize_host(domain);
            host == domain || host.ends_with(&format!(".{domain}"))
        };
        if builtin.iter().any(|d| matches(d)) || custom.iter().any(|d| matches(d)) {
            return kind;
        }
    }
    "direct"
}
