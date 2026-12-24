//! Snare: a phishing link detector.
//!
//! Paste a suspicious URL and get a risk score with clear reasons.
//! By default Snare analyzes the link text only and never opens it.
//! With `--online` it additionally follows redirects with HEAD requests
//! (no page content is downloaded or executed) and looks up the domain
//! age through RDAP. Private and metadata addresses are always refused.

use serde::Serialize;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const USER_AGENT: &str = concat!(
    "Snare/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/visioyou/Snare-release)"
);
const INDEX_HTML: &str = include_str!("../static/index.html");
const LOGO_SVG: &str = include_str!("../static/logo.svg");

// ---------------------------------------------------------------------------
// Report types
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Severity {
    Pass,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Serialize, Clone)]
struct Signal {
    id: &'static str,
    title: String,
    severity: Severity,
    points: u32,
    detail: String,
    advice: Option<String>,
}

impl Signal {
    fn new(
        id: &'static str,
        title: impl Into<String>,
        severity: Severity,
        points: u32,
        detail: impl Into<String>,
        advice: Option<&str>,
    ) -> Self {
        Signal {
            id,
            title: title.into(),
            severity,
            points,
            detail: detail.into(),
            advice: advice.map(str::to_string),
        }
    }
}

#[derive(Serialize, Clone)]
struct UrlParts {
    scheme: String,
    host: String,
    display_host: String,
    registrable_domain: String,
    subdomain: String,
    path: String,
    port: Option<u16>,
    is_ip: bool,
}

#[derive(Serialize, Clone)]
struct RedirectHop {
    url: String,
    status: u16,
}

#[derive(Serialize, Clone)]
struct OnlineInfo {
    checked: bool,
    redirects: Vec<RedirectHop>,
    final_url: Option<String>,
    domain_registered: Option<String>,
    domain_age_days: Option<i64>,
    note: Option<String>,
}

#[derive(Serialize, Clone)]
struct Report {
    input: String,
    normalized_url: String,
    risk_score: u32,
    verdict: &'static str,
    summary: String,
    advice: String,
    parts: UrlParts,
    signals: Vec<Signal>,
    online: OnlineInfo,
    checked_at: String,
}

// ---------------------------------------------------------------------------
// Reference data
// ---------------------------------------------------------------------------

/// Brand name -> official registrable domains.
const BRANDS: &[(&str, &[&str])] = &[
    ("paypal", &["paypal.com", "paypal.me"]),
    ("google", &["google.com", "google.co.id", "google.co.uk", "youtube.com", "gmail.com"]),
    ("microsoft", &["microsoft.com", "outlook.com", "live.com", "office.com", "microsoftonline.com"]),
    ("apple", &["apple.com", "icloud.com"]),
    ("amazon", &["amazon.com", "amazon.co.uk", "amazon.de", "amazon.co.jp"]),
    ("facebook", &["facebook.com", "fb.com", "meta.com"]),
    ("instagram", &["instagram.com"]),
    ("whatsapp", &["whatsapp.com", "whatsapp.net"]),
    ("netflix", &["netflix.com"]),
    ("binance", &["binance.com"]),
    ("coinbase", &["coinbase.com"]),
    ("metamask", &["metamask.io"]),
    ("trustwallet", &["trustwallet.com"]),
    ("chase", &["chase.com"]),
    ("wellsfargo", &["wellsfargo.com"]),
    ("bankofamerica", &["bankofamerica.com"]),
    ("tokopedia", &["tokopedia.com"]),
    ("shopee", &["shopee.co.id", "shopee.com", "shopee.sg", "shopee.com.my"]),
    ("dana", &["dana.id"]),
    ("ovo", &["ovo.id"]),
    ("gopay", &["gopay.co.id", "gojek.com"]),
    ("bca", &["bca.co.id"]),
    ("bri", &["bri.co.id"]),
    ("mandiri", &["bankmandiri.co.id"]),
    ("github", &["github.com"]),
    ("linkedin", &["linkedin.com"]),
    ("telegram", &["telegram.org", "t.me"]),
    ("discord", &["discord.com", "discord.gg"]),
    ("roblox", &["roblox.com"]),
    ("steam", &["steampowered.com", "steamcommunity.com"]),
    ("spotify", &["spotify.com"]),
    ("adobe", &["adobe.com"]),
    ("dropbox", &["dropbox.com"]),
    ("yahoo", &["yahoo.com"]),
    ("samsung", &["samsung.com"]),
    ("dhl", &["dhl.com"]),
    ("fedex", &["fedex.com"]),
    ("ups", &["ups.com"]),
    ("usps", &["usps.com"]),
];

const SHORTENERS: &[&str] = &[
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "s.id", "lynk.id",
    "t.ly", "bl.ink", "short.io", "v.gd", "qr.ae", "yourls.org",
];

const SUSPICIOUS_TLDS: &[&str] = &[
    "zip", "mov", "xyz", "top", "click", "loan", "work", "gq", "tk", "ml",
    "cf", "ga", "buzz", "rest", "quest", "cam", "surf", "monster", "icu",
    "cyou", "sbs", "cfd", "bond", "makeup", "hair", "skin",
];

/// Hosts where anyone can publish a page under a subdomain.
const FREE_HOSTS: &[&str] = &[
    "github.io", "netlify.app", "vercel.app", "pages.dev", "web.app",
    "firebaseapp.com", "blogspot.com", "wordpress.com", "weebly.com",
    "wixsite.com", "glitch.me", "workers.dev", "r2.dev", "repl.co",
    "000webhostapp.com", "sites.google.com", "notion.site", "framer.website",
];

const SENSITIVE_WORDS: &[&str] = &[
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "security", "account", "update", "confirm", "password", "passwd",
    "wallet", "seed", "mnemonic", "claim", "bonus", "free", "urgent",
    "suspended", "unlock", "recover", "recovery", "billing", "payment",
    "invoice", "refund", "prize", "winner", "gift", "airdrop", "kyc",
    "otp", "auth", "credential", "validate", "alert", "limited",
];

/// Two-level public suffixes we recognize for registrable-domain splitting.
const TWO_LEVEL_SUFFIXES: &[&str] = &[
    "co.id", "or.id", "ac.id", "sch.id", "go.id", "my.id", "web.id", "co.uk",
    "org.uk", "com.au", "net.au", "com.br", "com.cn", "com.tw", "co.jp",
    "co.kr", "com.sg", "com.my", "co.in", "com.mx", "com.ar", "co.za",
    "com.tr", "com.pl", "com.vn", "com.ph", "com.hk",
];

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Days since epoch for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn format_date(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// Undo common look-alike substitutions: paypa1 -> paypal, g00gle -> google.
fn normalize_lookalikes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if i + 1 < chars.len() {
            let pair: String = chars[i..i + 2].iter().collect();
            match pair.as_str() {
                "rn" => {
                    out.push('m');
                    i += 2;
                    continue;
                }
                "vv" => {
                    out.push('w');
                    i += 2;
                    continue;
                }
                "cl" => {
                    out.push('d');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(match chars[i] {
            '0' => 'o',
            '1' | '|' => 'l',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            '7' => 't',
            '8' => 'b',
            c => c,
        });
        i += 1;
    }
    out
}

/// Split a host into (subdomain, registrable domain).
fn split_host(host: &str) -> (String, String) {
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 {
        return (String::new(), host.to_string());
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let take = if TWO_LEVEL_SUFFIXES.contains(&last_two.as_str()) {
        3
    } else {
        2
    };
    if labels.len() <= take {
        return (String::new(), host.to_string());
    }
    let split = labels.len() - take;
    (labels[..split].join("."), labels[split..].join("."))
}

fn brand_display(brand: &str) -> String {
    match brand {
        "paypal" => "PayPal".to_string(),
        "whatsapp" => "WhatsApp".to_string(),
        "github" => "GitHub".to_string(),
        "linkedin" => "LinkedIn".to_string(),
        "trustwallet" => "Trust Wallet".to_string(),
        "wellsfargo" => "Wells Fargo".to_string(),
        "bankofamerica" => "Bank of America".to_string(),
        other => {
            let mut chars = other.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        }
    }
}

fn official_brand(registrable: &str) -> Option<&'static str> {
    BRANDS
        .iter()
        .find(|(_, domains)| domains.contains(&registrable))
        .map(|(brand, _)| *brand)
}

fn is_private_or_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1])
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

// ---------------------------------------------------------------------------
// Offline analysis (the link is never opened)
// ---------------------------------------------------------------------------

struct Parsed {
    url: url::Url,
    assumed_scheme: bool,
    raw_host_unicode: bool,
}

fn parse_input(input: &str) -> Result<Parsed, String> {
    let trimmed = input.trim().trim_matches(|c| c == '<' || c == '>' || c == '"');
    if trimmed.is_empty() {
        return Err("Enter a link to check.".to_string());
    }
    if trimmed.len() > 4096 {
        return Err("That link is unusually long (over 4096 characters).".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let has_scheme = lower.contains("://")
        || ["javascript:", "data:", "file:", "mailto:", "tel:", "ftp:"]
            .iter()
            .any(|s| lower.starts_with(s));
    let candidate = if has_scheme {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    // Detect a Unicode host in the raw text before IDNA converts it.
    let raw_host_unicode = candidate
        .split("://")
        .nth(1)
        .unwrap_or("")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("")
        .chars()
        .any(|c| !c.is_ascii());
    let url = url::Url::parse(&candidate)
        .map_err(|_| "That does not look like a valid URL.".to_string())?;
    Ok(Parsed {
        url,
        assumed_scheme: !has_scheme,
        raw_host_unicode,
    })
}

fn analyze(input: &str, online: bool) -> Result<Report, String> {
    let parsed = parse_input(input)?;
    let url = &parsed.url;
    let scheme = url.scheme().to_ascii_lowercase();
    let mut signals: Vec<Signal> = Vec::new();

    // Dangerous schemes have no host to analyze further.
    if matches!(scheme.as_str(), "javascript" | "data" | "file" | "vbscript") {
        signals.push(Signal::new(
            "scheme",
            "Dangerous link type",
            Severity::Critical,
            90,
            format!(
                "This is a {scheme}: link. It can run code or open local files instead of a normal web page."
            ),
            Some("Do not open it. Legitimate services never send links like this."),
        ));
        return Ok(finish(input, url, signals, empty_parts(url), OnlineInfo::default()));
    }

    let host = url
        .host_str()
        .ok_or_else(|| "That link has no host name to analyze.".to_string())?
        .to_ascii_lowercase();
    let is_ip = host.parse::<IpAddr>().is_ok() || host.starts_with('[');
    let (subdomain, registrable) = if is_ip {
        (String::new(), host.clone())
    } else {
        split_host(&host)
    };
    let (display_host, _) = idna::domain_to_unicode(&host);
    let official = official_brand(&registrable);
    let path = url.path().to_string();
    let query = url.query().unwrap_or("").to_string();
    let host_labels: Vec<&str> = host.split('.').collect();
    let main_label = registrable.split('.').next().unwrap_or("").to_string();
    let tld = host_labels.last().copied().unwrap_or("");

    // --- Scheme -----------------------------------------------------------
    match scheme.as_str() {
        "https" => signals.push(Signal::new(
            "scheme",
            "HTTPS",
            Severity::Pass,
            0,
            "The link uses HTTPS, so traffic is encrypted. Note that phishing sites use HTTPS too, so this alone proves nothing.",
            None,
        )),
        "http" => signals.push(Signal::new(
            "scheme",
            "No HTTPS",
            Severity::Medium,
            16,
            "The link uses plain HTTP. Anything you type, including passwords, can be read or changed in transit.",
            Some("Never enter a password or payment detail on an HTTP page."),
        )),
        other => signals.push(Signal::new(
            "scheme",
            "Unusual link type",
            Severity::High,
            30,
            format!("The link uses the {other}: scheme instead of a normal web address."),
            Some("Be careful: this does not open a regular website."),
        )),
    }
    if parsed.assumed_scheme {
        signals.push(Signal::new(
            "assumed-scheme",
            "No scheme in the text",
            Severity::Info,
            0,
            "The text had no http:// or https:// prefix, so Snare assumed https:// for analysis.",
            None,
        ));
    }

    // --- Official domain --------------------------------------------------
    if let Some(brand) = official {
        signals.push(Signal::new(
            "official-domain",
            format!("Official {} domain", brand_display(brand)),
            Severity::Pass,
            0,
            format!("{registrable} is a known official domain for {}.", brand_display(brand)),
            None,
        ));
    }

    // --- IP host ----------------------------------------------------------
    if is_ip {
        let private = host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            .map(is_private_or_reserved)
            .unwrap_or(false);
        signals.push(Signal::new(
            "ip-host",
            "IP address instead of a domain",
            Severity::High,
            24,
            if private {
                format!("The host {host} is a private or local IP address. That can be a router or device on a local network, but it is not a public website.")
            } else {
                format!("The host {host} is a raw IP address. Real services use domain names; phishing pages often hide behind IPs.")
            },
            Some("Do not sign in here. Go to the service through its official app or a bookmark."),
        ));
    }

    // --- Punycode / Unicode homograph ------------------------------------
    let punycode_labels: Vec<&&str> = host_labels
        .iter()
        .filter(|l| l.to_ascii_lowercase().starts_with("xn--"))
        .collect();
    if !punycode_labels.is_empty() {
        signals.push(Signal::new(
            "punycode",
            "Punycode domain (look-alike characters)",
            Severity::High,
            26,
            format!(
                "The domain contains punycode ({}) which decodes to \"{display_host}\". Attackers use characters from other alphabets that look identical to Latin letters.",
                punycode_labels
                    .iter()
                    .map(|l| **l)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Some("Compare every letter with the real domain. If anything looks off, do not continue."),
        ));
    } else if parsed.raw_host_unicode {
        signals.push(Signal::new(
            "unicode-host",
            "Non-Latin characters in the domain",
            Severity::High,
            22,
            format!(
                "The domain \"{display_host}\" contains characters outside plain ASCII. They can imitate Latin letters almost perfectly."
            ),
            Some("Type the official address yourself instead of following this link."),
        ));
    }

    // --- Userinfo trick: https://paypal.com@evil.com ---------------------
    if !url.username().is_empty() || url.password().is_some() {
        signals.push(Signal::new(
            "userinfo",
            "Hidden real destination (@ trick)",
            Severity::Critical,
            40,
            format!(
                "Everything before the @ sign is decoration. This link actually goes to {host}, not to \"{}\".",
                url.username()
            ),
            Some("This is a classic phishing trick. Do not open it."),
        ));
    }

    // --- Brand impersonation ---------------------------------------------
    if official.is_none() && !is_ip {
        if let Some(signal) = brand_signal(&host, &subdomain, &main_label, &path, &query) {
            signals.push(signal);
        }
    }

    // --- Deceptive subdomain depth ---------------------------------------
    let sub_labels = if subdomain.is_empty() {
        0
    } else {
        subdomain.split('.').count()
    };
    if sub_labels >= 3 && official.is_none() {
        signals.push(Signal::new(
            "subdomain-depth",
            "Many stacked subdomains",
            if sub_labels >= 5 { Severity::High } else { Severity::Medium },
            if sub_labels >= 5 { 16 } else { 10 },
            format!(
                "The host stacks {sub_labels} subdomains in front of {registrable}. Only the part right before the first slash decides where you really go: {registrable}."
            ),
            Some("Read domains right to left: the registrable domain is the real owner."),
        ));
    }

    // --- Shortener ---------------------------------------------------------
    let is_shortener = SHORTENERS.contains(&registrable.as_str());
    if is_shortener {
        signals.push(Signal::new(
            "shortener",
            "Link shortener hides the destination",
            Severity::Medium,
            18,
            format!("{registrable} is a URL shortener. The real destination is hidden until the link is opened."),
            Some("Use the online check to reveal where it redirects, or ask the sender for the full link."),
        ));
    }

    // --- Free hosting subdomain -------------------------------------------
    if let Some(free) = FREE_HOSTS.iter().find(|f| host == **f || host.ends_with(&format!(".{f}"))) {
        if official.is_none() {
            signals.push(Signal::new(
                "free-hosting",
                "Free hosting subdomain",
                Severity::Low,
                8,
                format!("Anyone can publish a page on {free} in minutes, including phishing pages. That does not make this link malicious by itself."),
                None,
            ));
        }
    }

    // --- Suspicious TLD ----------------------------------------------------
    if SUSPICIOUS_TLDS.contains(&tld) && official.is_none() {
        signals.push(Signal::new(
            "tld",
            format!("Cheap, abuse-prone domain ending (.{tld})"),
            Severity::Low,
            10,
            format!(".{tld} domains are cheap or free and are heavily abused for phishing. Established brands rarely use them."),
            None,
        ));
    }

    // --- Sensitive words ---------------------------------------------------
    if official.is_none() {
        let host_words: Vec<&str> = SENSITIVE_WORDS
            .iter()
            .filter(|w| host.contains(**w))
            .copied()
            .collect();
        if !host_words.is_empty() {
            signals.push(Signal::new(
                "sensitive-host",
                "Pressure words in the domain",
                Severity::Medium,
                12,
                format!(
                    "The domain contains word(s) like \"{}\". Phishing domains add words such as login, verify, or secure to look official.",
                    host_words.join("\", \"")
                ),
                None,
            ));
        }
        let path_query = format!("{path}?{query}").to_ascii_lowercase();
        let path_words: Vec<&str> = SENSITIVE_WORDS
            .iter()
            .filter(|w| path_query.contains(**w))
            .copied()
            .collect();
        if !path_words.is_empty() && host_words.is_empty() {
            signals.push(Signal::new(
                "sensitive-path",
                "Sensitive action in the path",
                Severity::Low,
                8,
                format!(
                    "The path mentions \"{}\". That is normal on a real site, but combined with an unfamiliar domain it is a common phishing pattern.",
                    path_words.join("\", \"")
                ),
                None,
            ));
        }
    }

    // --- Shape heuristics --------------------------------------------------
    let hyphen_count = main_label.matches('-').count();
    if hyphen_count >= 2 && official.is_none() {
        signals.push(Signal::new(
            "hyphens",
            "Many hyphens in the domain",
            Severity::Low,
            if hyphen_count >= 4 { 14 } else { 8 },
            format!("The domain name \"{main_label}\" contains {hyphen_count} hyphens. Real brands rarely need that many; impersonators do."),
            None,
        ));
    }
    if main_label.len() >= 12 && official.is_none() && !is_ip {
        let letters = main_label.chars().filter(|c| c.is_ascii_alphabetic()).count();
        let vowels = main_label
            .chars()
            .filter(|c| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u'))
            .count();
        let digits = main_label.chars().filter(|c| c.is_ascii_digit()).count();
        if letters > 0 && (vowels as f64 / letters as f64) < 0.18 {
            signals.push(Signal::new(
                "random-domain",
                "Random-looking domain name",
                Severity::Medium,
                10,
                format!("\"{main_label}\" reads like generated gibberish, a pattern used by bulk-registered phishing domains."),
                None,
            ));
        } else if digits >= 4 {
            signals.push(Signal::new(
                "digits-domain",
                "Many digits in the domain",
                Severity::Low,
                6,
                format!("\"{main_label}\" contains {digits} digits, unusual for a real brand domain."),
                None,
            ));
        }
    }
    if url.as_str().len() > 120 {
        signals.push(Signal::new(
            "long-url",
            "Very long link",
            Severity::Low,
            if url.as_str().len() > 220 { 12 } else { 6 },
            format!("The link is {} characters long. Length is often used to push the real domain out of sight on small screens.", url.as_str().len()),
            None,
        ));
    }
    if let Some(port) = url.port() {
        let standard = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
        if !standard {
            signals.push(Signal::new(
                "port",
                format!("Unusual port ({port})"),
                Severity::Medium,
                12,
                format!("The link connects to port {port} instead of the standard web port. Legitimate sign-in pages almost never do this."),
                None,
            ));
        }
    }
    let percent_count = url.as_str().matches('%').count();
    if percent_count >= 4 {
        signals.push(Signal::new(
            "encoding",
            "Heavy percent-encoding",
            Severity::Low,
            8,
            format!("The link contains {percent_count} percent-encoded sequences, which can disguise the real destination or file type."),
            None,
        ));
    }

    // --- Downloadable / double-extension files ----------------------------
    let lower_path = path.to_ascii_lowercase();
    let dangerous_ext = [".exe", ".scr", ".bat", ".cmd", ".msi", ".apk", ".jar", ".ps1", ".vbs", ".dmg", ".com"]
        .iter()
        .find(|ext| lower_path.ends_with(**ext));
    if let Some(ext) = dangerous_ext {
        let double = [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".zip"]
            .iter()
            .any(|doc| lower_path.contains(&format!("{doc}{ext}")));
        signals.push(Signal::new(
            "download",
            if double { "Double file extension" } else { "Direct program download" },
            Severity::High,
            if double { 28 } else { 20 },
            if double {
                format!("The file name pretends to be a document but really ends in {ext}, a program. Opening it can install malware.")
            } else {
                format!("This link downloads a {ext} program directly. Only install software from sources you fully trust.")
            },
            Some("Do not download or run it unless you requested it from the official source."),
        ));
    }

    // --- Open-redirect parameters -----------------------------------------
    for (key, value) in url.query_pairs() {
        let key_lower = key.to_ascii_lowercase();
        if ["url", "redirect", "next", "return", "returnurl", "continue", "target", "dest", "destination"]
            .contains(&key_lower.as_str())
            && (value.starts_with("http://") || value.starts_with("https://") || value.starts_with("//"))
        {
            let target_host = url::Url::parse(&value)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| value.to_string());
            if target_host != host {
                signals.push(Signal::new(
                    "open-redirect",
                    "Link bounces to another site",
                    Severity::Medium,
                    14,
                    format!("The \"{key}\" parameter sends you on to {target_host}. Attackers abuse trusted sites this way to launder phishing links."),
                    Some("Check the final destination, not just the first domain."),
                ));
                break;
            }
        }
    }

    let parts = UrlParts {
        scheme: scheme.clone(),
        host: host.clone(),
        display_host: display_host.clone(),
        registrable_domain: registrable.clone(),
        subdomain: subdomain.clone(),
        path: if path.is_empty() { "/".to_string() } else { path.clone() },
        port: url.port(),
        is_ip,
    };

    // --- Optional online checks -------------------------------------------
    let mut online_info = OnlineInfo::default();
    if online {
        online_info = online_checks(url, &registrable, is_shortener, &mut signals);
    }

    Ok(finish(input, url, signals, parts, online_info))
}

fn empty_parts(url: &url::Url) -> UrlParts {
    UrlParts {
        scheme: url.scheme().to_string(),
        host: String::new(),
        display_host: String::new(),
        registrable_domain: String::new(),
        subdomain: String::new(),
        path: url.path().to_string(),
        port: None,
        is_ip: false,
    }
}

impl Default for OnlineInfo {
    fn default() -> Self {
        OnlineInfo {
            checked: false,
            redirects: Vec::new(),
            final_url: None,
            domain_registered: None,
            domain_age_days: None,
            note: None,
        }
    }
}

/// Brand impersonation: look-alikes, brand in subdomain/path, brand + words.
fn brand_signal(
    host: &str,
    subdomain: &str,
    main_label: &str,
    path: &str,
    query: &str,
) -> Option<Signal> {
    let normalized_label = normalize_lookalikes(main_label);
    let label_tokens: Vec<&str> = main_label.split('-').collect();
    let sub_tokens: Vec<&str> = subdomain
        .split(['.', '-'])
        .filter(|t| !t.is_empty())
        .collect();

    for (brand, domains) in BRANDS {
        let brand_name = brand_display(brand);
        let brand = *brand;
        // Exact brand as the main label but on a different domain ending:
        // paypal.xyz, google-login.com handled below, paypal.co etc.
        if main_label == brand {
            return Some(Signal::new(
                "brand-domain",
                format!("Uses the {brand_name} name on an unofficial domain"),
                Severity::Critical,
                40,
                format!(
                    "The domain is named \"{brand}\" but it is not one of the official domains ({})",
                    domains.join(", ")
                ),
                Some("Go to the official site or app yourself instead of using this link."),
            ));
        }
        // Look-alike spelling: paypa1, g00gle, rnicrosoft.
        if normalized_label == brand && main_label != brand {
            return Some(Signal::new(
                "brand-lookalike",
                format!("Look-alike spelling of {brand_name}"),
                Severity::Critical,
                42,
                format!(
                    "\"{main_label}\" imitates \"{brand_name}\" with substituted characters. At a glance it reads as the real brand."
                ),
                Some("This is almost certainly impersonation. Do not open it."),
            ));
        }
        // Brand glued to extra words: paypalsecure, secure-paypal-login.
        if main_label.contains(brand) && main_label.len() > brand.len() {
            return Some(Signal::new(
                "brand-glued",
                format!("{brand_name} name inside an unofficial domain"),
                Severity::High,
                34,
                format!(
                    "\"{main_label}\" contains the {brand_name} name but is not an official {brand_name} domain ({}).",
                    domains.join(", ")
                ),
                Some("Real brands do not add words like secure or login to their domain."),
            ));
        }
        if let Some(token) = label_tokens
            .iter()
            .find(|t| normalize_lookalikes(t) == brand)
        {
            let lookalike = *token != brand;
            return Some(Signal::new(
                "brand-glued",
                if lookalike {
                    format!("Look-alike spelling of {brand_name} inside an unofficial domain")
                } else {
                    format!("{brand_name} name inside an unofficial domain")
                },
                Severity::High,
                if lookalike { 38 } else { 34 },
                format!(
                    "The domain name contains \"{token}\", which reads as \"{brand_name}\", but the domain is not official ({}).",
                    domains.join(", ")
                ),
                Some("Real brands do not add words like secure or login to their domain."),
            ));
        }
        // Brand in the subdomain: paypal.com.evil.com, paypal.evil.com.
        if sub_tokens.iter().any(|t| normalize_lookalikes(t) == *brand)
            || subdomain.contains(&format!("{brand}."))
        {
            return Some(Signal::new(
                "brand-subdomain",
                format!("{brand_name} name hidden in the subdomain"),
                Severity::Critical,
                45,
                format!(
                    "\"{brand_name}\" appears in the subdomain of {host}, but the real owner is the registrable domain at the end. Anyone can put any brand name in a subdomain they control."
                ),
                Some("Read the domain right to left. The brand part here is decoration."),
            ));
        }
    }

    // Typosquat: small edit distance from a brand (paypai, gogle, amazom).
    for (brand, domains) in BRANDS {
        let brand_name = brand_display(brand);
        if brand.len() >= 4 && main_label.len() >= 4 {
            let distance = levenshtein(main_label, brand);
            let threshold = if brand.len() >= 7 { 2 } else { 1 };
            if distance >= 1 && distance <= threshold {
                return Some(Signal::new(
                    "brand-typosquat",
                    format!("Near-miss spelling of {brand_name}"),
                    Severity::High,
                    32,
                    format!(
                        "\"{main_label}\" is {distance} character(s) away from \"{brand_name}\". Typosquatting domains catch people who misread or mistype."
                    ),
                    Some(&format!(
                        "The official domain is {}. Type it yourself.",
                        domains[0]
                    )),
                ));
            }
        }
    }

    // Brand only in the path or query: evil.com/paypal/login.
    let path_query = format!("{path}?{query}").to_ascii_lowercase();
    for (brand, _) in BRANDS {
        let brand_name = brand_display(brand);
        if path_query.contains(brand) {
            return Some(Signal::new(
                "brand-path",
                format!("{brand_name} name in the path"),
                Severity::Medium,
                16,
                format!(
                    "The domain is not {brand_name}, but the path mentions \"{brand_name}\". Phishing kits often copy brand names into the path to look convincing."
                ),
                None,
            ));
        }
    }
    None
}

fn finish(
    input: &str,
    url: &url::Url,
    mut signals: Vec<Signal>,
    parts: UrlParts,
    online: OnlineInfo,
) -> Report {
    // Strongest signals first; passes sink to the bottom.
    signals.sort_by(|a, b| b.points.cmp(&a.points).then(b.severity.cmp(&a.severity)));
    let risk_score: u32 = signals.iter().map(|s| s.points).sum::<u32>().min(100);
    let (verdict, summary, advice) = match risk_score {
        0..=9 => (
            "Minimal signals",
            "No strong phishing signals were found in this link.",
            "That is not a guarantee of safety. Still check that the domain is the one you expected before entering any password.",
        ),
        10..=29 => (
            "Low risk",
            "A few weak signals were found. This link deserves a second look.",
            "Verify the sender and the domain through another channel before signing in or paying.",
        ),
        30..=54 => (
            "Suspicious",
            "Several phishing patterns match this link.",
            "Do not enter passwords, codes, or payment details. Open the official app or type the official address yourself.",
        ),
        55..=79 => (
            "High risk",
            "This link strongly resembles a phishing attempt.",
            "Do not open it, and do not enter any information. Report it to the service it imitates if you can.",
        ),
        _ => (
            "Very high risk",
            "This link matches classic phishing impersonation patterns.",
            "Do not open it. Delete the message and warn whoever sent it that their account may be compromised.",
        ),
    };
    Report {
        input: input.trim().to_string(),
        normalized_url: url.to_string(),
        risk_score,
        verdict,
        summary: summary.to_string(),
        advice: advice.to_string(),
        parts,
        signals,
        online,
        checked_at: format_date(now_unix()),
    }
}

// ---------------------------------------------------------------------------
// Optional online checks (explicit opt-in only)
// ---------------------------------------------------------------------------

fn proxy_url() -> Option<String> {
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim().to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

/// Refuse to contact private, loopback, or cloud-metadata addresses.
fn host_is_safe_to_contact(host: &str) -> Result<(), String> {
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    if bare.eq_ignore_ascii_case("localhost") || bare.ends_with(".local") {
        return Err(format!("Refusing to contact local address {host}."));
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if is_private_or_reserved(ip) {
            return Err(format!("Refusing to contact private address {host}."));
        }
        return Ok(());
    }
    if proxy_url().is_some() {
        // The proxy resolves names; a direct lookup here can hang in
        // proxied networks. Literal private addresses are refused above.
        return Ok(());
    }
    // Resolve and make sure no answer points inside a private network.
    match (bare, 443).to_socket_addrs() {
        Ok(addrs) => {
            for addr in addrs {
                if is_private_or_reserved(addr.ip()) {
                    return Err(format!(
                        "{host} resolves to a private address, so Snare will not contact it."
                    ));
                }
            }
            Ok(())
        }
        Err(_) => Err(format!("Could not resolve {host}.")),
    }
}

/// TLS config trusting both the Mozilla roots and the OS store, so
/// online checks also work behind corporate proxies with their own CA.
#[allow(deprecated)]
fn tls_client_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn proxy_authorization(proxy: &str) -> Option<String> {
    let (_, rest) = proxy.split_once("://")?;
    let (userinfo, _) = rest.rsplit_once('@')?;
    // Credentials travel only to the proxy itself, never to the target.
    let decoded = percent_decode(userinfo);
    Some(format!("Proxy-Authorization: Basic {}\r\n", base64(decoded.as_bytes())))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Open a TCP connection to host:port, through the environment proxy
/// (CONNECT tunnel) when one is configured.
fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    let Some(proxy) = proxy_url() else {
        return TcpStream::connect((host, port))
            .map_err(|e| format!("Could not connect to {host}: {e}"));
    };
    let proxy_parsed = url::Url::parse(&proxy)
        .map_err(|_| "The proxy address in the environment is not valid.".to_string())?;
    let proxy_host = proxy_parsed
        .host_str()
        .ok_or_else(|| "The proxy address in the environment is not valid.".to_string())?;
    let proxy_port = proxy_parsed.port().unwrap_or(8080);
    let mut sock = TcpStream::connect((proxy_host, proxy_port))
        .map_err(|e| format!("Could not connect to the proxy: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(8))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(8))).ok();
    let mut request = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(auth) = proxy_authorization(&proxy) {
        request.push_str(&auth);
    }
    request.push_str("\r\n");
    sock.write_all(request.as_bytes())
        .map_err(|e| format!("Proxy tunnel failed: {e}"))?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
        match sock.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => head.push(byte[0]),
            Err(e) => return Err(format!("Proxy tunnel failed: {e}")),
        }
    }
    if String::from_utf8_lossy(&head).contains(" 200") {
        Ok(sock)
    } else {
        Err("The proxy refused the connection tunnel.".to_string())
    }
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One minimal HTTP/1.1 request. Redirects are handled by the caller.
/// For HEAD checks no body is read; GET bodies are capped at 512 KB.
fn fetch_once(method: &str, target: &url::Url) -> Result<HttpResponse, String> {
    let host = target
        .host_str()
        .ok_or_else(|| "That link has no host name.".to_string())?
        .to_string();
    let scheme = target.scheme();
    let port = target
        .port()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    // Plain HTTP through a proxy uses absolute-form requests.
    let use_proxy_form = scheme == "http" && proxy_url().is_some();
    let mut sock = if use_proxy_form {
        let proxy = proxy_url().unwrap();
        let parsed = url::Url::parse(&proxy)
            .map_err(|_| "The proxy address in the environment is not valid.".to_string())?;
        let proxy_host = parsed.host_str().unwrap_or("").to_string();
        TcpStream::connect((proxy_host.as_str(), parsed.port().unwrap_or(8080)))
            .map_err(|e| format!("Could not connect to the proxy: {e}"))?
    } else {
        connect_tcp(&host, port)?
    };
    sock.set_read_timeout(Some(Duration::from_secs(8))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(8))).ok();

    let path = if target.path().is_empty() { "/" } else { target.path() };
    let path_query = match target.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    };
    let request_target = if use_proxy_form {
        target.to_string()
    } else {
        path_query
    };
    let authority = if target.port().is_some() {
        format!("{host}:{port}")
    } else {
        host.clone()
    };
    let mut request = format!(
        "{method} {request_target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {USER_AGENT}\r\nAccept: application/rdap+json, application/json, */*;q=0.5\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
    );
    if use_proxy_form {
        if let Some(proxy) = proxy_url() {
            if let Some(auth) = proxy_authorization(&proxy) {
                request.push_str(&auth);
            }
        }
    }
    request.push_str("\r\n");

    let raw = if scheme == "https" {
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| "Invalid host name for TLS.".to_string())?;
        let mut conn = rustls::ClientConnection::new(tls_client_config(), server_name)
            .map_err(|e| format!("TLS setup failed: {e}"))?;
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);
        stream
            .write_all(request.as_bytes())
            .map_err(|e| format!("Could not reach {host}: {e}"))?;
        read_response(&mut stream, &host, method == "HEAD")?
    } else {
        sock.write_all(request.as_bytes())
            .map_err(|e| format!("Could not reach {host}: {e}"))?;
        read_response(&mut sock, &host, method == "HEAD")?
    };
    parse_response(&raw, &host)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn read_response(stream: &mut dyn Read, host: &str, head_only: bool) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 512 * 1024 {
                    break;
                }
                if head_only && find_subslice(&raw, b"\r\n\r\n").is_some() {
                    break;
                }
                if let Some(head_end) = find_subslice(&raw, b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
                    if let Some(len) = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                    {
                        if raw.len() >= head_end + 4 + len {
                            break;
                        }
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if raw.is_empty() {
                    return Err(format!("Timed out waiting for {host}."));
                }
                break;
            }
            Err(_) => {
                if raw.is_empty() {
                    return Err(format!("Could not reach {host}: connection closed."));
                }
                break;
            }
        }
    }
    if raw.is_empty() {
        return Err(format!("{host} sent an empty response."));
    }
    Ok(raw)
}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let Some(line_end) = find_subslice(&data[pos..], b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&data[pos..pos + line_end]).to_string();
        let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or("0"), 16)
            .unwrap_or(0);
        pos += line_end + 2;
        if size == 0 || pos >= data.len() {
            break;
        }
        let take = size.min(data.len() - pos);
        out.extend_from_slice(&data[pos..pos + take]);
        pos += take + 2; // chunk + trailing CRLF
    }
    out
}

fn parse_response(raw: &[u8], host: &str) -> Result<HttpResponse, String> {
    let head_end = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| format!("{host} sent a response Snare could not parse."))?;
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("{host} sent a response Snare could not parse."))?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let mut body_bytes = raw[head_end + 4..].to_vec();
    if headers
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"))
    {
        body_bytes = decode_chunked(&body_bytes);
    }
    body_bytes.truncate(512 * 1024);
    Ok(HttpResponse {
        status,
        headers,
        body: String::from_utf8_lossy(&body_bytes).to_string(),
    })
}

fn online_checks(
    start: &url::Url,
    registrable: &str,
    is_shortener: bool,
    signals: &mut Vec<Signal>,
) -> OnlineInfo {
    let mut info = OnlineInfo {
        checked: true,
        ..OnlineInfo::default()
    };

    // Follow redirects with HEAD requests only. No body is downloaded,
    // no JavaScript runs, and no cookies are sent.
    let mut current = start.clone();
    let mut notes: Vec<String> = Vec::new();
    for _ in 0..6 {
        let Some(host) = current.host_str().map(str::to_string) else {
            break;
        };
        if let Err(e) = host_is_safe_to_contact(&host) {
            notes.push(e);
            break;
        }
        let (status, location) = match fetch_once("HEAD", &current) {
            Ok(resp) => (
                resp.status,
                resp.header("location").map(str::to_string),
            ),
            Err(e) => {
                notes.push(format!("Could not reach {host} ({e})."));
                break;
            }
        };
        info.redirects.push(RedirectHop {
            url: current.to_string(),
            status,
        });
        if (300..400).contains(&status) {
            match location.and_then(|loc| current.join(&loc).ok()) {
                Some(next) => {
                    if current.scheme() == "https" && next.scheme() == "http" {
                        signals.push(Signal::new(
                            "redirect-downgrade",
                            "Redirect drops HTTPS",
                            Severity::High,
                            20,
                            format!("The link redirects from HTTPS down to plain HTTP ({next})."),
                            Some("Anything entered after that point is unencrypted."),
                        ));
                    }
                    current = next;
                    continue;
                }
                None => break,
            }
        }
        break;
    }
    info.final_url = Some(current.to_string());

    let hops = info.redirects.len().saturating_sub(1);
    if hops >= 3 {
        signals.push(Signal::new(
            "redirect-chain",
            "Long redirect chain",
            Severity::Medium,
            8,
            format!("The link bounces through {hops} redirects before landing. Long chains are used to hide the final destination from filters."),
            None,
        ));
    }
    if let Some(final_host) = current.host_str() {
        let (_, final_registrable) = split_host(&final_host.to_ascii_lowercase());
        if final_registrable != registrable && hops > 0 {
            signals.push(Signal::new(
                "redirect-domain",
                "Final destination is a different domain",
                if is_shortener { Severity::Info } else { Severity::Medium },
                if is_shortener { 0 } else { 14 },
                format!(
                    "After redirects you land on {final_registrable}, not {registrable}. Judge the final domain, not the one in the message."
                ),
                None,
            ));
        }
    }

    // Domain age through RDAP (registration data, no contact with the site).
    if registrable.parse::<IpAddr>().is_err() {
        match domain_age_days(registrable) {
            Ok(Some((registered, age_days))) => {
                info.domain_registered = Some(registered.clone());
                info.domain_age_days = Some(age_days);
                if age_days < 30 {
                    signals.push(Signal::new(
                        "domain-age",
                        "Domain registered very recently",
                        Severity::High,
                        if age_days < 7 { 30 } else { 24 },
                        format!("{registrable} was registered on {registered}, only {age_days} day(s) ago. Phishing domains are usually days old; real brands are years old."),
                        Some("A brand-new domain claiming to be an established service is a major red flag."),
                    ));
                } else if age_days < 90 {
                    signals.push(Signal::new(
                        "domain-age",
                        "Domain is less than 3 months old",
                        Severity::Medium,
                        14,
                        format!("{registrable} was registered on {registered} ({age_days} days ago)."),
                        None,
                    ));
                } else if age_days < 365 {
                    signals.push(Signal::new(
                        "domain-age",
                        "Domain is less than a year old",
                        Severity::Low,
                        6,
                        format!("{registrable} was registered on {registered} ({age_days} days ago)."),
                        None,
                    ));
                } else {
                    signals.push(Signal::new(
                        "domain-age",
                        "Established domain",
                        Severity::Pass,
                        0,
                        format!(
                            "{registrable} was registered on {registered} (about {} year(s) ago). Age alone does not prove a site is honest, but phishing domains are rarely this old.",
                            age_days / 365
                        ),
                        None,
                    ));
                }
            }
            Ok(None) => notes.push(format!(
                "No registration date was available for {registrable} (some registries hide it)."
            )),
            Err(e) => notes.push(format!("Domain age lookup failed: {e}")),
        }
    }

    if !notes.is_empty() {
        info.note = Some(notes.join(" "));
    }
    info
}

/// Returns (registration date, age in days) via RDAP, when available.
fn domain_age_days(registrable: &str) -> Result<Option<(String, i64)>, String> {
    let mut current = url::Url::parse(&format!("https://rdap.org/domain/{registrable}"))
        .map_err(|e| e.to_string())?;
    let mut body = String::new();
    for _ in 0..5 {
        let resp = fetch_once("GET", &current)?;
        if (300..400).contains(&resp.status) {
            match resp.header("location").and_then(|loc| current.join(loc).ok()) {
                Some(next) => {
                    current = next;
                    continue;
                }
                None => return Ok(None),
            }
        }
        if resp.status == 404 {
            return Ok(None);
        }
        if resp.status != 200 {
            return Err(format!("RDAP answered HTTP {}.", resp.status));
        }
        body = resp.body;
        break;
    }
    let value: serde_json::Value =
        serde_json::from_str(&body).map_err(|_| "RDAP returned unreadable data.".to_string())?;
    if let Some(events) = value.get("events").and_then(|e| e.as_array()) {
        for event in events {
            if event.get("eventAction").and_then(|a| a.as_str()) == Some("registration") {
                if let Some(date) = event.get("eventDate").and_then(|d| d.as_str()) {
                    let date_part = &date[..date.len().min(10)];
                    let mut split = date_part.split('-');
                    if let (Some(y), Some(m), Some(d)) = (split.next(), split.next(), split.next()) {
                        if let (Ok(y), Ok(m), Ok(d)) =
                            (y.parse::<i64>(), m.parse::<i64>(), d.parse::<i64>())
                        {
                            let age = now_unix().div_euclid(86_400) - days_from_civil(y, m, d);
                            return Ok(Some((date_part.to_string(), age.max(0))));
                        }
                    }
                }
            }
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

fn severity_mark(severity: &Severity) -> &'static str {
    match severity {
        Severity::Pass => "✓",
        Severity::Info => "i",
        Severity::Low => "·",
        Severity::Medium => "!",
        Severity::High => "✗",
        Severity::Critical => "✗",
    }
}

fn print_report(report: &Report) {
    println!();
    println!("Snare phishing link check");
    println!("Link:    {}", report.normalized_url);
    if !report.parts.registrable_domain.is_empty() {
        println!("Real domain: {}", report.parts.registrable_domain);
    }
    println!("Checked: {}", report.checked_at);
    println!();
    for signal in &report.signals {
        let points = if signal.points > 0 {
            format!(" (+{})", signal.points)
        } else {
            String::new()
        };
        println!("  {} {}{}", severity_mark(&signal.severity), signal.title, points);
        println!("    {}", signal.detail);
        if let Some(advice) = &signal.advice {
            println!("    Advice: {advice}");
        }
    }
    if report.online.checked {
        if let Some(final_url) = &report.online.final_url {
            println!();
            println!("  Redirects followed (HEAD only): {}", report.online.redirects.len().saturating_sub(1));
            println!("  Final destination: {final_url}");
        }
        if let (Some(registered), Some(age)) = (
            &report.online.domain_registered,
            report.online.domain_age_days,
        ) {
            println!("  Domain registered: {registered} ({age} days ago)");
        }
        if let Some(note) = &report.online.note {
            println!("  Note: {note}");
        }
    }
    let filled = (report.risk_score as usize * 30) / 100;
    println!();
    println!(
        "Risk score: {}/100 ({})  {}{}",
        report.risk_score,
        report.verdict,
        "█".repeat(filled),
        "░".repeat(30 - filled)
    );
    println!("{}", report.summary);
    println!("{}", report.advice);
    println!();
}

fn print_help() {
    println!(
        "Snare {VERSION} - a phishing link detector\n\n\
USAGE:\n    \
snare check <url> [--online] [--json] [--fail-over <score>]\n    \
snare serve [--port <port>]\n    \
snare --help\n    \
snare --version\n\n\
By default Snare analyzes the link text only and never opens it.\n\
--online additionally follows redirects with HEAD requests (no page\n\
content is downloaded) and looks up the domain age through RDAP.\n\
Private and cloud-metadata addresses are always refused.\n\n\
EXAMPLES:\n    \
snare check https://paypa1-secure-login.xyz/verify\n    \
snare check bit.ly/example --online\n    \
snare check example.com --json\n    \
snare check example.com --fail-over 50\n\n\
Running snare with no arguments starts the web dashboard."
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => serve(8788),
        Some("serve") => {
            let mut port = 8788u16;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--port" {
                    if let Some(value) = args.get(i + 1) {
                        port = value.parse().unwrap_or_else(|_| {
                            eprintln!("Invalid port: {value}");
                            std::process::exit(2);
                        });
                        i += 1;
                    }
                }
                i += 1;
            }
            serve(port);
        }
        Some("check") => {
            let Some(target) = args.get(1) else {
                eprintln!("Usage: snare check <url> [--online] [--json] [--fail-over <score>]");
                std::process::exit(2);
            };
            let online = args.iter().any(|a| a == "--online");
            let json = args.iter().any(|a| a == "--json");
            let mut fail_over: Option<u32> = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--fail-over" {
                    if let Some(value) = args.get(i + 1) {
                        fail_over = value.parse().ok();
                        i += 1;
                    }
                }
                i += 1;
            }
            match analyze(target, online) {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_default()
                        );
                    } else {
                        print_report(&report);
                    }
                    if let Some(threshold) = fail_over {
                        if report.risk_score > threshold {
                            std::process::exit(1);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(2);
                }
            }
        }
        Some("--help" | "-h" | "help") => print_help(),
        Some("--version" | "-V" | "version") => println!("snare {VERSION}"),
        Some(other) => {
            eprintln!("Unknown command: {other}\n");
            print_help();
            std::process::exit(2);
        }
    }
}

// ---------------------------------------------------------------------------
// Web dashboard (loopback only)
// ---------------------------------------------------------------------------

fn serve(port: u16) {
    let server = match tiny_http::Server::http(("127.0.0.1", port)) {
        Ok(server) => server,
        Err(e) => {
            eprintln!("Could not start the dashboard on port {port}: {e}");
            std::process::exit(1);
        }
    };
    println!("Snare dashboard: http://127.0.0.1:{port}");
    println!("Press Ctrl+C to stop.");
    for request in server.incoming_requests() {
        let url = request.url().to_string();
        let (path, query) = match url.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (url.clone(), String::new()),
        };
        let response = match path.as_str() {
            "/" | "/index.html" => text_response(INDEX_HTML, "text/html; charset=utf-8"),
            "/logo.svg" | "/favicon.svg" => text_response(LOGO_SVG, "image/svg+xml"),
            "/api/check" => {
                let params: Vec<(String, String)> =
                    url::form_urlencoded::parse(query.as_bytes())
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect();
                let target = params
                    .iter()
                    .find(|(k, _)| k == "url")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let online = params
                    .iter()
                    .any(|(k, v)| k == "online" && (v == "1" || v == "true"));
                match analyze(&target, online) {
                    Ok(report) => json_response(
                        serde_json::to_string(&report).unwrap_or_default(),
                        200,
                    ),
                    Err(e) => json_response(
                        serde_json::json!({ "error": e }).to_string(),
                        400,
                    ),
                }
            }
            "/api/health" => json_response(
                serde_json::json!({ "ok": true, "version": VERSION }).to_string(),
                200,
            ),
            _ => json_response(
                serde_json::json!({ "error": "Not found." }).to_string(),
                404,
            ),
        };
        let _ = request.respond(response);
    }
}

fn text_response(body: &str, content_type: &str) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], content_type.as_bytes())
        .expect("valid header");
    let security = tiny_http::Header::from_bytes(
        &b"X-Content-Type-Options"[..],
        &b"nosniff"[..],
    )
    .expect("valid header");
    tiny_http::Response::from_string(body.to_string())
        .with_header(header)
        .with_header(security)
}

fn json_response(body: String, status: u16) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let header =
        tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
            .expect("valid header");
    tiny_http::Response::from_string(body)
        .with_status_code(status)
        .with_header(header)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn risk(url: &str) -> u32 {
        analyze(url, false).expect("valid url").risk_score
    }

    #[test]
    fn official_domains_score_low() {
        assert!(risk("https://accounts.google.com/signin") <= 9);
        assert!(risk("https://www.paypal.com/login") <= 9);
        assert!(risk("https://github.com/visioyou/Snare-release") <= 9);
        assert!(risk("https://example.com") <= 9);
    }

    #[test]
    fn lookalike_brand_scores_high() {
        assert!(risk("https://paypa1-secure-login.xyz/verify-account") >= 55);
        assert!(risk("https://g00gle-login.top/signin") >= 55);
        assert!(risk("https://rnicrosoft-verify.click/account") >= 55);
    }

    #[test]
    fn brand_in_subdomain_scores_high() {
        assert!(risk("https://paypal.com.secure-check.xyz/login") >= 55);
        assert!(risk("https://secure.paypal.evil-example.com/login") >= 55);
    }

    #[test]
    fn userinfo_trick_scores_high() {
        assert!(risk("https://www.paypal.com@evil-example.xyz/login") >= 55);
    }

    #[test]
    fn ip_and_http_score_elevated() {
        assert!(risk("http://203.0.113.10/login") >= 30);
    }

    #[test]
    fn punycode_is_flagged() {
        let report = analyze("https://xn--pple-43d.com/login", false).unwrap();
        assert!(report.signals.iter().any(|s| s.id == "punycode"));
        assert!(report.risk_score >= 30);
    }

    #[test]
    fn shortener_is_flagged() {
        let report = analyze("https://bit.ly/3AbCdEf", false).unwrap();
        assert!(report.signals.iter().any(|s| s.id == "shortener"));
    }

    #[test]
    fn dangerous_scheme_is_critical() {
        assert!(risk("javascript:alert(document.cookie)") >= 80);
    }

    #[test]
    fn typosquat_is_flagged() {
        let report = analyze("https://paypai.com/login", false).unwrap();
        assert!(report.signals.iter().any(|s| s.id == "brand-typosquat"));
        assert!(report.risk_score >= 30);
    }

    #[test]
    fn private_addresses_are_refused_online() {
        assert!(host_is_safe_to_contact("127.0.0.1").is_err());
        assert!(host_is_safe_to_contact("169.254.169.254").is_err());
        assert!(host_is_safe_to_contact("192.168.1.1").is_err());
        assert!(host_is_safe_to_contact("localhost").is_err());
    }

    #[test]
    fn split_host_handles_two_level_suffixes() {
        assert_eq!(
            split_host("www.bca.co.id"),
            ("www".to_string(), "bca.co.id".to_string())
        );
        assert_eq!(
            split_host("paypal.com.evil.com"),
            ("paypal.com".to_string(), "evil.com".to_string())
        );
    }
}
