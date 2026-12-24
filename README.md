<h1 align="center">Snare</h1>

<p align="center">
  A phishing link detector.<br>
  Paste a suspicious link, get a risk score out of 100, and see exactly why.
</p>

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Snare dashboard flagging a PayPal look-alike link as high risk" width="900">
</p>

## Why

Phishing links work because they look right at a glance:
`paypa1-secure-login.xyz`, `paypal.com.secure-check.top`,
`https://www.paypal.com@evil-example.xyz`. Snare reads the link itself and
explains every warning sign in plain language, **without opening the page**.
Nothing is downloaded, no JavaScript runs, and the site never learns you
checked it, unless you explicitly ask for the online check.

## What it checks

- **Brand impersonation**: look-alike spellings (`paypa1`, `g00gle`,
  `rnicrosoft`), typosquats (`paypai.com`), brand names glued to extra words
  (`paypal-secure-login`), brand names hidden in subdomains
  (`paypal.com.evil.com`) or in the path, across 35+ brands including
  PayPal, Google, Microsoft, Apple, Amazon, banks, and crypto services.
  Known official domains are recognized and pass cleanly.
- **Deceptive structure**: the `@` trick that hides the real destination,
  stacked subdomains, raw IP addresses instead of domains, unusual ports,
  very long links, and heavy percent-encoding.
- **Look-alike characters**: punycode (`xn--`) and Unicode domains that
  imitate Latin letters, decoded so you can see what they really say.
- **Pressure language**: words like `login`, `verify`, `secure`, `urgent`,
  or `claim` in the domain or path.
- **Hiding places**: link shorteners, free-hosting subdomains, and cheap
  abuse-prone domain endings such as `.xyz`, `.top`, or `.click`.
- **Dangerous payloads**: `javascript:` and `data:` links, direct program
  downloads, and double file extensions like `invoice.pdf.exe`.
- **Open redirects**: trusted-looking links that bounce you to another site.
- **HTTPS**: plain HTTP is flagged, and Snare reminds you that phishing
  sites use HTTPS too.

Every signal carries points and a plain-English explanation. The total is a
risk score from 0 (minimal signals) to 100 (very high risk), with concrete
advice for what to do next.

### Optional online check

With `--online`, Snare additionally:

- follows redirects using **HEAD requests only** (no page content is
  downloaded or executed, no cookies are sent) and shows the final
  destination, flagging long chains, cross-domain landings, and HTTPS
  downgrades;
- looks up the **domain age** through RDAP. A domain registered days ago
  that claims to be an established brand is a major red flag.

Private, loopback, and cloud-metadata addresses are always refused, so the
online check cannot be turned into a scanner for internal networks. A proxy
configured through `HTTPS_PROXY` is respected, and TLS trusts both the
Mozilla roots and your operating system store.

## Quick start

You need [Rust](https://rustup.rs) installed.

```bash
git clone https://github.com/visioyou/Snare-release.git
cd Snare-release
cargo build --release
```

Check a link from the terminal:

```bash
./target/release/snare check "https://paypa1-secure-login.xyz/verify-account"
```

Or open the web dashboard:

```bash
./target/release/snare serve
# then open http://127.0.0.1:8788
```

Running `snare` with no arguments also starts the dashboard. The dashboard
listens on loopback only.

## CLI

```
snare check <url> [--online] [--json] [--fail-over <score>]
snare serve [--port <port>]
snare --help
snare --version
```

Examples:

```bash
# Offline analysis: the link is never opened
snare check https://paypal.com.secure-check.top/login

# Reveal where a short link really goes, and how old the domain is
snare check bit.ly/example --online

# Machine-readable output for scripts
snare check example.com --json

# Fail a CI job when a link scores over 50
snare check "$LINK" --fail-over 50
```

## Scoring

| Risk score | Verdict         | Meaning                                   |
| ---------: | --------------- | ----------------------------------------- |
|      0-9   | Minimal signals | No strong phishing patterns found         |
|     10-29  | Low risk        | A few weak signals, worth a second look   |
|     30-54  | Suspicious      | Several phishing patterns match           |
|     55-79  | High risk       | Strongly resembles a phishing attempt     |
|    80-100  | Very high risk  | Classic impersonation patterns            |

Snare is a heuristic checker, not a guarantee. A low score never proves a
site is honest, and a high score is a warning, not a court verdict. When in
doubt, open the official app or type the official address yourself instead
of following the link.

## Development

```bash
cargo test --release
cargo build --release
```

The whole tool is one Rust binary with the dashboard embedded. There is no
database, no account, and no telemetry. Links you check stay on your machine;
the only network traffic is the opt-in online check described above.
