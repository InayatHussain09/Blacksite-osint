<div align="center">

<img src="BlackSiteosint.png" alt="Black Site Osint" width="720">

# Black Site Osint

**Passive OSINT recon — subdomains, exposed files, emails, leaks and staff footprint in one ranked report.**

[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](#requirements)
[![Version](https://img.shields.io/badge/version-6.0-red)](#version-history)
[![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](#requirements)
[![Keys](https://img.shields.io/badge/API%20keys-optional-informational)](#provider-keys)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[Features](#features) · [Install](#installation) · [Usage](#usage) · [Modules](#modules) · [Keys](#provider-keys) · [Output](#output) · [Troubleshooting](#troubleshooting)

</div>

---

## What this is

Black Site Osint maps a company's external footprint using public sources only. No exploitation, no login attempts, nothing a firewall would call an attack — just DNS, certificate transparency, passive DNS history, TLS certificates, HTTP headers, public documents, paste dumps and search indexes.

Every finding lands in a SQLite database with a severity weight, deduplicated, then renders to a ranked markdown, HTML and JSON report.

Built for recon before an engagement, external exposure reviews, due diligence and OSINT practice.

**v6 is a ground-up Python rewrite** of the original Bash tool. It keeps the dork generator, adds concurrency, a findings database, severity ranking, run diffing and an optional provider-key layer — then collects your keys once and never asks again.

<details>
<summary>ASCII banner</summary>

```
██████╗ ██╗      █████╗  ██████╗██╗  ██╗███████╗██╗████████╗███████╗
██╔══██╗██║     ██╔══██╗██╔════╝██║ ██╔╝██╔════╝██║╚══██╔══╝██╔════╝
██████╦╝██║     ███████║██║     █████╔╝ ███████╗██║   ██║   █████╗
██╔══██╗██║     ██╔══██║██║     ██╔═██╗ ╚════██║██║   ██║   ██╔══╝
██████╦╝███████╗██║  ██║╚██████╗██║  ██╗███████║██║   ██║   ███████╗
╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝   ╚═╝   ╚══════╝
```

</details>

---

## Features

- **Keyless by default.** Every default module runs on public sources. No account needed to start.
- **Optional provider keys** for real depth: Hunter, HaveIBeenPwned, VirusTotal, SecurityTrails, Shodan, Dehashed, GitHub.
- **One-time key wizard.** Asks once per provider, stores at `~/.config/blacksite/keys.env` (`0600`), never asks again.
- **Concurrent by design.** Configurable worker pool, per-request delay, exponential backoff on `429`/`5xx`, user-agent rotation.
- **Severity ranked.** Open zone transfers and exposed `.env` files sort above subdomains and missing headers.
- **Run diffing.** `--diff` against a previous run shows what appeared and disappeared.
- **Interruption safe.** `Ctrl-C` still writes the partial report.
- **Portable.** Standard library only. `dnspython`, `dig`, `whois` and `openssl` are used automatically when present.
- **Narrow-terminal aware.** Full block banner on wide terminals, compact fallback on Termux and split panes.

---

## Version history

| Version | Language | Status | Notes |
|---|---|---|---|
| **6.0** | Python | **Current** | Keyless + provider keys, wizard, concurrency, SQLite, severity ranking, diffing, HTML/JSON reports |
| 2.6 | Bash | Legacy | Dork generator and URL opener only, no collection |

`blacksite.sh` is kept for environments without Python. Use `blacksiteosintv6.0.py` for everything else.

---

## Modules

| Module | Tier | Collects | Weight |
|---|---|---|---|
| `dns` | keyless | A/AAAA/MX/NS/TXT/SOA/CAA, SPF senders, DMARC, DKIM selectors, tenant markers, AXFR, TLS SANs, WHOIS | 1–10 |
| `passive` | keyless | Subdomains from crt.sh, Anubis, OTX, urlscan, HackerTarget, bufferover, RapidDNS | 1 |
| `brute` | keyless | Subdomains via concurrent wordlist resolution | 1 |
| `web` | keyless | Live hosts, status codes, `Server`/`X-Powered-By`, missing security headers, exposed `.env`, `.git/HEAD`, `wp-config.php`, backups, `phpinfo`, `server-status` | 2–9 |
| `emails` | keyless | Addresses scraped from contact/about/team/press pages, plus 25 pattern candidates | 4 |
| `breach` | keyless | Domain-matched HIBP catalogue entries, Pastebin dumps via psbdmp | 6–7 |
| `code` | keyless | Repos and files on searchcode, plus grep.app / Sourcegraph queries | 5 |
| `social` | keyless | LinkedIn, X, Facebook, Instagram, YouTube, Reddit, HN, Crunchbase, Glassdoor, Indeed | 0 |
| `linkedin` | keyless | Nine dorks slicing staff by role: engineers, leadership, security, recruiters | 0 |
| `dorks` | keyless | 31 curated Google dorks (40 in `wild`) — SQL dumps, backups, SSH keys, admin panels, VPN portals, cloud buckets | 0 |
| `wayback` | keyless | Up to 2000 archived URLs, filtered to files and parameterised endpoints | 0 |
| `virustotal` | free key | Passive subdomains and historical resolutions | 1 |
| `securitytrails` | free key | Deep passive DNS history | 1 |
| `shodan` | free key | Domain DNS records, open ports, service banners | 1–4 |
| `hunter` | free key | Verified emails, names, job titles, company email pattern, headcount | 4 |
| `github_api` | free key | Authenticated code search across public repositories | 5 |
| `hibp` | paid key | Per-address breach exposure for the whole domain | 7 |
| `dehashed` | paid key | Credential records tied to the domain | 7 |

---

## Installation

```bash
git clone https://github.com/InayatHussain09/Blacksite-osint.git
cd Blacksite-osint
chmod +x blacksiteosintv6.0.py
```

Python 3.10 or newer. No `pip install` required.

Recommended system tools:

```bash
# Debian / Ubuntu
sudo apt install dnsutils whois openssl jq

# Arch
sudo pacman -S bind whois openssl jq

# Termux
pkg install dnsutils openssl-tool jq
```

Optional Python package for faster, more reliable resolution:

```bash
pip install dnspython
```

---

## Usage

Interactive:

```bash
./blacksiteosintv6.0.py
```

Non-interactive, full sweep:

```bash
./blacksiteosintv6.0.py -t tesla.com -k "Tesla Inc."
```

Targeted modules:

```bash
./blacksiteosintv6.0.py -t tesla.com -m hunter,emails,hibp
```

Dorks only, no traffic to the target:

```bash
./blacksiteosintv6.0.py -t tesla.com --offline
```

Repeat run with a diff against the previous one:

```bash
./blacksiteosintv6.0.py -t tesla.com -m passive,web --diff reports/tesla.com-20261217-101500
```

Long runs belong in tmux:

```bash
tmux new -s recon
./blacksiteosintv6.0.py -t tesla.com -k "Tesla Inc." -p wild -O -L 30 2>&1 | tee run.log
# detach: Ctrl-B D   reattach: tmux a -t recon
```

---

## Profiles

| Profile | Modules | Use |
|---|---|---|
| `quick` | dorks, social | link set in seconds, zero traffic to the target |
| `standard` | 10 modules, no wayback | default sweep when iterating |
| `wild` | all 18 | full surface including archive mining |

`wild` is the default. `-m` **replaces** the profile rather than adding to it.

---

## Flags

```
-t, --target DOMAIN     target domain
-k, --keyword STR       company name for social/LinkedIn dorks
-p, --profile P         quick | standard | wild            (default: wild)
-m, --modules LIST      comma-separated module list
-w, --wordlist FILE     custom DNS brute-force list
-o, --out DIR           report root                        (default: reports)
-O, --open              open queued URLs in browser
-L, --open-limit N      max URLs to open                   (default: 15)
    --offline           dorks only, no network calls
    --diff DIR          compare against a previous run
    --workers N         concurrent workers                 (default: 12)
    --max-hosts N       hosts to probe                     (default: 60)
-d, --delay SEC         per-request delay                  (default: 0.4)
    --timeout SEC       request timeout                    (default: 20)
    --keys              show key status and re-run setup
    --list-modules      show modules, tiers and key status
    --no-wizard         skip key setup
    --no-banner         hide the banner
-y, --yes               non-interactive
-q, --quiet             minimal output
    --no-color          disable ANSI colours
-V, --version           version
```

---

## Provider keys

Keys unlock the modules the free path cannot match — especially email discovery. The wizard runs on first launch, one provider at a time. Press Enter to skip any, `s` to skip the rest. Everything is stored at `~/.config/blacksite/keys.env` with `0600` and reused forever. Modules whose key is absent are skipped silently with a single warning line.

```bash
./blacksiteosintv6.0.py --keys          # status, then re-prompt
./blacksiteosintv6.0.py --list-modules  # what is ready, what needs a key
```

| Provider | Unlocks | Free tier |
|---|---|---|
| Hunter.io | verified emails, names, titles, company email pattern | 25 searches/month, 10 results each |
| HaveIBeenPwned | per-address breach exposure | paid, ~$4/month |
| VirusTotal | passive subdomains, resolutions | free, 4 req/min |
| SecurityTrails | passive DNS history | free, 50 req/month |
| Shodan | open ports, banners, host intel | limited free tier, membership recommended |
| Dehashed | credential records | paid |
| GitHub token | authenticated code search | free |

**Quota discipline:** Hunter is 25 searches a month, one per run. Run `wild` against one root domain, not six.

---

## Output

```
reports/<target>-<timestamp>/
├── report.md               ranked findings plus every section
├── report.html             styled, severity badges
├── data.json               machine-readable, feeds --diff
├── findings.db             SQLite source of truth
├── dorks.txt               raw dork URLs
├── urls.txt                every queued link
├── subdomains.txt          deduplicated hosts
├── emails.txt              harvested addresses
├── breaches.txt            breach hits
├── pastes.txt              paste links
├── axfr.txt                zone data, if the transfer was open
├── artifacts.txt           exposed file bodies
└── wayback*.txt            archive mining, wild only
```

---

## Severity weights

| Weight | Finding |
|---|---|
| 10 | Open zone transfer |
| 9 | Exposed `.env` |
| 8 | Exposed `.git` |
| 7 | Exposed artifact, breach entry |
| 6 | Paste dump, `wp-config.php` |
| 5 | Code leak, `docker-compose.yml` |
| 4 | Email address |
| 3 | DKIM selector, SPF sender, tenant marker |
| 2 | Live host, missing header, tech fingerprint |
| 1 | Subdomain, DNS record, WHOIS field |

Missing headers are a per-host × per-header product, so a 6-host run can produce 30 of them. Treat them as inventory, not severity.

---

## Scoping a bug bounty target

The tool does not know your program rules. Filter before reading.

```bash
cat > scope.txt <<'EOF'
example.com
example.net
EOF

cat > outofscope.txt <<'EOF'
engage.example.com
feedback.example.com
EOF
```

```bash
cd reports/example.com-*/
grep -E "(^|\.)($(paste -sd'|' ../../scope.txt))$" subdomains.txt \
  | grep -vFf ../../outofscope.txt \
  | sort -u > inscope.txt
```

Then probe the in-scope list rather than the apex — `passive` fills hosts, `web` probes them:

```bash
./blacksiteosintv6.0.py -t example.com -m passive,web,emails --max-hosts 60
```

---

## Troubleshooting

**Emails: 0.** `-m` excluded the module. Add `emails`, or drop `-m` entirely. Even then the keyless path only scrapes nine common pages and fails on JS-rendered contact pages — Hunter is the real fix.

**Dorks: 0, urls: 0.** `dorks` and `social` were not in your `-m` list. Run `-p wild` or include them.

**Very few subdomains.** A passive source is throttling or down. Test each by hand with `curl`, then retry slower: `--workers 5 --delay 1.5`. Adding VirusTotal and SecurityTrails keys fixes it permanently.

**"skipped (no key)".** Expected. Run `--list-modules` to see what needs a key and `--keys` to add one.

**0 exposed artifacts.** Normal on hardened apexes. The value is in the subdomain list — probe those instead.

**Hunter returns nothing.** Monthly quota is 25. Check your dashboard.

---

## Requirements

- Python 3.10+
- `dig` or `dnspython` for DNS
- `whois`, `openssl` optional
- Linux, macOS or Termux

---

## Limitations

- Everything is passive. Every finding needs manual verification — a `200` on `/.env` does not mean the file has content, and SPA fallbacks return HTML for any path.
- Keyless sources throttle. crt.sh is slow under load and 502s often.
- LinkedIn dorks open search pages; results are not parsed.
- No authenticated areas, no port scanning, no template scanning, no parameter fuzzing.
- Large targets produce large, noisy output. Filtering is your job.

---

## Roadmap

- [ ] `--scope-file` to filter hosts automatically
- [ ] Sitemap and two-level link crawl for email harvesting
- [ ] Pattern verification against MX
- [ ] Optional nuclei and httpx pipeline stage
- [ ] Per-host exposure index

---

## Disclaimer

Passive reconnaissance using public sources only. Verify every finding before acting on it. The author is not responsible for misuse, or for decisions made from this output.

---

## License

MIT — see [LICENSE](LICENSE).

---

## Author

**Inayat Hussain**

[GitHub](https://github.com/InayatHussain09) · [LinkedIn](https://linkedin.com/in/inayat-hussain-chohan)

<div align="center"><sub>find · enumerate · hack the planet</sub></div>
