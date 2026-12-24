#!/usr/bin/env python3
# =============================================================================
#  BLACK SITE OSINT v6.0  —  wild edition
#  ---------------------------------------------------------------------------
#  Passive OSINT framework. Keyless sources always on. Optional provider keys
#  unlock email discovery, breach exposure, passive DNS depth and host intel.
#  Keys are collected once by an interactive wizard, stored at
#  ~/.config/blacksite/keys.env (0600) and reused forever.
#
#  Author : Inayat Hussain Chohan
#  License: MIT
# =============================================================================

from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import gzip
import html
import json
import os
import random
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zlib
from collections import namedtuple
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

VERSION = "6.0"

RED = "\033[0;31m"
GRN = "\033[0;32m"
YEL = "\033[0;33m"
BLU = "\033[0;36m"
DIM = "\033[2m"
NC = "\033[0m"

BANNER = r"""
██████╗ ██╗      █████╗  ██████╗██╗  ██╗███████╗██╗████████╗███████╗
██╔══██╗██║     ██╔══██╗██╔════╝██║ ██╔╝██╔════╝██║╚══██╔══╝██╔════╝
██████╦╝██║     ███████║██║     █████╔╝ ███████╗██║   ██║   █████╗
██╔══██╗██║     ██╔══██║██║     ██╔═██╗ ╚════██║██║   ██║   ██╔══╝
██████╦╝███████╗██║  ██║╚██████╗██║  ██╗███████║██║   ██║   ███████╗
╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝   ╚═╝   ╚══════╝
"""

BANNER_SMALL = "  ▄▄▄ BLACK SITE OSINT ▄▄▄"

USER_AGENTS = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
]

WEIGHTS = {
    "axfr_open": 10, "exposed_env": 9, "exposed_git": 8, "exposed_artifact": 7,
    "breach": 7, "paste": 6, "code_hit": 5, "email": 4, "dkim": 3, "spf_sender": 3,
    "missing_header": 2, "live_host": 2, "tenant": 3, "tech": 2,
    "subdomain": 1, "dns_record": 1, "whois": 1, "url": 0, "dork": 0,
}

CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "blacksite"
CONFIG_FILE = CONFIG_DIR / "keys.env"

Module = namedtuple("Module", "fn key tier desc")


# ---------------------------------------------------------------- console ----
class Con:
    def __init__(self, quiet: bool = False, color: bool = True) -> None:
        self.quiet = quiet
        self.color = color and sys.stdout.isatty()

    def _c(self, code: str, text: str) -> str:
        return f"{code}{text}{NC}" if self.color else text

    def say(self, msg: str = "") -> None:
        if not self.quiet:
            print(msg)

    def ok(self, msg: str) -> None:
        print(self._c(GRN, "[+]") + " " + msg)

    def warn(self, msg: str) -> None:
        print(self._c(YEL, "[!]") + " " + msg)

    def err(self, msg: str) -> None:
        print(self._c(RED, "[-]") + " " + msg, file=sys.stderr)

    def head(self, msg: str) -> None:
        print()
        print(self._c(BLU, f"== {msg} =="))

    def banner(self, enabled: bool = True) -> None:
        width = shutil.get_terminal_size((80, 24)).columns
        if enabled:
            if width >= 72:
                print(self._c(RED, BANNER))
            else:
                print(self._c(RED, BANNER_SMALL))
        print("                 Black Site Osint")
        print("        Author: Inayat Hussain | Security Researcher")
        print("           [ find | enumerate | hack the planet ]")
        print()


class Progress:
    def __init__(self, total: int, con: Con, label: str = "") -> None:
        self.total = total
        self.n = 0
        self.lock = threading.Lock()
        self.con = con
        self.label = label

    def tick(self) -> None:
        with self.lock:
            self.n += 1
            if not self.con.quiet and self.con.color:
                sys.stdout.write(f"\r{DIM}  {self.label} {self.n}/{self.total}{NC}")
                sys.stdout.flush()

    def done(self) -> None:
        if not self.con.quiet and self.con.color and self.total:
            sys.stdout.write("\r" + " " * 60 + "\r")
            sys.stdout.flush()


# ---------------------------------------------------------------- http -------
@dataclass
class Response:
    url: str
    status: int
    headers: dict
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class Http:
    def __init__(self, con: Con, timeout: int = 20, delay: float = 0.4, retries: int = 2) -> None:
        self.con = con
        self.timeout = timeout
        self.delay = delay
        self.retries = retries

    def get(self, url: str, *, headers: dict | None = None, retries: int | None = None) -> Response | None:
        attempts = self.retries if retries is None else retries
        if self.delay:
            time.sleep(self.delay * random.uniform(0.6, 1.4))
        for attempt in range(attempts + 1):
            req = urllib.request.Request(url, method="GET")
            req.add_header("User-Agent", random.choice(USER_AGENTS))
            req.add_header("Accept", "*/*")
            req.add_header("Accept-Encoding", "gzip, deflate")
            for k, v in (headers or {}).items():
                req.add_header(k, v)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                    enc = (resp.headers.get("Content-Encoding") or "").lower()
                    if enc == "gzip":
                        raw = gzip.decompress(raw)
                    elif enc == "deflate":
                        raw = zlib.decompress(raw)
                    return Response(resp.geturl(), resp.status, dict(resp.headers), raw)
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 500, 502, 503, 504) and attempt < attempts:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                try:
                    raw = exc.read()
                except Exception:
                    raw = b""
                return Response(url, exc.code, dict(exc.headers or {}), raw)
            except Exception:
                if attempt < attempts:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                return None
        return None

    def head(self, url: str) -> Response | None:
        return self.get(url, retries=0)


# ---------------------------------------------------------------- dns --------
class Resolver:
    def __init__(self, timeout: int = 4) -> None:
        self.timeout = timeout
        self.dig = shutil.which("dig")
        self.host = shutil.which("host")
        try:
            import dns.resolver  # type: ignore
            self.dnspython = dns.resolver
        except Exception:
            self.dnspython = None

    def query(self, rtype: str, name: str) -> list[str]:
        if self.dnspython:
            try:
                res = self.dnspython.Resolver()
                res.timeout = self.timeout
                res.lifetime = self.timeout
                return sorted({r.to_text().strip('"') for r in res.resolve(name, rtype)})
            except Exception:
                return []
        if self.dig:
            try:
                out = subprocess.run(
                    ["dig", "+short", "+time=3", "+tries=1", rtype, name],
                    capture_output=True, text=True, timeout=self.timeout + 3,
                ).stdout
                return sorted({l.strip() for l in out.splitlines() if l.strip()})
            except Exception:
                return []
        if self.host and rtype == "A":
            try:
                out = subprocess.run(["host", "-t", "A", name], capture_output=True, text=True,
                                     timeout=self.timeout + 3).stdout
                return sorted(set(re.findall(r"has address ([\d.]+)", out)))
            except Exception:
                return []
        if rtype == "A":
            try:
                return sorted({ai[4][0] for ai in socket.getaddrinfo(name, None, socket.AF_INET)})
            except Exception:
                return []
        return []

    def axfr(self, zone: str, ns: str) -> list[str]:
        if not self.dig:
            return []
        try:
            out = subprocess.run(["dig", "+short", "AXFR", zone, f"@{ns}"],
                                 capture_output=True, text=True, timeout=25).stdout
            return [l.strip() for l in out.splitlines() if l.strip()]
        except Exception:
            return []


# ---------------------------------------------------------------- store ------
class Store:
    def __init__(self, path: Path) -> None:
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute(
            """CREATE TABLE IF NOT EXISTS findings(
                 id INTEGER PRIMARY KEY, module TEXT NOT NULL, kind TEXT NOT NULL,
                 value TEXT NOT NULL, meta TEXT DEFAULT '', weight INTEGER DEFAULT 0,
                 ts TEXT NOT NULL, UNIQUE(module, kind, value))"""
        )
        self.db.commit()

    def add(self, module: str, kind: str, value: str, meta: str = "", weight: int | None = None) -> bool:
        value = value.strip()
        if not value:
            return False
        w = WEIGHTS.get(kind, 1) if weight is None else weight
        with self.lock:
            cur = self.db.execute(
                "INSERT OR IGNORE INTO findings(module,kind,value,meta,weight,ts) VALUES(?,?,?,?,?,?)",
                (module, kind, value, meta, w, datetime.now(timezone.utc).isoformat()),
            )
            self.db.commit()
            return cur.rowcount > 0

    def rows(self, kind: str | None = None) -> list[sqlite3.Row]:
        self.db.row_factory = sqlite3.Row
        if kind:
            return list(self.db.execute("SELECT * FROM findings WHERE kind=? ORDER BY id", (kind,)))
        return list(self.db.execute("SELECT * FROM findings ORDER BY weight DESC, id"))

    def values(self, kind: str) -> list[str]:
        return [r["value"] for r in self.rows(kind)]

    def count(self, kind: str | None = None) -> int:
        if kind:
            return self.db.execute("SELECT COUNT(*) FROM findings WHERE kind=?", (kind,)).fetchone()[0]
        return self.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]

    def close(self) -> None:
        with self.lock:
            self.db.close()


# ---------------------------------------------------------------- keys -------
PROVIDERS = [
    ("HUNTER_API_KEY", "Hunter.io",
     "verified email addresses, employee names, job titles, company email pattern, headcount",
     "free tier: 25 searches/month, 10 results each", "https://hunter.io/api-keys"),
    ("HIBP_API_KEY", "HaveIBeenPwned",
     "every address at the domain that appears in a breach, with breach names",
     "paid, about 4 USD/month", "https://haveibeenpwned.com/API/Key"),
    ("VIRUSTOTAL_API_KEY", "VirusTotal",
     "passive subdomains and historical resolutions",
     "free, 4 requests/minute", "https://www.virustotal.com/gui/my-apikey"),
    ("SECURITYTRAILS_API_KEY", "SecurityTrails",
     "deep passive DNS history and subdomain records",
     "free, 50 requests/month", "https://securitytrails.com/app/account/credentials"),
    ("SHODAN_API_KEY", "Shodan",
     "domain DNS records, open ports, service banners and host intel",
     "free tier is limited, membership recommended", "https://account.shodan.io/"),
    ("DEHASHED_EMAIL", "Dehashed (account email)",
     "credential records tied to the domain, paired with the key below",
     "paid", "https://dehashed.com/profile"),
    ("DEHASHED_KEY", "Dehashed (API key)",
     "credential records tied to the domain, paired with the email above",
     "paid", "https://dehashed.com/profile"),
    ("GITHUB_TOKEN", "GitHub personal access token",
     "authenticated code search across public repositories",
     "free", "https://github.com/settings/tokens"),
]


class Keys:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}
        self.initialized = False
        self._load()

    def _load(self) -> None:
        if not CONFIG_FILE.exists():
            return
        for line in CONFIG_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, _, value = line.partition("=")
            value = value.strip().strip('"').strip("'")
            name = name.strip()
            if name == "INITIALIZED":
                self.initialized = value == "1"
            elif value:
                self.data[name] = value

    def get(self, name: str) -> str:
        return self.data.get(name, "")

    def save(self) -> None:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        lines = [
            "# Black Site Osint provider keys",
            "# Managed by `blacksite.py --keys`. Safe to edit by hand.",
            "# Blank values are skipped at runtime.",
            "INITIALIZED=1",
            "",
        ]
        for name, *_ in PROVIDERS:
            lines.append(f"{name}={self.data.get(name, '')}")
        CONFIG_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            CONFIG_FILE.chmod(0o600)
        except Exception:
            pass
        self.initialized = True

    def status(self) -> str:
        if not self.data:
            return "no keys stored"
        return "\n".join(
            f"  {name:<26} {'set' if self.data.get(name) else 'empty'}" for name, *_ in PROVIDERS
        )

    def wizard(self, con: Con, force: bool = False) -> None:
        if self.initialized and not force:
            return
        if not sys.stdin.isatty():
            con.warn("not a terminal, skipping key setup")
            self.initialized = True
            return

        con.head("provider key setup")
        con.say("Keys unlock email discovery, breach exposure, DNS depth and host intel.")
        con.say("Press Enter to skip any provider. Blank stays blank. Saved once, asked never again.")
        con.say(f"Stored at {CONFIG_FILE} (0600)")
        con.say("Type 's' at any prompt to skip the rest.")

        skip_all = False
        for name, label, what, cost, url in PROVIDERS:
            if skip_all:
                break
            current = self.data.get(name, "")
            masked = f"{current[:6]}…" if current else "empty"
            print()
            print(f"{BLU}{label}{NC}  ({cost})")
            print(f"  {what}")
            print(f"  get it: {url}")
            print(f"  current: {masked}")
            try:
                answer = input(f"  {name}: ").strip()
            except EOFError:
                break
            if answer.lower() == "s":
                skip_all = True
                break
            if answer:
                self.data[name] = answer

        self.save()
        con.ok(f"saved to {CONFIG_FILE}")
        active = [n for n, *_ in PROVIDERS if self.data.get(n)]
        con.say(f"{len(active)} provider(s) active. Re-run `--keys` to change.")


# ---------------------------------------------------------------- context ----
class Ctx:
    def __init__(self, args: argparse.Namespace, keys: Keys) -> None:
        self.args = args
        self.con = Con(args.quiet, not args.no_color)
        self.http = Http(self.con, args.timeout, args.delay)
        self.resolver = Resolver(args.timeout)
        self.keys = keys
        self.target = ""
        self.keyword = ""
        self.out = Path(".")
        self.store: Store
        self.workers = args.workers
        self.stamp = datetime.now(timezone.utc).isoformat()

    def write(self, name: str, line: str) -> None:
        with (self.out / name).open("a", encoding="utf-8") as fh:
            fh.write(line.rstrip("\n") + "\n")

    def md(self, line: str) -> None:
        self.write("report.md", line)

    def section(self, title: str) -> None:
        self.write("report.md", f"\n## {title}\n")

    def url(self, url: str, label: str) -> None:
        self.store.add("links", "url", url, label)
        self.md(f"- [{label}]({url})")

    def dork(self, label: str, query: str) -> None:
        url = "https://www.google.com/search?q=" + urllib.parse.quote(query)
        self.store.add("dorks", "dork", url, label)
        self.write("dorks.txt", f"[{label}] {url}")
        self.md(f"- [{label}]({url})")

    def pool(self, fn, items, label: str) -> None:
        items = list(items)
        if not items:
            return
        prog = Progress(len(items), self.con, label)
        with cf.ThreadPoolExecutor(max_workers=self.workers) as ex:
            futures = [ex.submit(fn, item) for item in items]
            for fut in cf.as_completed(futures):
                try:
                    fut.result()
                except Exception:
                    pass
                prog.tick()
        prog.done()

    def jget(self, url: str, headers: dict | None = None):
        resp = self.http.get(url, headers=headers or {}, retries=1)
        if not resp or not resp.body:
            return None
        try:
            return json.loads(resp.text)
        except Exception:
            return None


def basic_auth(user: str, secret: str) -> dict[str, str]:
    token = base64.b64encode(f"{user}:{secret}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


# ---------------------------------------------------------------- modules ----
TENANT_MARKERS = {
    "google-site-verification": "Google Workspace", "ms=": "Microsoft 365",
    "atlassian-domain-verification": "Atlassian", "zoom_verify": "Zoom",
    "facebook-domain-verification": "Meta Business", "shopify-verification": "Shopify",
    "stripe-verification": "Stripe", "adobe-idp-site-verification": "Adobe",
    "docusign=": "DocuSign", "cisco-ci-domain-verification": "Cisco",
}

GENERIC_MAILBOXES = [
    "info", "contact", "hello", "sales", "support", "admin", "security", "hr",
    "careers", "jobs", "press", "dev", "ops", "it", "billing", "legal", "media",
    "partnerships", "marketing", "investors", "abuse", "noc", "soc", "postmaster",
]

DEFAULT_WORDLIST = """
www mail remote vpn ftp dev test staging stage uat prod beta alpha admin portal api
app git jenkins ci cdn static assets img media files docs wiki support help status
blog shop store m crm erp jira confluence grafana kibana monitor ns1 ns2 dns smtp
imap pop mx webmail autodiscover sip intranet extranet secure sso auth ldap ad dc
db sql backup old new vpn2 gw edge proxy lb cache search downloads upload
""".split()

ARTIFACTS = [
    ("robots.txt", 2), ("sitemap.xml", 2), ("security.txt", 3),
    (".well-known/security.txt", 3), (".git/HEAD", 8), (".env", 9),
    (".DS_Store", 3), ("docker-compose.yml", 5), ("wp-config.php", 6),
    ("backup.zip", 6), ("phpinfo.php", 4), ("server-status", 5),
]

SECURITY_HEADERS = [
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
]


def mod_dns(ctx: Ctx) -> None:
    ctx.section("DNS, mail posture & registration")
    con = ctx.con
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"):
        for rec in ctx.resolver.query(rtype, ctx.target):
            con.say(f"  {rtype}: {rec}")
            ctx.store.add("dns", "dns_record", f"{rtype} {rec}")
            ctx.md(f"- `{rtype}` → `{rec}`")
            low = rec.lower()
            if rtype == "TXT":
                for marker, vendor in TENANT_MARKERS.items():
                    if marker in low:
                        con.ok(f"tenant: {vendor}")
                        ctx.store.add("dns", "tenant", vendor)
                        ctx.md(f"  - tenant marker: **{vendor}**")
                if "v=spf1" in low:
                    for inc in re.findall(r"include:([^\s\"]+)", rec, re.I):
                        con.warn(f"SPF sender: {inc}")
                        ctx.store.add("dns", "spf_sender", inc)
                        ctx.md(f"  - SPF sender: `{inc}`")
            if rtype == "MX":
                con.ok(f"mail provider: {rec}")

    for dm in ctx.resolver.query("TXT", f"_dmarc.{ctx.target}"):
        con.ok(f"DMARC: {dm}")
        ctx.store.add("dns", "dns_record", f"DMARC {dm}")
        ctx.md(f"- DMARC policy: `{dm}`")

    for sel in ("default", "google", "selector1", "selector2", "s1", "s2", "k1", "mail", "dkim", "mta"):
        if ctx.resolver.query("TXT", f"{sel}._domainkey.{ctx.target}"):
            con.ok(f"DKIM selector live: {sel}")
            ctx.store.add("dns", "dkim", sel)
            ctx.md(f"- DKIM selector `{sel}` published")

    for ns in ctx.resolver.query("NS", ctx.target):
        records = ctx.resolver.axfr(ctx.target, ns)
        if records:
            con.ok(f"ZONE TRANSFER OPEN via {ns}")
            ctx.store.add("dns", "axfr_open", ns)
            ctx.md(f"- **AXFR open via `{ns}`** ({len(records)} records)")
            for r in records[:300]:
                ctx.write("axfr.txt", r)

    if shutil.which("openssl"):
        try:
            sctx = ssl.create_default_context()
            sctx.check_hostname = False
            sctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ctx.target, 443), timeout=10) as raw:
                with sctx.wrap_socket(raw, server_hostname=ctx.target) as tls:
                    cert = tls.getpeercert() or {}
                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    if issuer.get("organizationName"):
                        ctx.md(f"- issuer: `{issuer['organizationName']}`")
                    sans = sorted({v for k, v in cert.get("subjectAltName", []) if k == "DNS"})
                    for san in sans:
                        clean = san.lstrip("*.")
                        ctx.store.add("dns", "subdomain", clean)
                        ctx.md(f"- cert SAN `{clean}`")
                    if sans:
                        con.ok(f"{len(sans)} SAN names")
        except Exception:
            pass

    if shutil.which("whois"):
        try:
            out = subprocess.run(["whois", ctx.target], capture_output=True, text=True, timeout=25).stdout
            for line in out.splitlines():
                if re.match(r"^(registrar|creation date|updated date|expiry|registrant (org|name|country)|org(name)?|country|admin email):", line, re.I):
                    ctx.store.add("whois", "whois", line.strip())
                    ctx.md(f"- {line.strip()}")
        except Exception:
            pass


def mod_passive(ctx: Ctx) -> None:
    ctx.section("Passive subdomain sources (keyless)")
    con = ctx.con
    host_re = re.compile(r"[a-z0-9._-]+\." + re.escape(ctx.target) + r"$", re.I)

    def harvest(entry: tuple[str, str]) -> None:
        label, url = entry
        resp = ctx.http.get(url, retries=1)
        if not resp or not resp.body:
            return
        new = 0
        for name in set(host_re.findall(resp.text)):
            if ctx.store.add("passive", "subdomain", name.lower().lstrip("*."), label):
                new += 1
        if new:
            con.ok(f"{label}: +{new}")

    sources = [
        ("crt.sh", f"https://crt.sh/?q=%25.{urllib.parse.quote(ctx.target)}&output=json"),
        ("anubis", f"https://jldc.me/anubis/subdomains/{ctx.target}"),
        ("otx", f"https://otx.alienvault.com/api/v1/indicators/domain/{ctx.target}/passive_dns"),
        ("urlscan", f"https://urlscan.io/api/v1/search/?q=domain:{ctx.target}&size=100"),
        ("hackertarget", f"https://api.hackertarget.com/hostsearch/?q={ctx.target}"),
        ("bufferover", f"https://dns.bufferover.run/dns?q=.{ctx.target}"),
        ("rapiddns", f"https://rapiddns.io/subdomain/{ctx.target}?full=1"),
    ]
    ctx.pool(harvest, sources, "sources")


def mod_virustotal(ctx: Ctx) -> None:
    key = ctx.keys.get("VIRUSTOTAL_API_KEY")
    if not key:
        return
    ctx.section("VirusTotal passive DNS")
    data = ctx.jget(f"https://www.virustotal.com/api/v3/domains/{ctx.target}/subdomains?limit=40",
                    {"x-apikey": key})
    if not data:
        ctx.con.warn("no VirusTotal data")
        return
    added = 0
    for item in data.get("data", []):
        host = item.get("id")
        if host and ctx.store.add("virustotal", "subdomain", host):
            added += 1
    ctx.con.ok(f"+{added} subdomains")


def mod_securitytrails(ctx: Ctx) -> None:
    key = ctx.keys.get("SECURITYTRAILS_API_KEY")
    if not key:
        return
    ctx.section("SecurityTrails passive DNS")
    data = ctx.jget(f"https://api.securitytrails.com/v1/domain/{ctx.target}/subdomains", {"APIKEY": key})
    if not data:
        ctx.con.warn("no SecurityTrails data")
        return
    added = 0
    for label in data.get("subdomains", []):
        host = f"{label}.{ctx.target}"
        if ctx.store.add("securitytrails", "subdomain", host):
            added += 1
    ctx.con.ok(f"+{added} subdomains")


def mod_shodan(ctx: Ctx) -> None:
    key = ctx.keys.get("SHODAN_API_KEY")
    if not key:
        return
    ctx.section("Shodan host intel")
    data = ctx.jget(f"https://api.shodan.io/dns/domain/{ctx.target}?key={key}")
    if data:
        added = 0
        for rec in data.get("data", []):
            label = rec.get("subdomain")
            if not label:
                continue
            full = label if label.endswith(ctx.target) else f"{label}.{ctx.target}"
            if ctx.store.add("shodan", "subdomain", full):
                added += 1
        if added:
            ctx.con.ok(f"+{added} subdomains")

    for host in ctx.store.values("live_host")[:15]:
        bare = urllib.parse.urlparse(host).hostname
        if not bare:
            continue
        info = ctx.jget(f"https://api.shodan.io/shodan/host/search?key={key}&query=hostname:{bare}")
        if not info:
            continue
        for match in info.get("matches", [])[:3]:
            port = match.get("port")
            banner = (match.get("data") or "")[:90].replace("\n", " ")
            ctx.store.add("shodan", "tech", f"{bare}:{port} {banner}", "", 4)
            ctx.md(f"- `{bare}:{port}` {banner}")


def mod_brute(ctx: Ctx) -> None:
    ctx.section("DNS brute force")
    labels = DEFAULT_WORDLIST
    if ctx.args.wordlist:
        try:
            labels = [l.strip() for l in Path(ctx.args.wordlist).read_text().splitlines() if l.strip()]
        except Exception:
            ctx.con.warn("wordlist unreadable, using built-in")
    ctx.con.say(f"[*] {len(labels)} labels")

    def probe(label: str) -> None:
        fqdn = f"{label}.{ctx.target}"
        ips = ctx.resolver.query("A", fqdn)
        if ips:
            ctx.con.ok(f"{fqdn} → {ips[0]}")
            ctx.store.add("brute", "subdomain", fqdn, ips[0])
            ctx.write("brute.txt", f"{fqdn} {ips[0]}")

    ctx.pool(probe, labels, "brute")


def mod_web(ctx: Ctx) -> None:
    ctx.section("Web surface & header audit")
    con = ctx.con
    hosts = ctx.store.values("subdomain")[: ctx.args.max_hosts]
    hosts.append(ctx.target)

    def probe(host: str) -> None:
        for scheme in ("https", "http"):
            resp = ctx.http.head(f"{scheme}://{host}")
            if not resp or not resp.status:
                continue
            url = f"{scheme}://{host}"
            con.ok(f"{url} → {resp.status}")
            ctx.store.add("web", "live_host", url, str(resp.status))
            ctx.md(f"- `{url}` → **{resp.status}**")
            headers = {k.lower(): v for k, v in resp.headers.items()}
            if headers.get("server"):
                ctx.store.add("web", "tech", f"{host}: {headers['server']}")
                ctx.md(f"  - server: `{headers['server']}`")
            if headers.get("x-powered-by"):
                ctx.store.add("web", "tech", f"{host}: {headers['x-powered-by']}")
                ctx.md(f"  - powered-by: `{headers['x-powered-by']}`")
            for h in SECURITY_HEADERS:
                if h not in headers:
                    ctx.store.add("web", "missing_header", f"{host}: {h}")
            break

    ctx.pool(probe, dict.fromkeys(hosts), "hosts")

    for path, weight in ARTIFACTS:
        resp = ctx.http.get(f"https://{ctx.target}/{path}", retries=0)
        if not resp or resp.status != 200 or not resp.body:
            continue
        body = resp.text
        if path not in ("robots.txt", "security.txt", ".well-known/security.txt") and "<html" in body[:200].lower():
            continue
        con.ok(f"exposed /{path}")
        ctx.store.add("web", "exposed_artifact", path, "", weight)
        ctx.md(f"- **exposed** `/{path}`")
        ctx.write("artifacts.txt", f"--- /{path} ---\n{body[:1200]}")


def mod_emails(ctx: Ctx) -> None:
    ctx.section("Email harvesting (keyless)")
    con = ctx.con
    for m in GENERIC_MAILBOXES:
        ctx.store.add("emails", "email", f"{m}@{ctx.target}", "pattern")
    con.say(f"[*] {len(GENERIC_MAILBOXES)} pattern candidates")

    pages = ["", "contact", "contact-us", "about", "team", "people", "imprint", "legal", "press"]
    mail_re = re.compile(r"[a-z0-9._%+-]+@" + re.escape(ctx.target), re.I)

    def scrape(page: str) -> None:
        resp = ctx.http.get(f"https://{ctx.target}/{page}", retries=0)
        if not resp or not resp.body:
            return
        for addr in sorted({m.lower() for m in mail_re.findall(resp.text)}):
            if ctx.store.add("emails", "email", addr, f"/{page}"):
                con.ok(addr)

    ctx.pool(scrape, pages, "pages")


def mod_hunter(ctx: Ctx) -> None:
    key = ctx.keys.get("HUNTER_API_KEY")
    if not key:
        return
    ctx.section("Hunter.io email discovery")
    data = ctx.jget("https://api.hunter.io/v2/domain-search?"
                    f"domain={urllib.parse.quote(ctx.target)}&limit=100&api_key={key}")
    if not data or "data" not in data:
        ctx.con.warn("Hunter returned nothing (quota exhausted or no records)")
        return

    payload = data["data"]
    for field in ("pattern", "headcount", "organization"):
        if payload.get(field):
            ctx.con.ok(f"{field}: {payload[field]}")
            ctx.store.add("hunter", "tech", f"{field}: {payload[field]}")

    found = 0
    for item in payload.get("emails", []):
        addr = item.get("value")
        if not addr:
            continue
        meta = " ".join(filter(None, [item.get("first_name"), item.get("last_name"),
                                      item.get("position"), item.get("department")]))
        ctx.store.add("hunter", "email", addr, f"{meta} conf={item.get('confidence')}".strip())
        ctx.md(f"- `{addr}` — {meta} (confidence {item.get('confidence')})")
        ctx.con.ok(addr)
        found += 1
    if not found:
        ctx.con.warn("no addresses returned")


def mod_hibp(ctx: Ctx) -> None:
    key = ctx.keys.get("HIBP_API_KEY")
    if not key:
        return
    ctx.section("HaveIBeenPwned domain exposure")
    data = ctx.jget(f"https://haveibeenpwned.com/api/v3/breacheddomain/{ctx.target}",
                    {"hibp-api-key": key, "user-agent": "BlacksiteOSINT"})
    if not data:
        ctx.con.warn("no breach records for domain")
        return
    for alias, breaches in data.items():
        addr = alias if "@" in alias else f"{alias}@{ctx.target}"
        joined = ", ".join(breaches)
        ctx.store.add("hibp", "breach", addr, joined)
        ctx.md(f"- `{addr}` exposed in: {joined}")
    ctx.con.ok(f"{len(data)} exposed addresses")


def mod_dehashed(ctx: Ctx) -> None:
    user = ctx.keys.get("DEHASHED_EMAIL")
    secret = ctx.keys.get("DEHASHED_KEY")
    if not (user and secret):
        return
    ctx.section("Dehashed credential records")
    data = ctx.jget(f"https://api.dehashed.com/search?query={urllib.parse.quote('domain:' + ctx.target)}&size=100",
                    basic_auth(user, secret))
    if not data:
        ctx.con.warn("no Dehashed data")
        return
    entries = data.get("entries") or []
    for entry in entries:
        email = entry.get("email")
        if not email:
            continue
        meta = " / ".join(filter(None, [entry.get("database_name"),
                                        "password present" if entry.get("password") else None]))
        ctx.store.add("dehashed", "breach", email, meta)
        ctx.md(f"- `{email}` — {meta}")
    ctx.con.ok(f"{len(entries)} records")


def mod_breach(ctx: Ctx) -> None:
    ctx.section("Breach catalogue & paste intel")
    con = ctx.con
    data = ctx.jget("https://haveibeenpwned.com/api/v3/breaches")
    if isinstance(data, list):
        hits = 0
        for entry in data:
            if ctx.target in (entry.get("Domain") or "").lower():
                line = f"{entry.get('Name')} ({entry.get('BreachDate')}) — {entry.get('PwnCount', 0):,} accounts"
                con.ok(line)
                ctx.store.add("breach", "breach", entry.get("Name", ""), line)
                ctx.md(f"- {line}")
                hits += 1
        if not hits:
            con.warn("no domain-matched catalogue entries")

    resp = ctx.jget(f"https://psbdmp.ws/api/v3/search/{ctx.target}")
    if isinstance(resp, dict):
        for item in resp.get("data", []):
            pid = item.get("id")
            if pid:
                ctx.store.add("breach", "paste", f"https://pastebin.com/{pid}")
                ctx.md(f"- paste: https://pastebin.com/{pid}")

    ctx.url(f"https://haveibeenpwned.com/DomainSearch?domain={ctx.target}", "HIBP domain view")
    ctx.url(f"https://intelx.io/?s={urllib.parse.quote(ctx.target)}", "Intelligence X")


def mod_code(ctx: Ctx) -> None:
    ctx.section("Code search (keyless)")
    data = ctx.jget(f"https://searchcode.com/api/codesearch_I/?q={urllib.parse.quote(ctx.target)}&per_page=100")
    results = (data or {}).get("results", []) if isinstance(data, dict) else []
    for item in results:
        url = item.get("url")
        if url:
            ctx.store.add("code", "code_hit", url, item.get("repo", "unknown"))
            ctx.md(f"- `{item.get('repo', 'unknown')}` — {url}")
    if results:
        ctx.con.ok(f"{len(results)} code hits")

    ctx.url(f"https://grep.app/search?q={urllib.parse.quote(ctx.target)}", "grep.app")
    ctx.url("https://sourcegraph.com/search?q=" + urllib.parse.quote(f"context:global {ctx.target}")
            + "&patternType=standard", "Sourcegraph")


def mod_github_api(ctx: Ctx) -> None:
    token = ctx.keys.get("GITHUB_TOKEN")
    if not token:
        return
    ctx.section("GitHub code search (authenticated)")
    auth = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    for label, endpoint in (("repos", "repositories"), ("code", "code")):
        data = ctx.jget(f"https://api.github.com/search/{endpoint}"
                        f"?q={urllib.parse.quote(ctx.target)}&per_page=50", auth)
        if not data:
            continue
        for item in data.get("items", []):
            url = item.get("html_url")
            name = item.get("full_name") or item.get("repository", {}).get("full_name", "unknown")
            if url:
                ctx.store.add("github", "code_hit", url, name)
                ctx.md(f"- `{name}` — {url}")
        ctx.con.ok(f"{label}: {len(data.get('items', []))} hits")


def mod_social(ctx: Ctx) -> None:
    ctx.section("Social footprint")
    k = urllib.parse.quote(ctx.keyword)
    tag = urllib.parse.quote(ctx.keyword.replace(" ", ""))
    pairs = [
        (f"https://www.linkedin.com/search/results/people/?keywords={k}", "LinkedIn people"),
        (f"https://www.linkedin.com/company/{k}", "LinkedIn company"),
        (f"https://x.com/search?q={k}&f=user", "X users"),
        (f"https://x.com/search?q={k}", "X posts"),
        (f"https://www.facebook.com/search/top/?q={k}", "Facebook"),
        (f"https://www.instagram.com/explore/tags/{tag}", "Instagram tag"),
        (f"https://www.youtube.com/results?search_query={k}", "YouTube"),
        (f"https://www.reddit.com/search/?q={k}", "Reddit"),
        (f"https://news.ycombinator.com/from?site={ctx.target}", "Hacker News"),
        (f"https://www.crunchbase.com/textsearch?q={k}", "Crunchbase"),
        (f"https://www.glassdoor.com/Search/results.htm?keyword={k}", "Glassdoor"),
        (f"https://www.indeed.com/jobs?q={k}", "Indeed"),
        ("https://hunter.io/search/" + ctx.target, "Hunter.io web"),
        ("https://phonebook.cz/", "Phonebook.cz"),
    ]
    for url, label in pairs:
        ctx.url(url, label)


def mod_linkedin(ctx: Ctx) -> None:
    ctx.section("LinkedIn enumeration")
    kw = ctx.keyword
    ctx.dork("profiles", f'site:linkedin.com/in "{kw}"')
    ctx.dork("profiles + contact", f'site:linkedin.com/in "{kw}" (email OR contact)')
    ctx.dork("technical staff", f'site:linkedin.com/in "{kw}" (engineer OR developer OR admin OR SRE)')
    ctx.dork("leadership", f'site:linkedin.com/in "{kw}" (CTO OR CIO OR CISO OR "head of")')
    ctx.dork("security team", f'site:linkedin.com/in "{kw}" (security OR pentest OR SOC)')
    ctx.dork("recruiters", f'site:linkedin.com/in "{kw}" (recruiter OR "talent acquisition")')
    ctx.dork("staff by dept", f'site:linkedin.com/in "{kw}" (finance OR marketing OR "project manager")')
    ctx.dork("employee posts", f'site:linkedin.com/posts "{kw}"')
    ctx.dork("company page", f'site:linkedin.com/company "{kw}"')


def mod_dorks(ctx: Ctx) -> None:
    ctx.section("Curated dork set")
    t, k = ctx.target, ctx.keyword
    apex = ".".join(t.split(".")[1:]) if t.count(".") >= 1 else t
    pairs = [
        ("index of", f"site:{t} intitle:index.of"),
        ("parent directory", f'site:{t} intitle:"parent directory"'),
        ("PDF documents", f"site:{t} filetype:pdf"),
        ("Office documents", f"site:{t} (filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx OR filetype:ppt OR filetype:pptx)"),
        ("spreadsheets w/ data", f"site:{t} filetype:xlsx (email OR password OR budget)"),
        ("SQL dumps", f"site:{t} (filetype:sql OR filetype:db OR filetype:mdb)"),
        ("backups", f"site:{t} (filetype:bak OR filetype:old OR filetype:backup OR filetype:zip OR filetype:tar.gz)"),
        ("env files", f"site:{t} filename:.env"),
        ("git exposure", f"site:{t} inurl:.git"),
        ("config files", f"site:{t} (filetype:conf OR filetype:cnf OR filetype:ini OR filetype:yml)"),
        ("SSH keys", f"site:{t} (filename:id_rsa OR filename:id_dsa)"),
        ("phpinfo", f"site:{t} ext:php intitle:phpinfo"),
        ("SQL errors", f'site:{t} ("SQL syntax" OR "Warning: mysql")'),
        ("log files", f"site:{t} (filetype:log OR inurl:debug.log)"),
        ("admin panels", f"site:{t} inurl:(admin OR login OR dashboard)"),
        ("Jenkins / CI", f"site:{t} inurl:(jenkins OR gitlab OR teamcity)"),
        ("VPN / Citrix", f'site:{t} (inurl:vpn OR inurl:citrix OR "Remote Desktop")'),
        ("API surfaces", f"site:{t} (inurl:api OR inurl:swagger OR inurl:graphql)"),
        ("google-indexed subs", f"site:*.{apex} -site:www.{apex}"),
        ("wp-config", f"site:{t} filename:wp-config.php"),
        ("docker compose", f"site:{t} filename:docker-compose.yml"),
        ("cloud buckets", f'"{k}" (site:s3.amazonaws.com OR site:blob.core.windows.net)'),
        ("trello / notion", f'"{k}" (site:trello.com OR site:notion.site)'),
        ("docs portals", f"site:{t} (inurl:docs OR inurl:wiki OR inurl:confluence)"),
        ("public emails", f'"@{t}" email'),
        ("emails in documents", f'"@{t}" (filetype:pdf OR filetype:xlsx OR filetype:docx)'),
        ("mailto harvest", f'site:{t} "mailto:"'),
        ("pastebin mentions", f'site:pastebin.com "{t}"'),
        ("combolist hits", f'"@{t}" (password OR passwd OR combo)'),
        ("secrets in repos", f'"{t}" (api_key OR apikey OR secret) site:github.com'),
        ("env on GitHub", f'"{t}" filename:.env site:github.com'),
    ]
    if ctx.args.profile == "wild":
        pairs += [
            ("passwd / shadow", f'site:{t} (intitle:"passwd" OR filename:shadow)'),
            ("swagger json", f"site:{t} (filename:swagger.json OR filename:openapi.json)"),
            ("tokens in URLs", f"site:{t} inurl:(token OR apikey OR key=)"),
            ("staging hosts", f"site:{t} (inurl:staging OR inurl:dev OR inurl:test OR inurl:uat)"),
            ("open redirects", f"site:{t} inurl:(redirect OR return OR next)="),
            ("kubeconfig", f"site:{t} (filename:kubeconfig OR inurl:8443)"),
            ("AWS key strings", f'site:{t} ("AKIA" OR "aws_access_key_id")'),
            ("graphql consoles", f"site:{t} inurl:graphiql OR inurl:graphql/console"),
            ("leak forum posts", f'"{t}" (site:raidforums.com OR site:nulled.to OR "leaked database")'),
        ]
    for label, query in pairs:
        ctx.dork(label, query)
    ctx.con.ok(f"{len(pairs)} dorks generated")


def mod_wayback(ctx: Ctx) -> None:
    ctx.section("Archive mining")
    resp = ctx.http.get("http://web.archive.org/cdx/search/cdx?url=*." + urllib.parse.quote(ctx.target)
                        + "&fl=original&collapse=urlkey&limit=2000&output=txt", retries=1)
    if not resp or not resp.body:
        ctx.con.warn("archive unavailable")
        return
    lines = [l.strip() for l in resp.text.splitlines() if l.strip()]
    ctx.con.ok(f"{len(lines)} archived URLs")
    ctx.write("wayback.txt", "\n".join(lines))
    interesting = sorted({u for u in lines if re.search(r"\.(pdf|docx?|xlsx?|zip|sql|env|bak|json|yml|yaml|conf|log)$", u, re.I)})
    params = sorted({u for u in lines if re.search(r"(\?|admin|api|dev|stage|token|key=)", u, re.I)})[:150]
    ctx.write("wayback_interesting.txt", "\n".join(interesting))
    ctx.write("wayback_params.txt", "\n".join(params))
    ctx.md(f"- `wayback_interesting.txt`: {len(interesting)} files")
    ctx.md(f"- `wayback_params.txt`: {len(params)} parameterised URLs")


MODULES: dict[str, Module] = {
    "dns": Module(mod_dns, None, "keyless", "DNS, mail posture, AXFR, TLS SANs, WHOIS"),
    "passive": Module(mod_passive, None, "keyless", "7 keyless passive subdomain sources"),
    "virustotal": Module(mod_virustotal, "VIRUSTOTAL_API_KEY", "free", "VirusTotal passive subdomains"),
    "securitytrails": Module(mod_securitytrails, "SECURITYTRAILS_API_KEY", "free", "SecurityTrails passive DNS"),
    "brute": Module(mod_brute, None, "keyless", "Concurrent DNS brute force"),
    "web": Module(mod_web, None, "keyless", "Live hosts, headers, exposed artifacts"),
    "shodan": Module(mod_shodan, "SHODAN_API_KEY", "free", "Shodan DNS and host intel"),
    "emails": Module(mod_emails, None, "keyless", "Scraped addresses and patterns"),
    "hunter": Module(mod_hunter, "HUNTER_API_KEY", "free", "Hunter.io verified emails"),
    "hibp": Module(mod_hibp, "HIBP_API_KEY", "paid", "Per-address breach exposure"),
    "dehashed": Module(mod_dehashed, ("DEHASHED_EMAIL", "DEHASHED_KEY"), "paid", "Dehashed credential records"),
    "breach": Module(mod_breach, None, "keyless", "Breach catalogue and paste dumps"),
    "code": Module(mod_code, None, "keyless", "searchcode, grep.app, Sourcegraph"),
    "github_api": Module(mod_github_api, "GITHUB_TOKEN", "free", "Authenticated GitHub code search"),
    "social": Module(mod_social, None, "keyless", "Social platform queries"),
    "linkedin": Module(mod_linkedin, None, "keyless", "LinkedIn role dorks"),
    "dorks": Module(mod_dorks, None, "keyless", "Curated Google dork set"),
    "wayback": Module(mod_wayback, None, "keyless", "Wayback CDX archive mining"),
}

PROFILES = {
    "quick": ["dorks", "social"],
    "standard": ["dns", "passive", "brute", "web", "emails", "breach", "code", "social", "linkedin", "dorks"],
    "wild": list(MODULES),
}

OFFLINE_MODULES = ["dorks", "social", "linkedin"]


def enabled(name: str, keys: Keys) -> bool:
    mod = MODULES[name]
    if mod.key is None:
        return True
    if isinstance(mod.key, tuple):
        return all(keys.get(k) for k in mod.key)
    return bool(keys.get(mod.key))


# ---------------------------------------------------------------- reports ----
CSS = """
body{background:#0b0d10;color:#c9d1d9;font:14px/1.65 ui-monospace,SFMono-Regular,Menlo,monospace;
max-width:960px;margin:3rem auto;padding:0 1rem}
h1,h2{color:#ff3b3b;border-bottom:1px solid #21262d;padding-bottom:.3em;margin-top:2.5rem}
a{color:#4dd0e1;text-decoration:none}a:hover{text-decoration:underline}
code{background:#161b22;padding:.1em .35em;border-radius:3px;font-size:.9em}
pre{background:#0d1117;border:1px solid #21262d;padding:1rem;overflow:auto;white-space:pre-wrap}
.badge{display:inline-block;padding:.1em .5em;border-radius:3px;background:#21262d;font-size:.8em}
.crit{background:#7f1d1d;color:#fecaca}.high{background:#7c2d12;color:#fed7aa}
.med{background:#713f12;color:#fef08a}.low{background:#164e63;color:#a5f3fc}
"""


def severity(weight: int) -> tuple[str, str]:
    if weight >= 9:
        return "CRITICAL", "crit"
    if weight >= 7:
        return "HIGH", "high"
    if weight >= 4:
        return "MEDIUM", "med"
    return "LOW", "low"


def render(ctx: Ctx) -> None:
    ranked = [r for r in ctx.store.rows() if r["weight"] >= 4]
    if ranked:
        ctx.write("report.md", "\n## Ranked findings\n")
        for row in ranked[:60]:
            label, _ = severity(row["weight"])
            suffix = f" — {row['meta']}" if row["meta"] else ""
            ctx.write("report.md", f"- **{label}** `{row['kind']}` {row['value']}{suffix}")

    stats = {
        "subdomains": ctx.store.count("subdomain"),
        "live hosts": ctx.store.count("live_host"),
        "emails": ctx.store.count("email"),
        "breaches": ctx.store.count("breach"),
        "pastes": ctx.store.count("paste"),
        "code hits": ctx.store.count("code_hit"),
        "exposed artifacts": ctx.store.count("exposed_artifact"),
        "missing headers": ctx.store.count("missing_header"),
        "dorks": ctx.store.count("dork"),
        "urls queued": ctx.store.count("url"),
    }
    ctx.write("report.md", "\n## Summary\n")
    for key, val in stats.items():
        ctx.write("report.md", f"- {key}: {val}")

    md_text = (ctx.out / "report.md").read_text(encoding="utf-8")
    body = []
    for line in md_text.splitlines():
        esc = html.escape(line)
        if line.startswith("## "):
            body.append(f"<h2>{esc[3:]}</h2>")
        elif line.startswith("# "):
            body.append(f"<h1>{esc[2:]}</h1>")
        elif line.startswith("- "):
            link = re.match(r"- \[([^\]]+)\]\(([^)]+)\)$", line)
            sev = re.match(r"- \*\*(CRITICAL|HIGH|MEDIUM|LOW)\*\* `([^`]+)` (.*)", line)
            if link:
                body.append(f'<div>- <a href="{html.escape(link.group(2))}">{html.escape(link.group(1))}</a></div>')
            elif sev:
                cls = severity(WEIGHTS.get(sev.group(2), 0))[1]
                body.append(f'<div><span class="badge {cls}">{sev.group(1)}</span> '
                            f'<code>{html.escape(sev.group(2))}</code> {html.escape(sev.group(3))}</div>')
            else:
                body.append(f"<div>{esc}</div>")
        elif line.startswith(">"):
            body.append(f"<blockquote>{esc}</blockquote>")
        else:
            body.append(f"<div>{esc}</div>" if line.strip() else "<br>")

    (ctx.out / "report.html").write_text(
        f"<!doctype html><meta charset='utf-8'><title>Black Site Osint — {html.escape(ctx.target)}</title>"
        f"<style>{CSS}</style><h1>BLACK SITE OSINT — {html.escape(ctx.target)}</h1>" + "\n".join(body),
        encoding="utf-8",
    )

    payload = {
        "target": ctx.target, "keyword": ctx.keyword, "version": VERSION,
        "generated": ctx.stamp, "profile": ctx.args.profile, "stats": stats,
        "findings": [dict(r) for r in ctx.store.rows()],
    }
    (ctx.out / "data.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")


def diff_runs(current: dict, previous: Path) -> None:
    try:
        before_raw = json.loads((previous / "data.json").read_text(encoding="utf-8"))
    except Exception:
        print(f"{YEL}[!]{NC} could not read previous run")
        return
    before = {(f["kind"], f["value"]) for f in before_raw.get("findings", [])}
    after = {(f["kind"], f["value"]) for f in current.get("findings", [])}
    print(f"\n{BLU}== diff vs {previous.name} =={NC}")
    print(f"{GRN}new:{NC} {len(after - before)}   {YEL}gone:{NC} {len(before - after)}")
    for kind, value in sorted(after - before)[:60]:
        print(f"  {GRN}+{NC} [{kind}] {value}")


# ---------------------------------------------------------------- cli --------
def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="blacksite.py",
        description="Black Site Osint — passive OSINT framework. Keyless by default, deeper with keys.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Keys are collected once and stored at ~/.config/blacksite/keys.env",
    )
    p.add_argument("-t", "--target", help="target domain")
    p.add_argument("-k", "--keyword", help="company name for social/LinkedIn dorks")
    p.add_argument("-p", "--profile", default="wild", choices=sorted(PROFILES))
    p.add_argument("-m", "--modules", help="comma-separated module list")
    p.add_argument("--list-modules", action="store_true", help="show modules, tiers and key status")
    p.add_argument("--keys", action="store_true", help="show key status and re-run setup")
    p.add_argument("-w", "--wordlist", help="custom DNS brute-force wordlist")
    p.add_argument("-o", "--out", default="reports", help="report root (default: reports)")
    p.add_argument("-O", "--open", action="store_true", help="open queued URLs in browser")
    p.add_argument("-L", "--open-limit", type=int, default=15, help="max URLs to open")
    p.add_argument("--offline", action="store_true", help="dorks only, no network calls")
    p.add_argument("--diff", help="compare against a previous run directory")
    p.add_argument("--workers", type=int, default=12, help="concurrent workers (default: 12)")
    p.add_argument("--max-hosts", type=int, default=60, help="hosts to probe (default: 60)")
    p.add_argument("-d", "--delay", type=float, default=0.4, help="per-request delay (default: 0.4)")
    p.add_argument("--timeout", type=int, default=20, help="request timeout (default: 20)")
    p.add_argument("--no-wizard", action="store_true", help="skip key setup")
    p.add_argument("--no-banner", action="store_true", help="hide the ASCII banner")
    p.add_argument("-y", "--yes", action="store_true", help="non-interactive")
    p.add_argument("-q", "--quiet", action="store_true", help="minimal output")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {VERSION}")
    return p.parse_args(argv)


def normalize(target: str) -> str:
    target = re.sub(r"^https?://", "", target.strip(), flags=re.I)
    return target.split("/")[0].split(":")[0].strip().lower()


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    keys = Keys()
    con = Con(args.quiet, not args.no_color)
    con.banner(not args.no_banner)

    if args.list_modules:
        for name, mod in MODULES.items():
            state = "ready" if enabled(name, keys) else "needs " + (
                ",".join(mod.key) if isinstance(mod.key, tuple) else str(mod.key))
            print(f"  {name:<15} {mod.tier:<8} {state:<28} {mod.desc}")
        return 0

    if args.keys:
        print(f"Config: {CONFIG_FILE}")
        print(keys.status())
        keys.wizard(con, force=True)
        if not args.target:
            return 0

    if not args.no_wizard and not keys.initialized:
        keys.wizard(con)

    target = args.target
    if not target:
        try:
            target = input("Target domain: ")
        except EOFError:
            con.err("no target")
            return 1
    target = normalize(target)
    if not target or "." not in target:
        con.err("invalid target")
        return 1

    ctx = Ctx(args, keys)
    ctx.target = target
    ctx.keyword = args.keyword or target.split(".")[0]

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    ctx.out = Path(args.out) / f"{target}-{stamp}"
    ctx.out.mkdir(parents=True, exist_ok=True)
    ctx.store = Store(ctx.out / "findings.db")

    ctx.write("report.md", f"# BLACK SITE OSINT — {target}")
    ctx.write("report.md", f"- keyword: `{ctx.keyword}` · profile: `{args.profile}` · version: `{VERSION}`")
    ctx.write("report.md", f"- generated: {ctx.stamp} · keyless sources + active provider keys")
    ctx.write("report.md", "> Passive reconnaissance only. Verify every finding manually.")

    if args.offline:
        modules = OFFLINE_MODULES
    elif args.modules:
        modules = [m.strip() for m in args.modules.split(",")]
    else:
        modules = PROFILES[args.profile]

    skipped, runnable = [], []
    for name in modules:
        if name not in MODULES:
            continue
        (runnable if enabled(name, keys) else skipped).append(name)
    if skipped:
        con.warn(f"skipped (no key): {', '.join(skipped)}")
    con.say(f"[*] running {len(runnable)} modules")

    started = time.time()
    try:
        for name in runnable:
            con.head(name)
            try:
                MODULES[name].fn(ctx)
            except Exception as exc:
                con.warn(f"module {name} failed: {exc}")
    except KeyboardInterrupt:
        con.warn("interrupted — writing partial report")

    con.head("summary")
    render(ctx)

    if args.diff:
        diff_runs(json.loads((ctx.out / "data.json").read_text()), Path(args.diff))

    urls = ctx.store.values("url")
    if args.open and urls:
        for url in urls[: args.open_limit]:
            try:
                webbrowser.open_new_tab(url)
                time.sleep(0.25)
            except Exception:
                pass

    con.say(f"\n{con._c(GRN, '[✓]')} done in {time.time() - started:.1f}s → {ctx.out}")
    con.say("    report.md · report.html · data.json · findings.db · artifacts")
    ctx.store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
