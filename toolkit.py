#!/usr/bin/env python3
"""
security-toolkit
One CLI, five recon tools as subcommands:
  subdomains  - crt.sh + DNS brute force with wildcard detection
  scan        - async TCP port scanner with banners, stealth/aggressive modes
  headers     - HTTP security header + cookie audit with A-F grade
  cve         - banner-to-CVE lookup via the NVD API
  pipeline    - chains all four into one Markdown report

Uses only the Python standard library.
For education and authorized security testing only.
"""

import argparse
import asyncio
import json
import platform
import random
import re
import socket
import ssl
import string
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urlparse

# ===========================================================================
# Shared constants
# ===========================================================================

SUB_WORDS = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "admin", "portal",
    "api", "dev", "test", "staging", "stage", "beta", "demo", "app", "apps",
    "blog", "shop", "store", "cdn", "static", "assets", "img", "images",
    "media", "vpn", "remote", "ns1", "ns2", "dns", "mx", "git", "gitlab",
    "jenkins", "ci", "jira", "wiki", "docs", "support", "help", "status",
    "dashboard", "login", "auth", "sso", "secure", "intranet", "internal",
    "db", "sql", "mysql", "backup", "old", "new", "m", "mobile", "web",
    "cloud", "monitor", "grafana", "kibana", "search", "files", "download",
]

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 2049, 3000, 3306, 3389, 5000, 5432, 5900, 5985,
    6379, 8000, 8080, 8081, 8443, 8888, 9000, 9200, 27017,
]
HTTP_PORTS = {80, 3000, 5000, 8000, 8080, 8081, 8888, 9000}
SENSITIVE_PORTS = {21, 23, 3306, 3389, 5432, 445}
SENSITIVE_PORTS = {21, 23, 3306, 3389, 5432, 445}
TLS_PORTS = {443, 8443}
FALLBACK_SERVICES = {
    3000: "http-alt", 3389: "rdp", 5000: "http-alt", 5985: "winrm",
    6379: "redis", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9200: "elasticsearch", 27017: "mongodb",
}
BANNER_OS_HINTS = [
    ("ubuntu", "Ubuntu Linux"), ("debian", "Debian Linux"),
    ("centos", "CentOS Linux"), ("red hat", "Red Hat Linux"),
    ("fedora", "Fedora Linux"), ("freebsd", "FreeBSD"),
    ("microsoft-iis", "Windows Server (IIS)"), ("win32", "Windows"),
    ("win64", "Windows"), ("windows", "Windows"), ("darwin", "macOS"),
]
BANNER_WAIT = 3.0
PASSIVE_WAIT = 1.5
PROFILES = {
    "normal": (200, 1.5, None),
    "stealth": (10, 3.0, (0.05, 0.6)),
    "aggressive": (500, 2.0, None),
}

HEADER_CHECKS = {
    "strict-transport-security": {
        "points": 15,
        "advice": "Forces HTTPS. Add: Strict-Transport-Security: "
                  "max-age=31536000; includeSubDomains",
        "weak_if": lambda v: "max-age=0" in v.lower(),
        "weak_advice": "max-age=0 disables HSTS.",
    },
    "content-security-policy": {
        "points": 20,
        "advice": "Main defense against XSS. Add a Content-Security-Policy header.",
        "weak_if": lambda v: "unsafe-inline" in v.lower()
                             or "unsafe-eval" in v.lower() or "*" in v,
        "weak_advice": "Policy allows 'unsafe-inline'/'unsafe-eval'/wildcard.",
    },
    "x-frame-options": {
        "points": 10,
        "advice": "Prevents clickjacking. Add: X-Frame-Options: DENY",
        "weak_if": lambda v: v.lower() not in ("deny", "sameorigin"),
        "weak_advice": "Value should be DENY or SAMEORIGIN.",
    },
    "x-content-type-options": {
        "points": 10,
        "advice": "Add: X-Content-Type-Options: nosniff",
        "weak_if": lambda v: v.lower() != "nosniff",
        "weak_advice": "Value should be exactly 'nosniff'.",
    },
    "referrer-policy": {
        "points": 10,
        "advice": "Controls URL leakage via Referer. Add a Referrer-Policy header.",
        "weak_if": lambda v: v.lower() == "unsafe-url",
        "weak_advice": "'unsafe-url' leaks the full URL to every linked site.",
    },
    "permissions-policy": {
        "points": 10,
        "advice": "Restricts camera/mic/geolocation. Add a Permissions-Policy header.",
        "weak_if": lambda v: False,
        "weak_advice": "",
    },
    "cross-origin-opener-policy": {
        "points": 5,
        "advice": "Add: Cross-Origin-Opener-Policy: same-origin",
        "weak_if": lambda v: v.lower() == "unsafe-none",
        "weak_advice": "'unsafe-none' disables the protection.",
    },
}
COOKIE_POINTS = 20
SERVER_HEADER_POINTS = 10
MAX_SCORE = sum(c["points"] for c in HEADER_CHECKS.values()) \
    + COOKIE_POINTS + SERVER_HEADER_POINTS

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
BANNER_PATTERN = re.compile(r"([A-Za-z][A-Za-z0-9.-]*)[/_ ]v?(\d[\d.]*)")
STRIP_PREFIXES = [re.compile(r"^SSH-\d\.\d-", re.I)]
SKIP_WORDS = {"http", "https", "ssh", "ssh-2.0", "hostname", "ubuntu"}


# ===========================================================================
# subdomains
# ===========================================================================

def crtsh_subdomains(domain, timeout=60, retries=3):
    query = urllib.parse.quote("%." + domain)
    url = f"https://crt.sh/?q={query}&output=json"
    request = urllib.request.Request(url, headers={"User-Agent": "security-toolkit/1.0"})
    data = None
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
            break
        except Exception as exc:
            print(f"[!] crt.sh attempt {attempt}/{retries} failed: {exc}", file=sys.stderr)
            if attempt < retries:
                time.sleep(3)
    if data is None:
        return None
    found = set()
    for entry in data:
        for name in entry.get("name_value", "").splitlines():
            name = name.strip().lower().lstrip("*.")
            if name == domain or name.endswith("." + domain):
                found.add(name)
    return found


def resolve_host(host):
    try:
        infos = socket.getaddrinfo(host, None)
        return host, sorted({info[4][0] for info in infos})
    except (socket.gaierror, UnicodeError):
        return host, []


def load_words(path):
    if not path:
        return SUB_WORDS
    with open(path, "r", encoding="utf-8", errors="ignore") as handle:
        return [line.strip() for line in handle if line.strip()]


def detect_wildcard(domain):
    label = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
    _, ips = resolve_host(f"{label}.{domain}")
    return set(ips)


def cmd_subdomains(args):
    domain = args.domain.strip().lower()
    crt_hosts, brute_hosts = set(), set()

    if not args.no_crt:
        print(f"[*] Querying crt.sh for {domain} ...")
        result = crtsh_subdomains(domain)
        if result is None:
            print("[!] crt.sh unavailable, continuing with DNS brute force only")
        else:
            crt_hosts = result
            print(f"[+] crt.sh returned {len(crt_hosts)} names")

    wildcard_ips = set()
    if not args.no_brute:
        wildcard_ips = detect_wildcard(domain)
        if wildcard_ips:
            print(f"[!] Wildcard DNS detected ({', '.join(sorted(wildcard_ips))}); "
                  "brute-force hits on those IPs will be filtered")
        words = load_words(args.wordlist)
        print(f"[*] Brute-forcing {len(words)} words ...")
        brute_hosts = {f"{w}.{domain}" for w in words}

    candidates = crt_hosts | brute_hosts
    if not candidates:
        print("[!] Nothing to resolve.")
        return

    print(f"[*] Resolving {len(candidates)} candidates with {args.threads} threads ...")
    results = {}
    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = [pool.submit(resolve_host, h) for h in sorted(candidates)]
        for future in as_completed(futures):
            host, ips = future.result()
            if not ips:
                continue
            if host not in crt_hosts and wildcard_ips and set(ips) <= wildcard_ips:
                continue
            results[host] = ips
            print(f"[+] {host:<40} {', '.join(ips)}")

    print(f"\n[*] Done. {len(results)} live subdomains found.")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            for host in sorted(results):
                handle.write(f"{host},{' '.join(results[host])}\n")
        print(f"[*] Results saved to {args.output}")


# ===========================================================================
# scan
# ===========================================================================

def clean_target(raw):
    raw = raw.strip()
    if "://" in raw:
        raw = urlparse(raw).netloc or raw
    raw = raw.split("/")[0]
    if raw.count(":") == 1:
        raw = raw.split(":")[0]
    return raw.lower()


def resolve_target(host):
    try:
        return socket.gethostbyname(host), None
    except (socket.gaierror, UnicodeError):
        pass
    labels = host.split(".")
    for i in range(1, len(labels) - 1):
        parent = ".".join(labels[i:])
        try:
            socket.gethostbyname(parent)
            return None, parent
        except (socket.gaierror, UnicodeError):
            continue
    return None, None


def parse_ports(spec):
    spec = spec.strip().lower()
    if spec == "top":
        return list(TOP_PORTS)
    if spec == "all":
        return list(range(1, 65536))
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"ports out of range: {sorted(bad)[:5]}")
    return sorted(ports)


def service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return FALLBACK_SERVICES.get(port, "unknown")


def summarize_banner(data):
    text = data.decode("utf-8", "ignore").replace("\r", "")
    lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
    return lines[0][:80] if lines else ""


def summarize_http(data, aggressive):
    text = data.decode("utf-8", "ignore").replace("\r", "")
    head, _, body = text.partition("\n\n")
    lines = [ln.strip() for ln in head.split("\n") if ln.strip()]
    if not lines:
        return ""
    parts = [lines[0]]
    server = next((ln for ln in lines if ln.lower().startswith("server:")), "")
    if server:
        parts.append(server)
    if aggressive:
        match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if match:
            parts.append("Title: " + " ".join(match.group(1).split())[:60])
    return " | ".join(parts)


async def read_scan_banner(reader, writer, host, is_http, aggressive):
    try:
        if is_http:
            method = "GET" if aggressive else "HEAD"
            request = (f"{method} / HTTP/1.0\r\nHost: {host}\r\n"
                      "User-Agent: security-toolkit/1.0\r\nConnection: close\r\n\r\n")
            writer.write(request.encode())
            await writer.drain()
            size = 4096 if aggressive else 1024
            data = await asyncio.wait_for(reader.read(size), BANNER_WAIT)
            return summarize_http(data, aggressive)
        wait = PASSIVE_WAIT if aggressive else BANNER_WAIT
        data = b""
        try:
            data = await asyncio.wait_for(reader.read(1024), wait)
        except asyncio.TimeoutError:
            data = b""
        if not data and aggressive:
            writer.write(b"\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(1024), BANNER_WAIT)
        return summarize_banner(data)
    except Exception:
        return ""


async def close_writer(writer):
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass


async def open_with_retry(ip, port, timeout, retries):
    for _ in range(retries + 1):
        try:
            return await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        except asyncio.TimeoutError:
            continue
        except OSError:
            return None
    return None


async def scan_tls_port(ip, host, port, timeout, retries, grab, aggressive):
    conn = await open_with_retry(ip, port, timeout, retries)
    if conn is None:
        return None
    await close_writer(conn[1])
    if not grab:
        return port, ""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host),
            max(timeout, BANNER_WAIT),
        )
    except Exception:
        return port, ""
    banner = await read_scan_banner(reader, writer, host, True, aggressive)
    if aggressive:
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj:
            banner = f"[{ssl_obj.version()}] {banner}".strip()
    await close_writer(writer)
    return port, banner


async def scan_port(ip, host, port, timeout, retries, grab, aggressive, jitter, sem):
    async with sem:
        if jitter:
            await asyncio.sleep(random.uniform(*jitter))
        if port in TLS_PORTS:
            return await scan_tls_port(ip, host, port, timeout, retries, grab, aggressive)
        conn = await open_with_retry(ip, port, timeout, retries)
        if conn is None:
            return None
        reader, writer = conn
        banner = ""
        if grab:
            banner = await read_scan_banner(reader, writer, host, port in HTTP_PORTS, aggressive)
        await close_writer(writer)
        return port, banner


async def run_scan(ip, host, ports, timeout, retries, concurrency, grab, aggressive, jitter):
    sem = asyncio.Semaphore(concurrency)
    tasks = [
        asyncio.create_task(scan_port(ip, host, p, timeout, retries, grab, aggressive, jitter, sem))
        for p in ports
    ]
    results = []
    for finished in asyncio.as_completed(tasks):
        result = await finished
        if result:
            port, banner = result
            results.append(result)
            line = f"[+] {port:<6} open  {service_name(port):<14}"
            if banner:
                line += f" {banner}"
            print(line)
    return sorted(results)


def ping_ttl(ip):
    if platform.system().lower() == "windows":
        cmd = ["ping", "-n", "1", "-w", "1500", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "2", ip]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=6).stdout
    except Exception:
        return None
    match = re.search(r"ttl[=:]\s*(\d+)", out, re.I)
    return int(match.group(1)) if match else None


def guess_os(ttl, banners):
    ttl_guess = None
    if ttl is not None:
        if ttl <= 64:
            ttl_guess = f"Linux/Unix/macOS (TTL {ttl}, initial 64)"
        elif ttl <= 128:
            ttl_guess = f"Windows (TTL {ttl}, initial 128)"
        else:
            ttl_guess = f"Network device/Solaris (TTL {ttl}, initial 255)"
    text = " ".join(banners).lower()
    hints = [label for key, label in BANNER_OS_HINTS if key in text]
    return ttl_guess, hints


def cmd_scan(args):
    mode_name = "stealth" if args.stealth else "aggressive" if args.aggressive else "normal"
    def_conc, def_timeout, jitter = PROFILES[mode_name]
    concurrency = args.concurrency or def_conc
    timeout = args.timeout or def_timeout
    retries = max(0, args.retries)
    host = clean_target(args.target)

    try:
        if args.ports is None:
            ports = sorted(set(range(1, 1025)) | set(TOP_PORTS)) if mode_name == "aggressive" \
                else parse_ports("top")
        else:
            ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"[!] Bad port list: {exc}", file=sys.stderr)
        sys.exit(1)

    if mode_name == "stealth":
        random.shuffle(ports)

    ip, parent = resolve_target(host)
    if ip is None:
        print(f"[!] '{host}' doesn't exist in DNS, so there is no IP address to scan.",
              file=sys.stderr)
        if parent:
            print(f"    Its parent domain '{parent}' does exist. Check for typos, "
                  "or find real subdomains with the 'subdomains' command.", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Target: {host} ({ip})")
    print(f"[*] Mode: {mode_name} | {len(ports)} ports | concurrency {concurrency} | "
          f"timeout {timeout}s | retries {retries}")

    start = time.time()
    try:
        results = asyncio.run(run_scan(ip, host, ports, timeout, retries, concurrency,
                                       not args.no_banner, mode_name == "aggressive", jitter))
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted.")
        return
    elapsed = time.time() - start
    count = len(results)
    print(f"\n[*] Done in {elapsed:.1f}s. {count} open port{'s' if count != 1 else ''} found.")

    if args.os or mode_name == "aggressive":
        ttl = ping_ttl(ip)
        ttl_guess, hints = guess_os(ttl, [b for _, b in results])
        print("[*] OS guess (best effort, not proof):")
        print(f"    From ping TTL : {ttl_guess or 'no ping reply (ICMP blocked?)'}")
        print(f"    From banners  : {', '.join(hints) if hints else 'no hints'}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            for port, banner in results:
                handle.write(f"{host},{ip},{port},{service_name(port)},"
                             f"{banner.replace(',', ';')}\n")
        print(f"[*] Results saved to {args.output}")


# ===========================================================================
# headers
# ===========================================================================

def normalize_url(target):
    if not re.match(r"^https?://", target, re.I):
        target = "https://" + target
    return target


def fetch_headers(url, timeout, insecure):
    ctx = None
    if url.lower().startswith("https://") and insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    request = urllib.request.Request(url, headers={"User-Agent": "security-toolkit/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=ctx) as response:
            return response.geturl(), response.headers
    except urllib.error.HTTPError as exc:
        return exc.geturl() or url, exc.headers
    except urllib.error.URLError as exc:
        raise ConnectionError(str(getattr(exc, "reason", exc))) from exc
    except socket.timeout as exc:
        raise ConnectionError("connection timed out") from exc


def audit_cookies(set_cookie_headers):
    if not set_cookie_headers:
        return COOKIE_POINTS, ["No cookies were set (nothing to check)."]
    findings = []
    total_checks = len(set_cookie_headers) * 3
    passed = 0
    for cookie in set_cookie_headers:
        name = cookie.split("=", 1)[0].strip()
        lower = cookie.lower()
        if "secure" in lower:
            passed += 1
        else:
            findings.append(f"Cookie '{name}' is missing Secure.")
        if "httponly" in lower:
            passed += 1
        else:
            findings.append(f"Cookie '{name}' is missing HttpOnly.")
        if "samesite" in lower:
            passed += 1
        else:
            findings.append(f"Cookie '{name}' is missing SameSite.")
    earned = round(COOKIE_POINTS * passed / total_checks)
    if not findings:
        findings = [f"All {len(set_cookie_headers)} cookie(s) set correctly."]
    return earned, findings


def audit_server_header(headers):
    server = headers.get("Server", "")
    x_powered_by = headers.get("X-Powered-By", "")
    if not server and not x_powered_by:
        return SERVER_HEADER_POINTS, ["No Server or X-Powered-By header leaking details."]
    leaked = [p for p in (f"Server: {server}" if server else "",
                         f"X-Powered-By: {x_powered_by}" if x_powered_by else "") if p]
    return 0, [f"Leaks software/version info: {', '.join(leaked)}."]


def grade(score, max_score):
    pct = 100 * score / max_score
    if pct >= 90:
        return "A"
    if pct >= 75:
        return "B"
    if pct >= 60:
        return "C"
    if pct >= 40:
        return "D"
    return "F"


def cmd_headers(args):
    url = normalize_url(args.target)
    try:
        final_url, headers = fetch_headers(url, args.timeout, args.insecure)
    except ConnectionError as exc:
        print(f"[!] Could not connect to {url}: {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Target: {url}")
    if final_url != url:
        print(f"[*] Redirected to: {final_url}")
    print()

    score = 0
    header_items = {k.lower(): v for k, v in headers.items()}
    print("Security headers:")
    for name, rule in HEADER_CHECKS.items():
        value = header_items.get(name)
        if value is None:
            print(f"  [ ] {name:<28} MISSING  -- {rule['advice']}")
            continue
        if rule["weak_if"](value):
            earned = rule["points"] // 2
            print(f"  [~] {name:<28} WEAK     -- {rule['weak_advice']}")
        else:
            earned = rule["points"]
            print(f"  [x] {name:<28} OK       ({value[:70]})")
        score += earned

    print("\nCookies:")
    set_cookie = headers.get_all("Set-Cookie") if hasattr(headers, "get_all") else None
    if set_cookie is None:
        raw = header_items.get("set-cookie")
        set_cookie = [raw] if raw else []
    cookie_score, cookie_findings = audit_cookies(set_cookie)
    for f in cookie_findings:
        print(f"  - {f}")
    score += cookie_score

    print("\nInformation disclosure:")
    server_score, server_findings = audit_server_header(header_items)
    for f in server_findings:
        print(f"  - {f}")
    score += server_score

    letter = grade(score, MAX_SCORE)
    print(f"\n[*] Score: {score}/{MAX_SCORE} ({100 * score / MAX_SCORE:.0f}%) -> Grade {letter}")


# ===========================================================================
# cve
# ===========================================================================

def strip_known_prefixes(banner):
    for pattern in STRIP_PREFIXES:
        banner = pattern.sub("", banner)
    return banner


def extract_candidates(banner):
    banner = strip_known_prefixes(banner)
    candidates, seen = [], set()
    for match in BANNER_PATTERN.finditer(banner):
        name, version = match.group(1), match.group(2)
        key = (name.lower(), version)
        if name.lower() in SKIP_WORDS or key in seen:
            continue
        seen.add(key)
        candidates.append((name, version))
    return candidates


def query_nvd(keyword, timeout, api_key=None, results_per_page=10):
    params = {"keywordSearch": keyword, "resultsPerPage": str(results_per_page)}
    url = f"{NVD_URL}?{urllib.parse.urlencode(params)}"
    headers = {"User-Agent": "security-toolkit/1.0"}
    if api_key:
        headers["apiKey"] = api_key
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            print("[!] NVD rate limit hit, waiting 10s and retrying ...", file=sys.stderr)
            time.sleep(10)
            try:
                with urllib.request.urlopen(request, timeout=timeout) as response:
                    return json.loads(response.read().decode("utf-8"))
            except Exception as exc2:
                print(f"[!] NVD lookup failed: {exc2}", file=sys.stderr)
                return None
        print(f"[!] NVD lookup failed: HTTP {exc.code}", file=sys.stderr)
        return None
    except Exception as exc:
        print(f"[!] NVD lookup failed: {exc}", file=sys.stderr)
        return None


def best_cvss(metrics):
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0]["cvssData"]
            return data.get("baseScore"), data.get("baseSeverity") or entries[0].get("baseSeverity")
    return None, None


def print_cve_results(label, data, limit):
    if data is None:
        return 0
    vulns = data.get("vulnerabilities", [])
    total = data.get("totalResults", len(vulns))
    print(f"\n[*] '{label}': {total} result(s) in NVD" +
          (f", showing {min(limit, len(vulns))}" if vulns else ""))
    for item in vulns[:limit]:
        cve = item["cve"]
        cve_id = cve["id"]
        desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
        desc = " ".join(desc.split())
        if len(desc) > 160:
            desc = desc[:157] + "..."
        score, severity = best_cvss(cve.get("metrics", {}))
        score_str = f"{score} {severity}" if score is not None else "no CVSS score"
        print(f"  [{cve_id}] {score_str}")
        print(f"    {desc}")
        print(f"    https://nvd.nist.gov/vuln/detail/{cve_id}")
    return total


def search_with_fallback(name, version, timeout, api_key, limit):
    full_keyword = f"{name} {version}"
    data = query_nvd(full_keyword, timeout, api_key)
    total = print_cve_results(full_keyword, data, limit)
    parts = version.split(".")
    short_version = ".".join(parts[:2])
    if total == 0 and short_version != version and len(parts) > 2:
        print(f"    No exact match for '{version}'. Retrying with '{short_version}' ...")
        time.sleep(1)
        data = query_nvd(f"{name} {short_version}", timeout, api_key)
        print_cve_results(f"{name} {short_version}", data, limit)


def cmd_cve(args):
    if args.product:
        search_with_fallback(args.product, args.version or "", args.timeout,
                            args.api_key, args.limit)
        return
    if not args.query:
        print("[!] Provide a banner/keyword, or use --product (and --version)",
              file=sys.stderr)
        sys.exit(1)
    candidates = extract_candidates(args.query)
    if not candidates:
        print(f"[*] No product/version pattern found in '{args.query}'; "
              "searching it as a plain keyword.")
        print_cve_results(args.query, query_nvd(args.query, args.timeout, args.api_key),
                          args.limit)
        return
    print(f"[*] Found {len(candidates)} candidate product/version pair(s):")
    for name, version in candidates:
        print(f"    - {name} {version}")
    for name, version in candidates:
        search_with_fallback(name, version, args.timeout, args.api_key, args.limit)
        time.sleep(1)


# ===========================================================================
# pipeline
# ===========================================================================

async def read_pipeline_banner(reader, writer, host, is_http):
    try:
        if is_http:
            request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            writer.write(request.encode())
            await writer.drain()
        data = await asyncio.wait_for(reader.read(1024), 3.0)
        text = data.decode("utf-8", "ignore").replace("\r", "")
        lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
        if not lines:
            return ""
        if is_http:
            server = next((ln for ln in lines if ln.lower().startswith("server:")), "")
            return f"{lines[0]} | {server}" if server else lines[0]
        return lines[0][:80]
    except Exception:
        return ""


async def pipeline_scan_one_port(ip, host, port, timeout, sem):
    async with sem:
        use_tls = port in TLS_PORTS
        try:
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host), timeout)
            else:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        except Exception:
            return None
        banner = await read_pipeline_banner(reader, writer, host, use_tls or port in HTTP_PORTS)
        await close_writer(writer)
        return port, banner


async def pipeline_scan_host(host, ip, concurrency=100, timeout=1.5):
    sem = asyncio.Semaphore(concurrency)
    ports = TOP_PORTS[:15]
    tasks = [pipeline_scan_one_port(ip, host, p, timeout, sem) for p in ports]
    return sorted(r for r in await asyncio.gather(*tasks) if r)


def pipeline_enumerate(domain, threads=50):
    print(f"[*] Step 1/4: enumerating subdomains of {domain} ...")

    # Resolve the root domain on its own first, so it never depends on
    # crt.sh or the brute-force pool succeeding.
    root_host, root_ips = resolve_host(domain)
    live = {}
    if root_ips:
        live[root_host] = root_ips
        print(f"[*]   root domain resolves: {domain} -> {', '.join(root_ips)}")
    else:
        print(f"[*]   root domain '{domain}' does not resolve; it may still "
              f"have live subdomains below")

    candidates = crtsh_subdomains(domain) or set()
    candidates |= {f"{w}.{domain}" for w in SUB_WORDS}
    candidates.discard(domain)

    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(resolve_host, h) for h in sorted(candidates)]
        for future in as_completed(futures):
            host, ips = future.result()
            if ips:
                live[host] = ips

    print(f"[*]   found {len(live)} live host(s) total")
    return live


def pipeline_scan_all(live_hosts, host_parallelism=5):
    print(f"[*] Step 2/4: port-scanning {len(live_hosts)} host(s) "
          f"({host_parallelism} hosts at a time) ...")

    hosts = list(live_hosts.items())
    total = len(hosts)
    done = 0
    results = {}

    async def run_all():
        nonlocal done
        host_sem = asyncio.Semaphore(host_parallelism)

        async def bounded(host, ips):
            nonlocal done
            host_results = await pipeline_scan_host(host, ips[0])
            done += 1
            tag = f"{len(host_results)} open port(s)" if host_results else "no open ports"
            print(f"    [{done}/{total}] {host}: {tag}")
            return host, host_results

        tasks = [bounded(host, ips) for host, ips in hosts]
        for finished in asyncio.as_completed(tasks):
            host, host_results = await finished
            results[host] = host_results

    asyncio.run(run_all())
    print(f"[*]   found {sum(len(v) for v in results.values())} open port(s) total")
    return results


def pipeline_audit_headers(port_results):
    print("[*] Step 3/4: auditing security headers on web ports ...")
    audits = {}
    for host, ports in port_results.items():
        for port, _ in ports:
            if port not in (HTTP_PORTS | TLS_PORTS):
                continue
            scheme = "https" if port in TLS_PORTS else "http"
            url = f"{scheme}://{host}" + (f":{port}" if port not in (80, 443) else "")
            try:
                _, headers = fetch_headers(url, 10, True)
                present = {k.lower() for k in headers.keys()}
                missing = [h for h in HEADER_CHECKS if h not in present]
                audits[url] = (missing, None)
                print(f"      {url}: {len(missing)}/{len(HEADER_CHECKS)} key headers missing")
            except Exception as exc:
                audits[url] = (None, str(exc))
                print(f"      {url}: could not connect ({exc})")
    print(f"[*]   audited {len(audits)} web endpoint(s)")
    return audits


def pipeline_lookup_cves(port_results):
    print("[*] Step 4/4: checking banners against NVD ...")
    findings = {}
    checked = 0
    for host, ports in port_results.items():
        for port, banner in ports:
            if not banner:
                continue
            checked += 1
            matches = []
            for name, version in extract_candidates(banner):
                keyword = f"{name} {version}"
                data = query_nvd(keyword, 15)
                total = (data or {}).get("totalResults", 0)
                if not total:
                    parts = version.split(".")
                    if len(parts) > 2:
                        time.sleep(1)
                        keyword = f"{name} {'.'.join(parts[:2])}"
                        data = query_nvd(keyword, 15)
                        total = (data or {}).get("totalResults", 0)
                if total:
                    ids = [v["cve"]["id"] for v in data.get("vulnerabilities", [])[:3]]
                    matches.append((keyword, total, ids))
                time.sleep(1)
            if matches:
                findings[f"{host}:{port}"] = matches
    print(f"[*]   checked {checked} banner(s), {len(findings)} with possible CVE matches")
    return findings


def pipeline_score_host(host, ports, header_audits, cve_findings):
    """Return (level, reasons) where level is High/Medium/Low/Info."""
    reasons = []
    score = 0

    for port, _ in ports:
        if port in SENSITIVE_PORTS:
            score += 2
            reasons.append(f"sensitive service exposed on port {port}")

    for port, _ in ports:
        key = f"{host}:{port}"
        if key in cve_findings:
            score += 3
            reasons.append(f"possible CVE match on port {port}")

    for port, _ in ports:
        scheme = "https" if port in TLS_PORTS else "http"
        url = f"{scheme}://{host}" + (f":{port}" if port not in (80, 443) else "")
        entry = header_audits.get(url)
        if entry and entry[0]:
            score += 1
            reasons.append(f"{len(entry[0])} missing security header(s) on {url}")

    if score >= 5:
        level = "High"
    elif score >= 3:
        level = "Medium"
    elif score >= 1:
        level = "Low"
    else:
        level = "Info"
    return level, reasons
def pipeline_build_report(domain, live_hosts, port_results, header_audits, cve_findings):
    total_ports = sum(len(p) for p in port_results.values())
    total_cves = sum(len(v) for v in cve_findings.values())
    scored = {h: pipeline_score_host(h, port_results.get(h, []), header_audits, cve_findings)
             for h in live_hosts}
    high = sum(1 for lvl, _ in scored.values() if lvl == "High")
    medium = sum(1 for lvl, _ in scored.values() if lvl == "Medium")

    lines = [f"# Recon report: {domain}",
            f"\nGenerated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n",
            "> For education and authorized testing only.\n"]

    lines.append("## Executive summary\n")
    lines.append("| Metric | Count |")
    lines.append("|--------|-------|")
    lines.append(f"| Live hosts | {len(live_hosts)} |")
    lines.append(f"| Open ports | {total_ports} |")
    lines.append(f"| Web endpoints audited | {len(header_audits)} |")
    lines.append(f"| Possible CVE matches | {total_cves} |")
    lines.append(f"| Hosts rated High | {high} |")
    lines.append(f"| Hosts rated Medium | {medium} |")

    lines.append("\n## 1. Subdomains\n")
    lines.append(f"{len(live_hosts)} live host(s) found.\n")
    lines.append("| Host | IP(s) | Severity |")
    lines.append("|------|-------|----------|")
    for host, ips in sorted(live_hosts.items()):
        level, _ = scored.get(host, ("Info", []))
        lines.append(f"| `{host}` | {', '.join(ips)} | {level} |")

    lines.append("\n## 2. Open ports\n")
    any_ports = False
    for host, ports in sorted(port_results.items()):
        if not ports:
            continue
        any_ports = True
        level, reasons = scored.get(host, ("Info", []))
        lines.append(f"\n**{host}** - Severity: **{level}**")
        if reasons:
            lines.append("  - " + "; ".join(reasons))
        lines.append("")
        lines.append("| Port | Banner |")
        lines.append("|------|--------|")
        for port, banner in ports:
            lines.append(f"| {port}/tcp | {banner or '(no banner)'} |")
    if not any_ports:
        lines.append("No open ports found.")

    lines.append("\n## 3. Security headers\n")
    if header_audits:
        lines.append("| Endpoint | Status |")
        lines.append("|----------|--------|")
        for url, (missing, error) in sorted(header_audits.items()):
            if error:
                status = f"could not connect ({error})"
            elif missing:
                status = f"missing {', '.join(missing)}"
            else:
                status = "all key headers present"
            lines.append(f"| `{url}` | {status} |")
    else:
        lines.append("No web ports found to audit.")

    lines.append("\n## 4. Possible CVEs (unverified leads)\n")
    if cve_findings:
        for target, results in sorted(cve_findings.items()):
            lines.append(f"\n**{target}**")
            for keyword, total, ids in results:
                lines.append(f"- `{keyword}`: {total} result(s) ({', '.join(ids) or 'see NVD'})")
    else:
        lines.append("No matches found.")

    lines.append("\n---\n*Generated by security-toolkit. "
                 "Severity ratings are a rough heuristic, not a certified "
                 "risk assessment. CVE matches are leads to verify manually.*")
    return "\n".join(lines)


def cmd_pipeline(args):
    domain = clean_target(args.domain)
    start = time.time()
    live_hosts = pipeline_enumerate(domain)
    if not live_hosts:
        print(f"[!] '{domain}' has no DNS record at all (root domain and "
              "every guessed subdomain failed to resolve). Check the "
              "spelling or your internet connection.", file=sys.stderr)
        sys.exit(1)
    hosts_to_scan = dict(list(live_hosts.items())[: args.max_hosts])
    if len(live_hosts) > args.max_hosts:
        print(f"[*] Limiting port scan to {args.max_hosts} of {len(live_hosts)} hosts")
    port_results = pipeline_scan_all(hosts_to_scan, host_parallelism=args.host_parallelism)
    header_audits = pipeline_audit_headers(port_results)
    cve_findings = {} if args.skip_cve else pipeline_lookup_cves(port_results)
    report = pipeline_build_report(domain, live_hosts, port_results, header_audits, cve_findings)
    with open(args.output, "w", encoding="utf-8") as handle:
        handle.write(report)
    print(f"[*] Done in {time.time() - start:.1f}s. Report saved to {args.output}")


# ===========================================================================
# CLI
# ===========================================================================

def main():
    parser = argparse.ArgumentParser(
        prog="toolkit",
        description="security-toolkit: subdomains, scan, headers, cve and pipeline "
                   "in one CLI. For education and authorized testing only.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p1 = sub.add_parser("subdomains", help="Find subdomains (crt.sh + DNS brute force)")
    p1.add_argument("domain")
    p1.add_argument("-w", "--wordlist")
    p1.add_argument("-t", "--threads", type=int, default=50)
    p1.add_argument("-o", "--output")
    p1.add_argument("--no-crt", action="store_true")
    p1.add_argument("--no-brute", action="store_true")
    p1.set_defaults(func=cmd_subdomains)

    p2 = sub.add_parser("scan", help="Async TCP port scan with banners")
    p2.add_argument("target")
    p2.add_argument("-p", "--ports", default=None)
    mode = p2.add_mutually_exclusive_group()
    mode.add_argument("-S", "--stealth", action="store_true")
    mode.add_argument("-A", "--aggressive", action="store_true")
    p2.add_argument("--os", action="store_true")
    p2.add_argument("-c", "--concurrency", type=int, default=None)
    p2.add_argument("--timeout", type=float, default=None)
    p2.add_argument("--retries", type=int, default=1)
    p2.add_argument("--no-banner", action="store_true")
    p2.add_argument("-o", "--output")
    p2.set_defaults(func=cmd_scan)

    p3 = sub.add_parser("headers", help="Audit HTTP security headers and cookies")
    p3.add_argument("target")
    p3.add_argument("--timeout", type=float, default=10.0)
    p3.add_argument("--insecure", action="store_true")
    p3.set_defaults(func=cmd_headers)

    p4 = sub.add_parser("cve", help="Look up CVEs for a banner/product via NVD")
    p4.add_argument("query", nargs="?")
    p4.add_argument("--product")
    p4.add_argument("--version")
    p4.add_argument("--limit", type=int, default=5)
    p4.add_argument("--timeout", type=float, default=15.0)
    p4.add_argument("--api-key")
    p4.set_defaults(func=cmd_cve)

    p5 = sub.add_parser("pipeline", help="Chain all four steps into one report")
    p5.add_argument("domain")
    p5.add_argument("-o", "--output", default="recon-report.md")
    p5.add_argument("--max-hosts", type=int, default=15)
    p5.add_argument("--host-parallelism", type=int, default=5)
    p5.add_argument("--skip-cve", action="store_true")
    p5.set_defaults(func=cmd_pipeline)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()