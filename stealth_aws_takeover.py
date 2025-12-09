#!/usr/bin/env python3
import asyncio
import argparse
import re
import base64
import random
import psutil
from urllib.parse import urlparse

import aiohttp
from playwright.async_api import async_playwright
import dns.resolver
import dns.exception

# ======================================================
# COLORS & DEBUG
# ======================================================
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"

DEBUG = False


def dprint(*args):
    if DEBUG:
        print(f"{CYAN}[DEBUG]", *args, RESET)


# ======================================================
# BASIC HELPERS
# ======================================================
def normalize_target(line: str) -> str | None:
    """
    Take a line from -l file and normalize to URL:
      'futures.coinstore.vip'   -> 'https://futures.coinstore.vip'
      'http://example.com/'     -> 'https://example.com/' (force https)
      '*.apple.com'             -> skip
    """
    if not line:
        return None
    line = line.strip()
    if not line:
        return None
    if "*" in line:
        return None

    # If it already includes scheme, normalize to https
    if line.startswith("http://"):
        return "https://" + line[len("http://"):]
    if line.startswith("https://"):
        return line

    return "https://" + line


def get_host_from_url(url: str) -> str | None:
    try:
        netloc = urlparse(url).netloc
        if not netloc:
            return None
        return netloc.split(":")[0].lower()
    except Exception:
        return None


# Domains we do NOT want to scan JS bodies from (to reduce noise / WAF hits)
SKIP_JS_HOST_PATTERNS = [
    "google.com",
    "gstatic.com",
    "googleapis.com",
    "doubleclick.net",
    "googletagmanager.com",
    "analytics.google",
    "firebaseio.com",
    "firebaseinstallations.googleapis.com",
    "firebaseremoteconfig.googleapis.com",
    "firebase.googleapis.com",
    "cdn.jsdelivr.net",
    "cloudflare.com",
    "cloudflareinsights.com",
    "zdassets.com",
    "zendesk.com",
    "telegram.org",
    "facebook.com",
    "fbcdn.net",
    "twitter.com",
]


def host_matches_skip(host: str) -> bool:
    host = host.lower()
    return any(pat in host for pat in SKIP_JS_HOST_PATTERNS)


# ======================================================
# S3 DETECTION
# ======================================================
# Host forms like: qkex.s3.ap-southeast-1.amazonaws.com
S3_HOST_REGEX = re.compile(
    r"([a-zA-Z0-9._-]+\.s3[.\-a-z0-9]*\.amazonaws\.com)",
    re.IGNORECASE,
)

BASE64_CANDIDATE = re.compile(r"[A-Za-z0-9+/=]{16,}")


def extract_s3_from_text(text: str) -> set[str]:
    if not text:
        return set()

    buckets = set()

    # Direct host matches
    for m in S3_HOST_REGEX.findall(text):
        buckets.add(m.lower())

    # Base64-encoded snippets
    for b in BASE64_CANDIDATE.findall(text):
        try:
            decoded = base64.b64decode(b + "==", validate=False).decode(
                "utf-8", errors="ignore"
            )
        except Exception:
            continue

        if "amazonaws.com" in decoded.lower():
            for m in S3_HOST_REGEX.findall(decoded):
                buckets.add(m.lower())

    return buckets


def is_s3_host(host: str) -> bool:
    h = host.lower()
    return ".s3." in h and "amazonaws.com" in h


# ======================================================
# DOMAIN EXTRACTION & TAKEOVER
# ======================================================
DOMAIN_IN_TEXT_REGEX = re.compile(
    r"\b([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b"
)


def extract_domains_from_text(text: str) -> set[str]:
    if not text:
        return set()
    out = set()
    for d in DOMAIN_IN_TEXT_REGEX.findall(text):
        if "." in d and not d.startswith("."):
            out.add(d.lower())
    return out


async def check_s3_takeover(bucket_host: str) -> str:
    """
    S3 takeover check on bucket host like:
      qkex.s3.ap-southeast-1.amazonaws.com
    """
    url = f"https://{bucket_host}/"
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=8) as r:
                body = await r.text()

                if "NoSuchBucket" in body:
                    return "TAKEOVER"
                if r.status == 403:
                    return "ACCESS_DENIED"
                if r.status == 200:
                    return "EXISTS"
                return f"HTTP_{r.status}"
    except Exception as e:
        dprint("S3 check error for", bucket_host, ":", e)
        return "ERROR"


async def check_domain_cname_s3_takeover(domain: str) -> tuple[str | None, str | None]:
    """
    Check if `domain` CNAMEs to an S3 host, and if that S3 host is takeover-able.
    Returns (cname_target, status) where status is:
      TAKEOVER / EXISTS / ACCESS_DENIED / HTTP_xxx / ERROR / NO_CNAME / NOT_S3
    """
    try:
        ans = dns.resolver.resolve(domain, "CNAME")
        cname = ans[0].target.to_text().rstrip(".").lower()
        dprint(f"CNAME {domain} -> {cname}")
    except dns.exception.DNSException:
        return None, "NO_CNAME"

    if not is_s3_host(cname):
        return cname, "NOT_S3"

    status = await check_s3_takeover(cname)
    return cname, status


# ======================================================
# PLAYWRIGHT SCAN (LIGHT CRAWL, JS-AWARE)
# ======================================================
async def scan_target(
    url: str,
    sem: asyncio.Semaphore,
    root_keyword: str | None,
    domains_out,
    s3_out,
    written_domains: set[str],
    written_buckets: set[str],
):
    """
    Light crawl, using Playwright only:
      - Load URL in Chromium headless
      - Let page redirect
      - Hook ALL responses
      - For each response:
          -> extract S3 hosts (URL + body)
          -> extract domains (URL + body)
      - Skip JS body parsing for noisy CDNs (google, firebase, etc.)
      - Save domains & S3 to files as soon as they are found
    """
    async with sem:
        print(f"\n[+] Scanning: {url}")

        found_s3: dict[str, set[str]] = {}
        found_domains: set[str] = set()

        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(
                    headless=True,
                    args=[
                        "--no-sandbox",
                        "--disable-gpu",
                        "--disable-dev-shm-usage",
                        "--disable-blink-features=AutomationControlled",
                    ],
                )

                context = await browser.new_context(
                    user_agent=(
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/120.0.0.0 Safari/537.36"
                    ),
                    viewport={"width": 1280, "height": 720},
                    locale="en-US",
                )

                # Basic stealth: hide webdriver flag
                await context.add_init_script(
                    "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
                )

                page = await context.new_page()

                async def on_response(resp):
                    try:
                        u = resp.url
                        status = resp.status
                        ct = resp.headers.get("content-type", "")
                        host = get_host_from_url(u) or ""

                        dprint(f"RESP {status} {u} (ct={ct})")

                        # Extract S3 from URL itself (cheap)
                        s3_from_url = extract_s3_from_text(u)
                        if s3_from_url:
                            for b in s3_from_url:
                                found_s3.setdefault(b, set()).add(u)
                                # Write immediately to S3 output
                                if s3_out:
                                    line = f"{b} <- {u}\n"
                                    if line not in written_buckets:
                                        s3_out.write(line)
                                        s3_out.flush()
                                        written_buckets.add(line)

                        # Decide whether to read body
                        # Skip noisy 3rd-party JS / analytics most of the time
                        skip_body = host_matches_skip(host)

                        body = ""
                        if not skip_body and any(
                            x in ct for x in ("javascript", "json", "text", "html")
                        ):
                            try:
                                body = await resp.text()
                            except Exception as e:
                                dprint("body read error:", e)

                        # S3 extraction from body
                        if body:
                            s3_hits = extract_s3_from_text(body)
                            for b in s3_hits:
                                found_s3.setdefault(b, set()).add(u)
                                # Write immediately to S3 output
                                if s3_out:
                                    line = f"{b} <- {u}\n"
                                    if line not in written_buckets:
                                        s3_out.write(line)
                                        s3_out.flush()
                                        written_buckets.add(line)

                        # Domain extraction (URL host + body)
                        if host:
                            found_domains.add(host)

                        if body:
                            found_domains.update(extract_domains_from_text(body))

                        # Save interesting domains to file (filter by root keyword if provided)
                        if domains_out:
                            for d in found_domains:
                                if root_keyword:
                                    if root_keyword.lower() not in d:
                                        continue
                                if d not in written_domains:
                                    domains_out.write(d + "\n")
                                    domains_out.flush()
                                    written_domains.add(d)

                    except Exception as e:
                        dprint("on_response error:", e)

                page.on("response", on_response)

                try:
                    await page.goto(url, timeout=35000, wait_until="networkidle")
                except Exception as e:
                    dprint("goto error:", e)

                # Light “human” delay (speed profile 2: ~0.8–1.5s)
                await asyncio.sleep(random.uniform(0.8, 1.5))

                await browser.close()

        except Exception as e:
            print(f"[!] Browser error for {url}: {e}")

        print(f"[+] Finished: {url} — Found {len(found_s3)} S3 buckets")
        return found_s3, found_domains


# ======================================================
# THREAD SAFETY
# ======================================================
def get_safe_threads(requested: int) -> int:
    ram_gb = psutil.virtual_memory().total / (1024 ** 3)
    safe_max = max(1, int(ram_gb // 2))  # ~1 browser per 2GB

    if requested > safe_max:
        print(f"{YELLOW}[⚠] Requested {requested} threads, safe max ≈ {safe_max}{RESET}")
        choice = input("Continue anyway? (y/N): ").strip().lower()
        if choice != "y":
            print(f"{YELLOW}Using safe value: {safe_max}{RESET}")
            return safe_max
    return requested


# ======================================================
# MAIN
# ======================================================
async def main():
    global DEBUG

    parser = argparse.ArgumentParser(
        description="Stealth Playwright-based S3 + domain takeover scanner (light crawl)"
    )
    parser.add_argument("-u", "--url", help="Single target (domain or URL)")
    parser.add_argument("-l", "--list", help="File of targets (one per line)")
    parser.add_argument("-t", "--threads", type=int, default=2, help="Browser concurrency")
    parser.add_argument("--root", help="Root keyword for domain filtering (e.g. 'coinstore')")
    parser.add_argument("--debug", action="store_true", help="Enable verbose debug output")
    parser.add_argument(
        "-o",
        "--output",
        help="Output file prefix (domains -> prefix, S3 -> prefix.aws)",
    )
    args = parser.parse_args()

    if args.debug:
        DEBUG = True
        print("[+] Debug mode enabled")

    root_keyword = args.root.lower() if args.root else None

    domains_out = None
    s3_out = None
    written_domains: set[str] = set()
    written_buckets: set[str] = set()

    if args.output:
        domains_out = open(args.output, "a", encoding="utf-8", errors="ignore")
        s3_out = open(args.output + ".aws", "a", encoding="utf-8", errors="ignore")
        print(f"[+] Output file (domains): {args.output}")
        print(f"[+] Output file (S3):      {args.output}.aws")

    targets: list[str] = []

    if args.url:
        t = normalize_target(args.url)
        if t:
            targets.append(t)
    elif args.list:
        with open(args.list) as f:
            for line in f:
                t = normalize_target(line)
                if t:
                    targets.append(t)

    if not targets:
        print("[!] No valid targets")
        return

    threads = get_safe_threads(args.threads)
    sem = asyncio.Semaphore(threads)

    all_s3: dict[str, set[str]] = {}
    all_domains: set[str] = set()

    # Sequential orchestration (safer on your Kali box)
    for t in targets:
        s3_map, domains = await scan_target(
            t,
            sem,
            root_keyword,
            domains_out,
            s3_out,
            written_domains,
            written_buckets,
        )
        for b, srcs in s3_map.items():
            all_s3.setdefault(b, set()).update(srcs)
        all_domains.update(domains)

    # Domain candidates for CNAME -> S3 checks
    # (only those matching root keyword, if provided; never S3 hosts themselves)
    domain_candidates = {
        d
        for d in all_domains
        if not is_s3_host(d)
        and (not root_keyword or root_keyword in d)
    }

    # ==================================================
    # S3 TAKEOVER CHECK
    # ==================================================
    print("\n============ S3 TAKEOVER CHECK ============\n")

    safe_count = 0
    vuln_count = 0

    for bucket in sorted(all_s3.keys()):
        status = await check_s3_takeover(bucket)
        if status == "TAKEOVER":
            vuln_count += 1
            print(f"{RED}[!!] {bucket} — TAKEOVER POSSIBLE{RESET}")
        else:
            safe_count += 1
            print(f"{GREEN}[OK] {bucket} — {status}{RESET}")
        for src in sorted(all_s3[bucket]):
            print(f"    ↳ found in: {src}")

    # ==================================================
    # DOMAIN → S3 CNAME TAKEOVER CHECK
    # ==================================================
    print("\n========= DOMAIN → S3 TAKEOVER CHECK =========\n")

    dom_vuln = 0
    dom_checked = 0

    for domain in sorted(domain_candidates):
        cname, status = await check_domain_cname_s3_takeover(domain)
        if status == "NO_CNAME" or status == "NOT_S3":
            continue

        dom_checked += 1

        if status == "TAKEOVER":
            dom_vuln += 1
            print(f"{RED}[!!] {domain} → {cname} — S3 TAKEOVER POSSIBLE{RESET}")
        else:
            print(f"{GREEN}[OK] {domain} → {cname} — {status}{RESET}")

    print("\n=============== SUMMARY ===============\n")
    print(f"S3 buckets found:        {len(all_s3)}")
    print(f"S3 takeover possible:    {RED}{vuln_count}{RESET}")
    print(f"Domains inspected (S3):  {dom_checked}")
    print(f"Domain takeovers (S3):   {RED}{dom_vuln}{RESET}")
    print("=======================================\n")

    if domains_out:
        domains_out.close()
    if s3_out:
        s3_out.close()


if __name__ == "__main__":
    asyncio.run(main())
