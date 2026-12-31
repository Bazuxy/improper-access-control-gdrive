#!/usr/bin/env python3
"""
GDrive & Docs Dork Scanner (PoC-Provenance Edition) - by BayzOzora
- Multi-engine dorking + subdomain enum + sitemap/Katana-style crawl
- Mencatat Affected URL (source page) untuk setiap link Drive/Docs/Sheets
- Ekstrak nested link dari dalam Docs/Sheets publik
- Reverse lookup origin untuk link direct-index
- Output: gdrive_<domain>.txt, gdrive_<domain>_checked.txt, poc_<domain>.txt/.json
"""

import argparse
import base64
import html
import json
import re
import socket
import sys
import threading
import time
import urllib3
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, quote_plus, urljoin, urlparse

import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ====================== FORCE IPv4 ======================
_orig_getaddrinfo = socket.getaddrinfo

def _ipv4_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    infos = _orig_getaddrinfo(host, port, family, type, proto, flags)
    ipv4 = [i for i in infos if i[0] == socket.AF_INET]
    return ipv4 if ipv4 else infos

socket.getaddrinfo = _ipv4_getaddrinfo

# ====================== COLOR & BANNER ======================
C_RESET = "\033[0m"
C_RED = "\033[91m"
C_GREEN = "\033[92m"
C_YELLOW = "\033[93m"
C_BLUE = "\033[94m"
C_MAGENTA = "\033[95m"
C_CYAN = "\033[96m"
C_BOLD = "\033[1m"
C_DIM = "\033[2m"

BANNER = rf"""{C_CYAN}{C_BOLD}
  ██╗███╗   ███╗██████╗ ██████╗  ██████╗ ██████╗ ███████╗██████╗ 
  ██║████╗ ████║██╔══██╗██╔══██╗██╔═══██╗██╔══██╗██╔════╝██╔══██╗
  ██║██╔████╔██║██████╔╝██████╔╝██║   ██║██████╔╝█████╗  ██████╔╝
  ██║██║╚██╔╝██║██╔═══╝ ██╔══██╗██║   ██║██╔═══╝ ██╔══╝  ██╔══██╗
  ██║██║ ╚═╝ ██║██║     ██║  ██║╚██████╔╝██║     ███████╗██║  ██║
  ╚═╝╚═╝     ╚═╝╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚══════╝╚═╝  ╚═╝
{C_RESET}{C_MAGENTA}     [ IMPROPER ACCESS CONTROL GDRIVE ]
{C_RESET}{C_CYAN}          by BayzOzora  |  IG: 0bayzz_
{C_RESET}{C_DIM}        ────────────────────────────────────────────{C_RESET}
"""

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64; rv:115.0) "
        "Gecko/20100101 Firefox/115.0"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
    "Connection": "close",
}

GD_ANY_RE = re.compile(
    r'(?:https?:)?//(?:docs|drive|sheets)\.google\.com/[^\s"\'<>\\\)\]]+',
    re.IGNORECASE,
)
GD_BARE_RE = re.compile(
    r'(?<![/\w.])(?:docs|drive|sheets)\.google\.com/[^\s"\'<>\\\)\]]+',
    re.IGNORECASE,
)

LOCKED_MARKERS = [
    "you need access",
    "request access",
    "you need permission",
    "you don't have permission",
    "ask for access",
    "ask to be added",
    "accounts.google.com/servicelogin",
    "accounts.google.com/signin",
]

STATIC_EXT = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".zip", ".rar",
    ".7z", ".exe", ".apk", ".dmg", ".pdf",
)

# ====================== LOGGER ======================
def log_info(msg, *args, **kwargs):
    kwargs.setdefault("flush", True)
    print(f"{C_BLUE}[*]{C_RESET} {msg}", *args, **kwargs)

def log_ok(msg, *args, **kwargs):
    kwargs.setdefault("flush", True)
    print(f"{C_GREEN}[+]{C_RESET} {msg}", *args, **kwargs)

def log_warn(msg, *args, **kwargs):
    kwargs.setdefault("flush", True)
    print(f"{C_YELLOW}[!]{C_RESET} {msg}", *args, **kwargs)

def log_fail(msg, *args, **kwargs):
    kwargs.setdefault("flush", True)
    print(f"{C_RED}[-]{C_RESET} {msg}", *args, **kwargs)


# ====================== HELPERS ======================
def decode_text(text):
    if not text:
        return ""
    text = html.unescape(text)
    text = (
        text.replace("\\/", "/")
            .replace("\\u002F", "/").replace("\\u002f", "/")
            .replace("\\u003A", ":").replace("\\u003a", ":")
            .replace("\\x2F", "/").replace("\\x2f", "/")
            .replace("\\x3A", ":").replace("\\x3a", ":")
    )
    try:
        text = unquote(text)
    except Exception:
        pass
    return text


def html_to_text(raw):
    if not raw:
        return ""
    s = re.sub(r'<script.*?</script>', ' ', raw, flags=re.S | re.I)
    s = re.sub(r'<style.*?</style>', ' ', s, flags=re.S | re.I)
    s = re.sub(r'<!--.*?-->', '', s, flags=re.S)
    s = re.sub(r'</?(?:strong|b|em|i|span|wbr|font|mark|u)[^>]*>', '', s, flags=re.I)
    s = re.sub(r'</?(?:div|br|p|li|h\d|tr|td|a|cite|section|article)[^>]*>', ' ', s, flags=re.I)
    s = re.sub(r'<[^>]+>', ' ', s)
    s = html.unescape(s)
    return re.sub(r'[ \t\r\f\v]+', ' ', s)


def parse_gd_link(raw):
    orig = raw.strip()
    s = html.unescape(orig)
    s = s.replace("\\/", "/")

    was_truncated = bool(re.search(r'(?:\.\.\.|…|\.\.)\s*$', s))

    s = re.sub(r'(?:\.\.\.|…|\.\.)+$', '', s).strip()
    s = re.sub(r'&nbsp;?$', '', s, flags=re.I)
    s = re.sub(r'[.,;:\)\]\'\"]+$', '', s)
    s = re.sub(r'[?&]+$', '', s)

    if s.startswith("//"):
        s = "https:" + s
    elif not re.match(r'^https?://', s, re.I):
        s = "https://" + s.lstrip("/")
    s = re.sub(r'^http://', 'https://', s, flags=re.I)

    doc_type = "other"
    doc_id = ""
    truncated = was_truncated

    patterns = [
        ("spreadsheet_pub", re.compile(r'docs\.google\.com/spreadsheets/(?:u/\d+/)?d/e/([A-Za-z0-9_-]+)', re.I), 20),
        ("forms",           re.compile(r'docs\.google\.com/forms/(?:u/\d+/)?d/e/([A-Za-z0-9_-]+)', re.I), 20),
        ("spreadsheet",     re.compile(r'docs\.google\.com/spreadsheets/(?:u/\d+/)?d/([A-Za-z0-9_-]+)', re.I), 25),
        ("document",        re.compile(r'docs\.google\.com/document/(?:u/\d+/)?d/([A-Za-z0-9_-]+)', re.I), 25),
        ("file",            re.compile(r'drive\.google\.com/file/(?:u/\d+/)?d/([A-Za-z0-9_-]+)', re.I), 25),
        ("folder",          re.compile(r'drive\.google\.com/drive/(?:u/\d+/)?folders/([A-Za-z0-9_-]+)', re.I), 25),
        ("open_id",         re.compile(r'drive\.google\.com/open\?[^#]*?id=([A-Za-z0-9_-]+)', re.I), 25),
        ("uc_id",           re.compile(r'drive\.google\.com/uc\?[^#]*?id=([A-Za-z0-9_-]+)', re.I), 25),
    ]

    for typ, pat, min_len in patterns:
        m = pat.search(s)
        if m:
            doc_type = typ
            doc_id = m.group(1)
            if "..." in doc_id or "…" in doc_id:
                truncated = True
                doc_id = re.sub(r'(?:\.\.\.|…)+.*$', '', doc_id)
            if len(doc_id) < min_len:
                truncated = True
            if not truncated:
                if typ in ("spreadsheet_pub", "forms") and s.endswith("/"):
                    s = s.rstrip("/") + ("/pubhtml" if typ == "spreadsheet_pub" else "/viewform")
                elif typ in ("spreadsheet", "document") and s.endswith("/"):
                    s = s.rstrip("/") + "/edit"
                elif typ == "file" and s.endswith("/"):
                    s = s.rstrip("/") + "/view"
            break

    if doc_type == "other":
        truncated = True

    return {
        "url": s,
        "raw": orig,
        "type": doc_type,
        "id": doc_id,
        "truncated": truncated,
    }


def extract_gd_links(text):
    if not text:
        return []
    txt = decode_text(text)
    raw_matches = []
    for m in GD_ANY_RE.findall(txt):
        raw_matches.append(m)
    for m in GD_BARE_RE.findall(txt):
        raw_matches.append(m)

    out = []
    seen_local = set()
    for raw in raw_matches:
        p = parse_gd_link(raw)
        if p["url"] not in seen_local:
            seen_local.add(p["url"])
            out.append(p)
    return out


def make_key(p):
    if p.get("id") and not p.get("truncated") and len(p["id"]) >= 20:
        return f"ID:{p['id']}"
    base = p["url"].split("?")[0].split("#")[0].rstrip("/")
    return f"URL:{base}"


def is_target_host(url, base_domain):
    try:
        host = urlparse(url).netloc.lower().split(":")[0]
    except Exception:
        return False
    host = host[4:] if host.startswith("www.") else host
    return host == base_domain or host.endswith("." + base_domain)


def is_drive_host(url):
    try:
        host = urlparse(url).netloc.lower()
    except Exception:
        return False
    return any(d in host for d in ("docs.google.com", "drive.google.com", "sheets.google.com"))


def is_static(url):
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in STATIC_EXT)


def decode_bing_url(url):
    if "bing.com/ck/a" in url:
        m = re.search(r'[?&]u=a1([^&]+)', url)
        if m:
            b64 = m.group(1) + "=" * (-len(m.group(1)) % 4)
            try:
                dec = base64.urlsafe_b64decode(b64).decode("utf-8", "ignore")
                if dec.startswith("http"):
                    return dec
            except Exception:
                pass
    return url


def decode_yahoo_url(url):
    if "r.search.yahoo.com" in url or "/RU=" in url:
        m = re.search(r'/RU=([^/]+)/RK=', url) or re.search(r'[?&]RU=([^&]+)', url)
        if m:
            return unquote(m.group(1))
    return url


def extract_google_q(href):
    for sep in ("&sa=U", "&ved=", "&usg="):
        if sep in href:
            href = href.split(sep, 1)[0]
    return unquote(href)


# ====================== SEARCH ENGINES ======================

def search_google_pages(query, max_results):
    items = []
    cookies = {
        "CONSENT": "YES+cb.20220419-08-p0.en+FX+111",
        "SOCS": "CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg",
    }
    seen_pages = set()
    for start in range(0, min(max_results, 40), 10):
        params = {
            "q": query, "num": 10, "start": start,
            "hl": "id", "gl": "id", "gbv": "1", "pws": "0", "filter": "0",
        }
        try:
            r = requests.get(
                "https://www.google.com/search",
                params=params, headers=HEADERS, cookies=cookies,
                timeout=8, verify=False,
            )
            if r.status_code != 200:
                break
            raw = r.text
            low = raw.lower()
            if "captcha" in low or "unusual traffic" in low or "enablejs" in low:
                break

            matches = list(re.finditer(
                r'href=["\'](?:/url\?q=|/url\?url=|/url\?sa=[^"\']*?&url=)([^"\']+)["\']',
                raw, re.I
            ))
            got = 0
            for i, m in enumerate(matches):
                href_raw = html.unescape(m.group(1))
                page_url = extract_google_q(href_raw)
                if not page_url.startswith("http"):
                    continue
                if is_drive_host(page_url):
                    snippet_chunk = raw[m.end():m.end() + 800]
                    snip = html_to_text(snippet_chunk)
                    items.append({"page": page_url, "snippet": snip})
                    got += 1
                    continue
                if any(x in page_url.lower() for x in ("google.com", "gstatic.com", "youtube.com", "accounts.google")):
                    continue

                next_start = matches[i + 1].start() if i + 1 < len(matches) else min(len(raw), m.end() + 2500)
                chunk = raw[m.end():next_start]
                snip = html_to_text(chunk)
                if page_url not in seen_pages:
                    seen_pages.add(page_url)
                    items.append({"page": page_url, "snippet": snip})
                    got += 1
                if len(items) >= max_results:
                    break

            if got == 0:
                text_dump = html_to_text(raw)
                for m in re.finditer(r'href=["\'](https?://[^"\']+)["\']', raw, re.I):
                    href = html.unescape(m.group(1))
                    if any(x in href.lower() for x in ("google.com", "gstatic.com", "youtube.com")):
                        if not is_drive_host(href):
                            continue
                    if href not in seen_pages:
                        seen_pages.add(href)
                        items.append({"page": href, "snippet": ""})
                        got += 1
                        if len(items) >= max_results:
                            break
                if got == 0 and text_dump:
                    items.append({"page": "", "snippet": text_dump})
            time.sleep(0.3)
        except requests.RequestException:
            break
    return items


def search_bing_pages(query, max_results):
    items = []
    seen = set()
    for first in (1, 11, 21):
        if len(items) >= max_results:
            break
        url = f"https://www.bing.com/search?q={quote_plus(query)}&count=10&first={first}"
        try:
            r = requests.get(url, headers=HEADERS, timeout=8, verify=False)
            if r.status_code != 200:
                break
            raw = r.text
            blocks = re.findall(r'<li class="b_algo".*?(?=<li class="b_algo"|</ol>)', raw, re.S)
            if not blocks:
                break
            got = 0
            for b in blocks:
                m = re.search(r'<h2[^>]*>\s*<a[^>]+href="([^"]+)"', b, re.I)
                href = decode_bing_url(html.unescape(m.group(1))) if m else ""
                if href.startswith("http") and href not in seen:
                    seen.add(href)
                    items.append({"page": href, "snippet": html_to_text(b)})
                    got += 1
                    if len(items) >= max_results:
                        break
            if got == 0:
                break
        except requests.RequestException:
            break
    return items


def search_yahoo_pages(query, max_results):
    items = []
    seen = set()
    for b in (1, 11, 21):
        if len(items) >= max_results:
            break
        url = f"https://search.yahoo.com/search?p={quote_plus(query)}&b={b}"
        try:
            r = requests.get(url, headers=HEADERS, timeout=8, verify=False)
            if r.status_code != 200:
                break
            raw = r.text
            parts = re.split(r'(?=<h3[^>]*class="[^"]*(?:title|compTitle)[^"]*")', raw, flags=re.I)
            got = 0
            for p in parts[1:]:
                m = re.search(r'<a[^>]+href="([^"]+)"', p, re.I)
                if not m:
                    continue
                href = decode_yahoo_url(html.unescape(m.group(1)))
                if href.startswith("http") and href not in seen:
                    seen.add(href)
                    items.append({"page": href, "snippet": html_to_text(p[:2000])})
                    got += 1
                    if len(items) >= max_results:
                        break
            if got == 0:
                break
        except requests.RequestException:
            break
    return items


def search_ddg_lite(query, max_results):
    items = []
    try:
        r = requests.post(
            "https://lite.duckduckgo.com/lite/",
            data={"q": query}, headers=HEADERS, timeout=8, verify=False,
        )
        if r.status_code != 200:
            return items
        raw = r.text
        trs = re.findall(r'<tr[^>]*>.*?</tr>', raw, re.S | re.I)
        pending = None
        for tr in trs:
            m = re.search(r'<a[^>]+href="([^"]+)"[^>]*class=["\']result-link["\']', tr, re.I)
            if m:
                href = html.unescape(m.group(1))
                if "uddg=" in href:
                    mu = re.search(r'uddg=([^&]+)', href)
                    if mu:
                        href = unquote(mu.group(1))
                title = html_to_text(tr)
                pending = {"page": href, "snippet": title}
                continue
            if pending and "result-snippet" in tr.lower():
                pending["snippet"] += " " + html_to_text(tr)
                items.append(pending)
                pending = None
                if len(items) >= max_results:
                    break
        if pending and len(items) < max_results:
            items.append(pending)
    except requests.RequestException:
        pass
    return items


def search_brave(query, max_results):
    items = []
    seen = set()
    try:
        url = f"https://search.brave.com/search?q={quote_plus(query)}&source=web"
        r = requests.get(url, headers=HEADERS, timeout=8, verify=False)
        if r.status_code == 200:
            raw = r.text
            parts = re.split(r'(?=<div class="snippet[^"]*")', raw, flags=re.I)
            for p in parts[1:]:
                m = re.search(r'<a[^>]+href="(https?://[^"]+)"', p, re.I)
                if not m:
                    continue
                href = html.unescape(m.group(1))
                if href in seen or any(x in href.lower() for x in ("brave.com", "gstatic.com")):
                    continue
                seen.add(href)
                items.append({"page": href, "snippet": html_to_text(p[:2000])})
                if len(items) >= max_results:
                    break
    except requests.RequestException:
        pass
    return items


def search_searxng(query, max_results):
    instances = [
        "https://searx.be",
        "https://search.inetol.net",
        "https://priv.au",
        "https://searx.tiekoetter.com",
        "https://opnxng.com",
        "https://baresearch.org",
        "https://search.hbubli.cc",
        "https://paulgo.io",
    ]
    for base in instances:
        try:
            r = requests.get(
                f"{base}/search",
                params={"q": query, "format": "json", "language": "id-ID"},
                headers=HEADERS, timeout=6, verify=False,
            )
            if r.status_code == 200 and r.text.lstrip().startswith("{"):
                data = r.json()
                items = []
                for it in data.get("results", [])[:max_results]:
                    u = it.get("url", "")
                    if not u:
                        continue
                    snip = f"{it.get('title','')} {it.get('content','')}"
                    items.append({"page": u, "snippet": snip})
                if items:
                    return items
        except Exception:
            continue
    return []


def search_ddgs(query, max_results):
    try:
        try:
            from ddgs import DDGS
        except ImportError:
            from duckduckgo_search import DDGS
    except ImportError:
        return []
    items = []
    ddgs = DDGS()
    for backend in ("google", "bing", "duckduckgo", "brave", "yahoo", "mojeek"):
        try:
            res = list(ddgs.text(query, max_results=min(max_results, 25), backend=backend))
            for it in res:
                href = it.get("href") or it.get("url") or it.get("link") or ""
                snip = f"{it.get('title','')} {it.get('body') or it.get('snippet','')}"
                if href:
                    items.append({"page": href, "snippet": snip})
        except Exception:
            continue
    return items


def search_query_all_engines(query, max_results):
    engines = {
        "Google": search_google_pages,
        "Bing": search_bing_pages,
        "Yahoo": search_yahoo_pages,
        "ddgs": search_ddgs,
        "DDG-Lite": search_ddg_lite,
        "Brave": search_brave,
        "SearXNG": search_searxng,
    }
    all_items = []
    used = []
    with ThreadPoolExecutor(max_workers=len(engines)) as ex:
        fut_map = {ex.submit(fn, query, max_results): name for name, fn in engines.items()}
        for fut in as_completed(fut_map):
            name = fut_map[fut]
            try:
                res = fut.result()
            except Exception:
                res = []
            if res:
                used.append(f"{name}({len(res)})")
                all_items.extend(res)

    seen_pairs = set()
    uniq = []
    for it in all_items:
        key = (it.get("page", ""), it.get("snippet", "")[:120])
        if key not in seen_pairs:
            seen_pairs.add(key)
            uniq.append(it)
    return uniq, ",".join(used)


# ====================== SUBDOMAIN & SITEMAP ======================

def discover_subdomains(domain):
    subs = set()
    try:
        r = requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            headers=HEADERS, timeout=10, verify=False,
        )
        if r.status_code == 200:
            for row in r.json():
                for name in str(row.get("name_value", "")).splitlines():
                    name = name.strip().lower().lstrip("*.")
                    if name.endswith(domain) and name != domain:
                        subs.add(name)
    except Exception:
        pass

    try:
        r = requests.get(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            headers=HEADERS, timeout=8, verify=False,
        )
        if r.status_code == 200:
            for line in r.text.splitlines():
                host = line.split(",")[0].strip().lower()
                if host.endswith(domain) and host != domain:
                    subs.add(host)
    except Exception:
        pass

    try:
        r = requests.get(
            f"https://rapiddns.io/subdomain/{domain}?full=1",
            headers=HEADERS, timeout=8, verify=False,
        )
        if r.status_code == 200:
            for m in re.finditer(r'([a-zA-Z0-9_.-]+\.' + re.escape(domain) + r')', r.text):
                host = m.group(1).lower()
                if host != domain and not host.startswith("."):
                    subs.add(host)
    except Exception:
        pass

    return sorted(subs)


def fetch_sitemap_urls(subdomain, max_sitemaps=4):
    page_urls = set()
    sm_candidates = set()
    base = f"https://{subdomain}"

    try:
        r = requests.get(f"{base}/robots.txt", headers=HEADERS, timeout=5, verify=False)
        if r.status_code == 200:
            for line in r.text.splitlines():
                if line.lower().startswith("sitemap:"):
                    sm = line.split(":", 1)[1].strip()
                    if sm.startswith("http"):
                        sm_candidates.add(sm)
    except requests.RequestException:
        pass

    for path in ("/sitemap.xml", "/sitemap_index.xml", "/wp-sitemap.xml", "/sitemap-index.xml"):
        sm_candidates.add(base + path)

    queue = list(sm_candidates)[:max_sitemaps]
    seen = set()
    while queue and len(seen) < max_sitemaps:
        sm = queue.pop(0)
        if sm in seen:
            continue
        seen.add(sm)
        try:
            r = requests.get(sm, headers=HEADERS, timeout=6, verify=False)
            if r.status_code != 200 or "<loc>" not in r.text:
                continue
            for loc in re.findall(r'<loc>\s*([^<\s]+)\s*</loc>', r.text, re.I):
                loc = html.unescape(loc).strip()
                if loc.endswith(".xml"):
                    if len(queue) + len(seen) < max_sitemaps:
                        queue.append(loc)
                elif loc.startswith("http"):
                    page_urls.add(loc.split("#")[0])
        except requests.RequestException:
            continue
    return list(page_urls)


# ====================== FETCH & CRAWL ======================

def fetch_url_text(url, timeout=6):
    try:
        r = requests.get(url, headers=HEADERS, timeout=timeout, allow_redirects=True, verify=False)
        ct = r.headers.get("Content-Type", "").lower()
        if r.status_code == 200:
            return r.text, r.url
    except requests.RequestException:
        pass
    return "", ""


def extract_page_urls_and_drive(raw_html, base_url, base_domain):
    drive_parsed = extract_gd_links(raw_html)
    drive_parsed += extract_gd_links(html_to_text(raw_html))

    internal = []
    decoded = decode_text(raw_html)

    attr_re = re.compile(
        r'(?:href|src|data-src|data-url|data-href|action)=["\']([^"\']+)["\']',
        re.I,
    )
    candidates = attr_re.findall(decoded)
    candidates += re.findall(r'https?://[^\s"\'<>\\\)\]]+', decoded)

    for c in candidates:
        c = html.unescape(c).strip()
        if not c or c.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
            continue
        try:
            full = urljoin(base_url, c)
        except Exception:
            continue
        if not full.startswith(("http://", "https://")):
            continue
        if is_drive_host(full):
            drive_parsed.append(parse_gd_link(full))
            continue
        if is_target_host(full, base_domain) and not is_static(full):
            internal.append(full.split("#")[0])

    seen = set()
    uniq_drive = []
    for p in drive_parsed:
        if p["url"] not in seen:
            seen.add(p["url"])
            uniq_drive.append(p)
    return uniq_drive, list(dict.fromkeys(internal))


# ====================== CHECK ACCESS ======================

def check_access(url, timeout=8):
    try:
        r = requests.get(url, headers=HEADERS, timeout=timeout, allow_redirects=True, verify=False)
    except requests.RequestException:
        return "ERR", "UNKNOWN"

    final = r.url.lower()
    body = r.text.lower()

    if "accounts.google.com" in final or "/servicelogin" in final:
        return str(r.status_code), "RESTRICTED"
    if any(m in body for m in LOCKED_MARKERS):
        return str(r.status_code), "RESTRICTED"
    if r.status_code == 200:
        return "200", "PUBLIC"
    if r.status_code in (401, 403):
        return str(r.status_code), "RESTRICTED"
    return str(r.status_code), "UNKNOWN"


def format_line(url, access="PENDING"):
    color = {
        "PUBLIC": C_GREEN,
        "RESTRICTED": C_RED,
        "UNKNOWN": C_YELLOW,
        "TRUNCATED": C_MAGENTA,
        "PENDING": C_DIM,
    }.get(access, C_RESET)
    return f"{color}[{access:^10}]{C_RESET} {url}"


# ====================== NESTED EXTRACTION ======================

def extract_nested_from_drive(rec, timeout=6):
    doc_type = rec["type"]
    doc_id = rec["id"]
    url = rec["link"]

    candidates = []
    if doc_type == "document":
        candidates = [
            f"https://docs.google.com/document/d/{doc_id}/export?format=txt",
            f"https://docs.google.com/document/d/{doc_id}/mobilebasic",
            url,
        ]
    elif doc_type == "spreadsheet":
        candidates = [
            f"https://docs.google.com/spreadsheets/d/{doc_id}/htmlview",
            f"https://docs.google.com/spreadsheets/d/{doc_id}/export?format=csv",
            url,
        ]
    elif doc_type in ("spreadsheet_pub", "forms", "file", "folder", "open_id", "uc_id"):
        candidates = [url]

    found = []
    for cand in candidates:
        try:
            r = requests.get(cand, headers=HEADERS, timeout=timeout, allow_redirects=True, verify=False)
            if r.status_code != 200:
                continue
            final = r.url.lower()
            if "accounts.google.com" in final or "/servicelogin" in final:
                continue
            text = r.text
            if text.lstrip().startswith("<"):
                low = text.lower()
                if any(m in low for m in LOCKED_MARKERS):
                    if "export" not in cand:
                        continue
            links = extract_gd_links(text) + extract_gd_links(html_to_text(text))
            for p in links:
                if p["id"] == doc_id:
                    continue
                found.append(p)
            if found:
                break
        except requests.RequestException:
            continue

    out = []
    seen = set()
    for p in found:
        if p["url"] not in seen:
            seen.add(p["url"])
            out.append(p)
    return out


# ====================== MAIN ======================

def main():
    parser = argparse.ArgumentParser(description="GDrive Dork Scanner (PoC-Provenance) - BayzOzora")
    parser.add_argument("domain_pos", nargs="?", help="Domain target")
    parser.add_argument("-u", "--url", dest="domain_opt", help="Domain target (-u)")
    parser.add_argument("-n", "--max", type=int, default=25, help="Maks hasil per query/engine")
    parser.add_argument("-o", "--output", default=None, help="Nama file output .txt")
    parser.add_argument("-t", "--threads", type=int, default=12, help="Threads")
    parser.add_argument("--depth", type=int, default=2, help="Kedalaman crawl internal")
    parser.add_argument("--crawl-max", type=int, default=200, help="Maks halaman di-crawl")
    parser.add_argument("--nested-depth", type=int, default=2, help="Kedalaman ekstraksi nested doc")
    parser.add_argument("--no-nested", action="store_true", help="Skip ekstraksi nested Drive")
    parser.add_argument("--no-verify-origin", action="store_true", help="Skip reverse lookup origin")
    parser.add_argument("--max-verify", type=int, default=30, help="Maks link orphan untuk reverse lookup")
    parser.add_argument("--check", action="store_true", help="Cek status akses link")
    args = parser.parse_args()

    domain = args.domain_pos or args.domain_opt
    if not domain:
        parser.error("Contoh: python3 scanner.py unsri.ac.id -t 12 --depth 2 --crawl-max 200 --check")

    domain = domain.replace("http://", "").replace("https://", "").strip("/").lower()
    base_domain = domain[4:] if domain.startswith("www.") else domain

    print(BANNER)
    log_info(f"Target     : {C_BOLD}{base_domain}{C_RESET}")
    log_info(f"Max/Engine : {args.max} | Threads: {args.threads} | Depth: {args.depth} | CrawlMax: {args.crawl_max}")
    log_info(f"NestedDepth: {args.nested_depth} | VerifyOrigin: {not args.no_verify_origin} (max {args.max_verify})")
    log_info(f"Time       : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()

    lock = threading.Lock()
    found_records = {}
    found_order = []
    crawled_urls = set()
    crawl_queue = deque()

    def add_drive_link(parsed, source_url="", method="", context=""):
        if not parsed or not parsed.get("url"):
            return False
        key = make_key(parsed)
        with lock:
            is_new = key not in found_records
            if is_new:
                found_records[key] = {
                    "key": key,
                    "link": parsed["url"],
                    "type": parsed["type"],
                    "id": parsed["id"],
                    "truncated": parsed["truncated"],
                    "sources": set(),
                    "methods": set(),
                    "contexts": set(),
                    "access": "PENDING",
                    "code": "",
                }
                found_order.append(key)
            rec = found_records[key]

            if rec["truncated"] and not parsed["truncated"]:
                rec["link"] = parsed["url"]
                rec["type"] = parsed["type"]
                rec["id"] = parsed["id"]
                rec["truncated"] = False

            if source_url:
                rec["sources"].add(source_url)
            if method:
                rec["methods"].add(method)
            if context:
                rec["contexts"].add(re.sub(r'\s+', ' ', context).strip()[:220])

        if is_new:
            src_tag = f" <- {source_url[:75]}" if source_url else ""
            print("   " + format_line(parsed["url"], "TRUNCATED" if parsed["truncated"] else "PENDING") + src_tag, flush=True)
        return is_new

    def enqueue_crawl(url, depth=0):
        if not url:
            return
        u = url.split("#")[0]
        if is_static(u) or is_drive_host(u):
            return
        with lock:
            if u in crawled_urls or len(crawled_urls) >= args.crawl_max:
                return
            crawled_urls.add(u)
            crawl_queue.append((u, depth))

    # ================= PHASE 0 =================
    log_info("Phase 0: Enumerasi subdomain...")
    subdomains = discover_subdomains(base_domain)
    log_ok(f"{len(subdomains)} subdomain")
    if subdomains:
        print(f"{C_DIM}   {', '.join(subdomains[:8])}{' ...' if len(subdomains) > 8 else ''}{C_RESET}", flush=True)

    # ================= BUILD QUERIES =================
    queries = [
        f"site:{base_domain} docs.google.com",
        f"site:{base_domain} drive.google.com",
        f"site:{base_domain} spreadsheets.google.com",
        f'site:{base_domain} "docs.google.com/spreadsheets"',
        f'site:{base_domain} "docs.google.com/document"',
        f'site:{base_domain} "drive.google.com/file"',
        f'site:{base_domain} "drive.google.com/drive/folders"',
        f'site:{base_domain} "drive.google.com/open?id="',
        f"site:*.{base_domain} docs.google.com",
        f"site:*.{base_domain} drive.google.com",
        f'site:docs.google.com "{base_domain}"',
        f'site:drive.google.com "{base_domain}"',
        f'site:spreadsheets.google.com "{base_domain}"',
        f'site:docs.google.com/forms "{base_domain}"',
    ]

    priority_subs = subdomains[:40]
    for i in range(0, len(priority_subs), 4):
        chunk = priority_subs[i:i + 4]
        or_part = " OR ".join(f"site:{s}" for s in chunk)
        queries.append(f"({or_part}) (docs.google.com OR drive.google.com OR spreadsheets.google.com)")

    # ================= PHASE 1 =================
    print()
    log_info(f"Phase 1: Dorking ({len(queries)} query, multi-engine paralel)...")
    for idx, query in enumerate(queries, 1):
        print(f"\n{C_CYAN}[{idx}/{len(queries)}]{C_RESET} Query: {query}", flush=True)
        items, used = search_query_all_engines(query, args.max)
        before = len(found_order)

        for it in items:
            page_url = it.get("page", "")
            snip = it.get("snippet", "")

            snip_links = extract_gd_links(snip)
            if is_drive_host(page_url):
                p_page = parse_gd_link(page_url)
                add_drive_link(
                    p_page,
                    source_url="",
                    method=f"DORK_DIRECT:{query}",
                    context=snip,
                )
                for p in snip_links:
                    if p["id"] != p_page["id"]:
                        add_drive_link(
                            p,
                            source_url="",
                            method=f"DORK_SNIPPET:{query}",
                            context=snip,
                        )
            else:
                for p in snip_links:
                    add_drive_link(
                        p,
                        source_url=page_url if is_target_host(page_url, base_domain) else "",
                        method=f"DORK:{query}",
                        context=snip,
                    )
                if page_url and is_target_host(page_url, base_domain):
                    enqueue_crawl(page_url, depth=0)

        log_ok(f"[{used or 'none'}] {len(items)} hasil -> +{len(found_order) - before} link Drive baru")
        time.sleep(0.3)

    # ================= PHASE 1.5 =================
    print()
    log_info("Phase 1.5: Ambil sitemap/robots subdomain prioritas buat seed crawl...")
    kw = (
        "mipa", "fkip", "fisip", "fe", "ft", "fk", "fp", "feb", "ilkom", "fasilkom",
        "pasca", "lppm", "lab", "survey", "elearning", "simak", "akademik", "kemahasiswaan"
    )
    ranked_subs = sorted(subdomains, key=lambda s: (0 if any(k in s for k in kw) else 1, len(s)))[:25]

    sitemap_pages = []
    if ranked_subs:
        with ThreadPoolExecutor(max_workers=min(args.threads, 10)) as ex:
            fut_map = {ex.submit(fetch_sitemap_urls, sub, 4): sub for sub in ranked_subs}
            for fut in as_completed(fut_map):
                sub = fut_map[fut]
                try:
                    urls = fut.result()
                except Exception:
                    urls = []
                if urls:
                    log_ok(f"Sitemap {sub}: {len(urls)} URL")
                    sitemap_pages.extend(urls)
    log_ok(f"Total URL dari sitemap: {len(sitemap_pages)}")
    for u in sitemap_pages:
        enqueue_crawl(u, depth=0)

    # ================= PHASE 2 =================
    print()
    log_info(f"Phase 2: Crawl halaman internal (max {args.crawl_max} halaman, depth {args.depth})...")
    crawled_count = 0
    while True:
        with lock:
            if not crawl_queue:
                break
            batch = []
            while crawl_queue and len(batch) < args.threads:
                batch.append(crawl_queue.popleft())

        with ThreadPoolExecutor(max_workers=len(batch)) as ex:
            fut_map = {ex.submit(fetch_url_text, u, 6): (u, d) for u, d in batch}
            for fut in as_completed(fut_map):
                url, depth = fut_map[fut]
                try:
                    raw, _final = fut.result()
                except Exception:
                    raw, _final = "", ""
                crawled_count += 1
                if not raw:
                    continue
                drive_parsed, internal = extract_page_urls_and_drive(raw, url, base_domain)
                before = len(found_order)
                for p in drive_parsed:
                    add_drive_link(
                        p,
                        source_url=url,
                        method=f"CRAWL(d{depth})",
                        context=f"Found in HTML of {url}",
                    )
                added_internal = 0
                if depth < args.depth:
                    for il in internal:
                        with lock:
                            if il not in crawled_urls and len(crawled_urls) < args.crawl_max:
                                crawled_urls.add(il)
                                crawl_queue.append((il, depth + 1))
                                added_internal += 1
                diff = len(found_order) - before
                tag = f"{C_GREEN}+{diff} drive{C_RESET}" if diff else "0 drive"
                print(
                    f"{C_DIM}[CRAWL {crawled_count:03d}/{args.crawl_max} d{depth}]{C_RESET} "
                    f"{url[:85]} -> {tag}, +{added_internal} crawl",
                    flush=True,
                )

    # ================= PHASE 2.5 =================
    if not args.no_nested and args.nested_depth > 0 and found_order:
        print()
        log_info(f"Phase 2.5: Ekstraksi nested link dari Docs/Sheets publik (depth {args.nested_depth})...")
        inspected_ids = set()
        for nd in range(1, args.nested_depth + 1):
            candidates = []
            with lock:
                for k in found_order:
                    rec = found_records[k]
                    if rec["truncated"] or not rec["id"] or len(rec["id"]) < 20:
                        continue
                    if rec["type"] not in ("document", "spreadsheet", "spreadsheet_pub", "forms"):
                        continue
                    if rec["id"] in inspected_ids:
                        continue
                    candidates.append(rec)
            if not candidates:
                break
            log_info(f"Nested depth {nd}: memeriksa {len(candidates)} dokumen/spreadsheet...")
            with ThreadPoolExecutor(max_workers=min(args.threads, 8)) as ex:
                fut_map = {ex.submit(extract_nested_from_drive, rec, 6): rec for rec in candidates[:60]}
                for fut in as_completed(fut_map):
                    parent = fut_map[fut]
                    inspected_ids.add(parent["id"])
                    try:
                        nested_list = fut.result()
                    except Exception:
                        nested_list = []
                    for np in nested_list:
                        add_drive_link(
                            np,
                            source_url=parent["link"],
                            method=f"NESTED(d{nd})",
                            context=f"Found inside {parent['type']} ({parent['id']})",
                        )

    # ================= PHASE 2.8 =================
    if not args.no_verify_origin and found_order:
        orphans = []
        with lock:
            for k in found_order:
                rec = found_records[k]
                if rec["truncated"] or not rec["id"] or len(rec["id"]) < 20:
                    continue
                has_domain_source = any(is_target_host(s, base_domain) for s in rec["sources"])
                if not has_domain_source:
                    orphans.append(rec)
        orphans = orphans[:args.max_verify]
        if orphans:
            print()
            log_info(f"Phase 2.8: Reverse lookup Affected URL untuk {len(orphans)} link orphan (direct/nested)...")

            def reverse_lookup(rec):
                token = rec["id"]
                q_list = [
                    f'site:{base_domain} "{token}"',
                    f'site:{base_domain} "{rec["link"]}"',
                ]
                found_pages = []
                for q in q_list:
                    with ThreadPoolExecutor(max_workers=3) as ex:
                        futs = [
                            ex.submit(search_google_pages, q, 5),
                            ex.submit(search_bing_pages, q, 5),
                            ex.submit(search_ddg_lite, q, 5),
                        ]
                        for f in as_completed(futs):
                            try:
                                res = f.result()
                            except Exception:
                                res = []
                            for it in res:
                                pu = it.get("page", "")
                                sn = it.get("snippet", "")
                                if not pu:
                                    continue
                                if is_target_host(pu, base_domain):
                                    found_pages.append(pu)
                                    enqueue_crawl(pu, depth=0)
                                elif (token in pu or token in sn or rec["link"] in sn) and is_target_host(pu, base_domain):
                                    found_pages.append(pu)
                    if found_pages:
                        break
                return rec, sorted(set(found_pages))

            with ThreadPoolExecutor(max_workers=min(args.threads, 6)) as ex:
                fut_map = {ex.submit(reverse_lookup, rec): rec for rec in orphans}
                for fut in as_completed(fut_map):
                    rec = fut_map[fut]
                    try:
                        _, hits = fut.result()
                    except Exception:
                        hits = []
                    if hits:
                        with lock:
                            for h in hits:
                                rec["sources"].add(h)
                            rec["methods"].add("VERIFY_ORIGIN")
                        log_ok(f"Origin ditemukan untuk {rec['link'][:60]}... -> {hits[0]}")

    # ================= SUPERSEDED TRUNCATED =================
    full_ids = [
        rec["id"] for rec in found_records.values()
        if not rec["truncated"] and rec.get("id") and len(rec["id"]) >= 25
    ]
    for k, rec in found_records.items():
        if rec["truncated"] and rec.get("id") and len(rec["id"]) >= 3:
            for fid in full_ids:
                if fid.startswith(rec["id"]):
                    rec["superseded_by"] = fid
                    for fk, frec in found_records.items():
                        if not frec["truncated"] and frec.get("id") == fid:
                            frec["sources"].update(rec["sources"])
                            frec["methods"].update(rec["methods"])
                            frec["contexts"].update(rec["contexts"])
                            break
                    break

    if not found_order:
        print()
        log_fail("0 link Google Drive/Docs ditemukan.")
        sys.exit(1)

    # ================= PHASE 3 =================
    if args.check:
        print()
        to_check = [found_records[k] for k in found_order]
        log_info(f"Phase 3: Cek status akses ({len(to_check)} link, {args.threads} threads)...")

        def do_check(rec):
            if rec["truncated"] or not rec["id"] or len(rec["id"]) < 20:
                return rec, "N/A", "TRUNCATED"
            code, label = check_access(rec["link"], 8)
            return rec, code, label

        with ThreadPoolExecutor(max_workers=args.threads) as ex:
            fut_map = {ex.submit(do_check, rec): rec for rec in to_check}
            for fut in as_completed(fut_map):
                rec, code, label = fut.result()
                rec["code"] = code
                rec["access"] = label
                print("   " + format_line(rec["link"], label), flush=True)

    # ================= SAVE OUTPUTS =================
    out_file = Path(args.output or f"gdrive_{base_domain.replace('.', '_')}.txt")
    poc_txt = Path(f"poc_{base_domain.replace('.', '_')}.txt")
    poc_json = Path(f"poc_{base_domain.replace('.', '_')}.json")

    active_recs = []
    superseded_recs = []
    for k in found_order:
        rec = found_records[k]
        if rec.get("superseded_by"):
            superseded_recs.append(rec)
        else:
            active_recs.append(rec)

    public_recs = [r for r in active_recs if r["access"] == "PUBLIC"]
    restricted_recs = [r for r in active_recs if r["access"] == "RESTRICTED"]
    unknown_recs = [r for r in active_recs if r["access"] not in ("PUBLIC", "RESTRICTED", "TRUNCATED")]
    truncated_recs = [r for r in active_recs if r["truncated"] or r["access"] == "TRUNCATED"]

    with open(out_file, "w", encoding="utf-8") as f:
        for r in active_recs:
            if not r["truncated"]:
                f.write(r["link"] + "\n")
        for r in active_recs:
            if r["truncated"]:
                f.write(r["link"] + "\n")

    checked_file = None
    if args.check:
        checked_file = out_file.with_name(out_file.stem + "_checked.txt")
        with open(checked_file, "w", encoding="utf-8") as f:
            for r in active_recs:
                f.write(f"[{r['access']:^10}] {r['link']}\n")

    def resolve_source_display(rec):
        domain_sources = sorted(s for s in rec["sources"] if is_target_host(s, base_domain))
        drive_sources = sorted(s for s in rec["sources"] if is_drive_host(s))
        lines = []
        for s in domain_sources:
            lines.append(("AFFECTED URL", s))
        for s in drive_sources:
            lines.append(("NESTED SOURCE", s))
            for k, pr in found_records.items():
                if not pr["truncated"] and (pr["link"] == s or (pr["id"] and pr["id"] in s)):
                    p_domain = sorted(x for x in pr["sources"] if is_target_host(x, base_domain))
                    for pd in p_domain:
                        lines.append(("  PARENT ORIGIN", pd))
                    break
        if not lines:
            lines.append(("AFFECTED URL", "(Direct Google Index / no public page reference found)"))
        return lines

    with open(poc_txt, "w", encoding="utf-8") as f:
        f.write("=" * 78 + "\n")
        f.write("  GDRIVE / DOCS / SHEETS EXPOSURE - PoC REPORT\n")
        f.write("  Generated by: BayzOzora GDrive Dork Scanner\n")
        f.write("=" * 78 + "\n")
        f.write(f"Target Domain : {base_domain}\n")
        f.write(f"Scan Time     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Total Links   : {len(active_recs)} active ({len(superseded_recs)} superseded truncated)\n")
        if args.check:
            f.write(f"  PUBLIC      : {len(public_recs)}\n")
            f.write(f"  RESTRICTED  : {len(restricted_recs)}\n")
            f.write(f"  UNKNOWN     : {len(unknown_recs)}\n")
            f.write(f"  TRUNCATED   : {len(truncated_recs)}\n")
        f.write("=" * 78 + "\n\n")

        def write_section(title, recs):
            if not recs:
                return
            f.write(f"{title}\n")
            f.write("-" * 78 + "\n")
            for i, r in enumerate(recs, 1):
                f.write(f"[{i:02d}] STATUS       : {r['access']}" + (f" (HTTP {r['code']})" if r['code'] and r['code'] != 'N/A' else "") + "\n")
                f.write(f"     DRIVE LINK   : {r['link']}\n")
                f.write(f"     TYPE / ID    : {r['type']} / {r['id'] or '-'}" + (" [TRUNCATED]" if r['truncated'] else "") + "\n")
                for label, val in resolve_source_display(r):
                    f.write(f"     {label:<13}: {val}\n")
                if r["methods"]:
                    f.write(f"     METHOD       : {' ; '.join(sorted(r['methods']))}\n")
                if r["contexts"]:
                    ctx = list(sorted(r["contexts"]))[0]
                    f.write(f"     CONTEXT      : {ctx}\n")
                f.write("-" * 78 + "\n")
            f.write("\n")

        write_section("[+] PUBLIC / ACCESSIBLE LINKS (PRIORITY FOR CSIRT REPORT)", public_recs)
        write_section("[!] RESTRICTED / NEED LOGIN LINKS", restricted_recs)
        write_section("[?] UNKNOWN / UNCHECKED LINKS", unknown_recs)
        write_section("[~] TRUNCATED / PARTIAL LINKS (Snippet UI artifacts - manual review)", truncated_recs)

        if superseded_recs:
            f.write("[x] SUPERSEDED TRUNCATED LINKS (Digabung ke link penuh)\n")
            f.write("-" * 78 + "\n")
            for r in superseded_recs:
                f.write(f"    {r['link']}  -> superseded by full ID {r.get('superseded_by')}\n")
            f.write("\n")

        f.write("[*] SUMMARY BY AFFECTED HOST\n")
        f.write("-" * 78 + "\n")
        host_counts = {}
        for r in active_recs:
            for s in r["sources"]:
                if is_target_host(s, base_domain):
                    h = urlparse(s).netloc.lower()
                    host_counts[h] = host_counts.get(h, 0) + 1
        if host_counts:
            for h, cnt in sorted(host_counts.items(), key=lambda x: -x[1]):
                f.write(f"    {h:<45} : {cnt} link(s)\n")
        else:
            f.write("    (Tidak ada source domain yang tertangkap / semua direct index)\n")
        f.write("=" * 78 + "\n")

    json_data = []
    for k in found_order:
        r = found_records[k]
        if r.get("superseded_by"):
            continue
        json_data.append({
            "link": r["link"],
            "type": r["type"],
            "id": r["id"],
            "truncated": r["truncated"],
            "access": r["access"],
            "code": r["code"],
            "sources": sorted(r["sources"]),
            "methods": sorted(r["methods"]),
            "contexts": sorted(r["contexts"]),
        })
    with open(poc_json, "w", encoding="utf-8") as f:
        json.dump(json_data, f, indent=2, ensure_ascii=False)

    print()
    log_ok(f"Total link aktif           : {C_BOLD}{len(active_recs)}{C_RESET} (+{len(superseded_recs)} truncated superseded)")
    if args.check:
        log_ok(f"PUBLIC                     : {C_GREEN}{len(public_recs)}{C_RESET}")
        log_ok(f"RESTRICTED                 : {C_RED}{len(restricted_recs)}{C_RESET}")
        log_ok(f"UNKNOWN                    : {C_YELLOW}{len(unknown_recs)}{C_RESET}")
        log_ok(f"TRUNCATED                  : {C_MAGENTA}{len(truncated_recs)}{C_RESET}")
    log_ok(f"Simple link list (.txt)    : {C_BOLD}{out_file}{C_RESET}")
    if checked_file:
        log_ok(f"Checked list (.txt)        : {C_BOLD}{checked_file}{C_RESET}")
    log_ok(f"PoC report (.txt)          : {C_BOLD}{poc_txt}{C_RESET}")
    log_ok(f"PoC machine-readable (.json): {C_BOLD}{poc_json}{C_RESET}")


if __name__ == "__main__":
    main()