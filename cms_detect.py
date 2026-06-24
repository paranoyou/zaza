#!/usr/bin/env python3
"""
cms-detect — Identify whether websites run WordPress, Joomla, or neither.

Give it a list of websites (as arguments, from a file, or on stdin). It fetches
each site, fingerprints the CMS from the HTML markup, HTTP headers, and a few
well-known endpoints, then sorts the URLs into separate text files:

    wordpress.txt   sites detected as WordPress
    joomla.txt      sites detected as Joomla
    none.txt        sites that are reachable but neither WordPress nor Joomla
    errors.txt      sites that could not be reached (with the reason)

Standard library only — no third-party dependencies.

Examples:
    python cms_detect.py example.com blog.example.org
    python cms_detect.py -i sites.txt
    python cms_detect.py -i sites.txt -o results/ -t 20 --timeout 8
    cat sites.txt | python cms_detect.py
"""

from __future__ import annotations

import argparse
import concurrent.futures
import gzip
import re
import socket
import ssl
import sys
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, TextIO, Tuple
from urllib.parse import urlsplit, urlunsplit


# ── Exit codes ───────────────────────────────────────────────────────────────
EXIT_OK    = 0
EXIT_ERROR = 2


# ── Network defaults ─────────────────────────────────────────────────────────
DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    # Ask for an uncompressed body so we never have to fight gzip/deflate.
    "Accept-Encoding": "identity",
    "Accept-Language": "en-US,en;q=0.9",
}
DEFAULT_MAX_BYTES = 50_000  # CMS fingerprints live in the <head>/early HTML,
                            # so we never need to download the rest of the page.
MAX_BYTES = DEFAULT_MAX_BYTES   # runtime value; overridable via --max-bytes


# ── Detection signatures (matched against the homepage markup) ───────────────
# label, compiled regex. "meta generator" hits are treated as high confidence.
WORDPRESS_BODY_SIGS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("meta generator", re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress', re.I)),
    ("wp-content path", re.compile(r'/wp-content/', re.I)),
    ("wp-includes path", re.compile(r'/wp-includes/', re.I)),
    ("wp-json REST link", re.compile(r'/wp-json', re.I)),
    ("wp-emoji/embed script", re.compile(r'wp-emoji|wp-embed', re.I)),
]

JOOMLA_BODY_SIGS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("meta generator", re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Joomla', re.I)),
    ("/media/jui path", re.compile(r'/media/jui/', re.I)),
    ("/media/system/js path", re.compile(r'/media/system/js/', re.I)),
    ("com_ component", re.compile(r'option=com_|/components/com_|/media/com_', re.I)),
    ("Joomla JS API", re.compile(r'Joomla\.(JText|Router|submitform|Core|Event)', re.I)),
    ("/templates/system path", re.compile(r'/templates/system/', re.I)),
]

# Fallback probes, only hit when the homepage is inconclusive.
# path, regex the body must match, human label. A hit requires HTTP 200.
WORDPRESS_PROBES: List[Tuple[str, "re.Pattern[str]"]] = [
    ("/wp-login.php", re.compile(r'user_login|name=["\']log["\']|wp-submit', re.I)),
    ("/wp-json/",     re.compile(r'"namespaces"|"routes"|api\.w\.org', re.I)),
]
JOOMLA_PROBES: List[Tuple[str, "re.Pattern[str]"]] = [
    ("/administrator/",             re.compile(r'mod-login|com_login|option=com_|Joomla', re.I)),
    ("/language/en-GB/en-GB.xml",   re.compile(r'Joomla', re.I)),
]


# ── Result model ─────────────────────────────────────────────────────────────
@dataclass
class Result:
    url: str                                  # final URL actually reached
    cms: str                                  # wordpress | joomla | none | error
    confidence: str = ""                      # high | medium | low | ""
    evidence: List[str] = field(default_factory=list)
    error: Optional[str] = None


def _confidence(evidence: List[str]) -> str:
    if any("meta generator" in e for e in evidence):
        return "high"
    if len(evidence) >= 2:
        return "medium"
    if evidence:
        return "low"
    return ""


_CONF_RANK = {"high": 3, "medium": 2, "low": 1, "": 0}


# ── HTTP helpers ─────────────────────────────────────────────────────────────
def build_opener(insecure: bool) -> urllib.request.OpenerDirector:
    """Build one opener for the whole run. Sharing it across threads avoids
    rebuilding the (expensive) SSL context on every single request."""
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))


def _is_timeout(exc: BaseException) -> bool:
    if isinstance(exc, socket.timeout):
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, socket.timeout):
        return True
    return "timed out" in str(exc).lower()


def _decode(raw: bytes, headers) -> str:
    enc = (headers.get("Content-Encoding") or "").lower()
    if "gzip" in enc:
        try:
            raw = gzip.decompress(raw)
        except OSError:
            pass
    charset = "utf-8"
    m = re.search(r"charset=([\w-]+)", headers.get("Content-Type", ""), re.I)
    if m:
        charset = m.group(1)
    try:
        return raw.decode(charset, errors="ignore")
    except LookupError:
        return raw.decode("utf-8", errors="ignore")


def _open(url: str, opener: urllib.request.OpenerDirector, timeout: float
          ) -> Tuple[int, "object", str, str]:
    """Fetch a URL. Returns (status, headers, body, final_url).

    A 4xx/5xx response still yields its body (via HTTPError) so we can
    fingerprint error pages too. Raises on connection-level failures.
    """
    req = urllib.request.Request(url, headers=DEFAULT_HEADERS)
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        resp = e  # HTTPError behaves like a response: .read(), .headers, .code
    with resp:
        raw = resp.read(MAX_BYTES)
        status = getattr(resp, "status", None) or getattr(resp, "code", 0) or 0
        return status, resp.headers, _decode(raw, resp.headers), resp.geturl()


def _safe_open(url: str, opener: urllib.request.OpenerDirector, timeout: float
               ) -> Optional[Tuple[int, "object", str, str]]:
    try:
        return _open(url, opener, timeout)
    except Exception:
        return None


def _candidate_urls(raw: str) -> List[str]:
    """Expand a bare host into https/http candidates; keep explicit schemes."""
    raw = raw.strip().rstrip("/")
    if re.match(r"^https?://", raw, re.I):
        return [raw]
    return ["https://" + raw, "http://" + raw]


def _origin(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "", "", ""))


# ── Fingerprinting ───────────────────────────────────────────────────────────
def _scan_markup(body: str, headers) -> Tuple[List[str], List[str]]:
    wp = [label for label, rx in WORDPRESS_BODY_SIGS if rx.search(body)]
    jo = [label for label, rx in JOOMLA_BODY_SIGS if rx.search(body)]

    link = headers.get("Link", "") or ""
    if "api.w.org" in link:
        wp.append("Link: rel api.w.org header")
    if "xmlrpc.php" in (headers.get("X-Pingback", "") or ""):
        wp.append("X-Pingback header")

    return wp, jo


def _probe(origin: str, opener: urllib.request.OpenerDirector, timeout: float
           ) -> Tuple[List[str], List[str]]:
    # Fire every probe concurrently — they target one host, so the whole batch
    # costs roughly a single round-trip instead of up to four in sequence.
    tasks = [("wp", origin + path, rx) for path, rx in WORDPRESS_PROBES] + \
            [("jo", origin + path, rx) for path, rx in JOOMLA_PROBES]
    wp: List[str] = []
    jo: List[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        futs = {pool.submit(_safe_open, url, opener, timeout): (fam, url, rx)
                for fam, url, rx in tasks}
        for fut in concurrent.futures.as_completed(futs):
            fam, url, rx = futs[fut]
            r = fut.result()
            if r and r[0] == 200 and rx.search(r[2]):
                (wp if fam == "wp" else jo).append(f"probe {urlsplit(url).path}")
    return wp, jo


def detect(raw_url: str, opener: urllib.request.OpenerDirector,
           timeout: float, do_probe: bool) -> Result:
    # Try each candidate scheme until one connects. A timeout on https means
    # http would almost certainly time out too, so don't pay for it twice.
    fetched: Optional[Tuple[int, object, str, str]] = None
    last_err: Optional[str] = None
    for candidate in _candidate_urls(raw_url):
        try:
            fetched = _open(candidate, opener, timeout)
            break
        except Exception as e:  # noqa: BLE001 — report any failure verbatim
            last_err = f"{type(e).__name__}: {e}"
            if _is_timeout(e):
                break

    if fetched is None:
        return Result(url=raw_url, cms="error", error=last_err or "unreachable")

    _status, headers, body, final_url = fetched
    wp, jo = _scan_markup(body, headers)

    if not wp and not jo and do_probe:
        pw, pj = _probe(_origin(final_url), opener, timeout)
        wp += pw
        jo += pj

    # Decide. If both families matched (rare), the stronger signal wins.
    wp_conf, jo_conf = _confidence(wp), _confidence(jo)
    wp_score = (_CONF_RANK[wp_conf], len(wp))
    jo_score = (_CONF_RANK[jo_conf], len(jo))

    if not wp and not jo:
        return Result(url=final_url, cms="none")
    if wp_score >= jo_score:
        ev = wp + ([f"also matched Joomla: {', '.join(jo)}"] if jo else [])
        return Result(url=final_url, cms="wordpress", confidence=wp_conf, evidence=ev)
    ev = jo + ([f"also matched WordPress: {', '.join(wp)}"] if wp else [])
    return Result(url=final_url, cms="joomla", confidence=jo_conf, evidence=ev)


# ── Output ───────────────────────────────────────────────────────────────────
OUTPUT_FILES = {
    "wordpress": "wordpress.txt",
    "joomla":    "joomla.txt",
    "none":      "none.txt",
    "error":     "errors.txt",
}

TAGS = {
    "wordpress": "WORDPRESS",
    "joomla":    "JOOMLA   ",
    "none":      "none     ",
    "error":     "ERROR    ",
}


def _read_targets(args: argparse.Namespace) -> List[str]:
    seen: set[str] = set()
    targets: List[str] = []

    def add(line: str) -> None:
        line = line.strip()
        if not line or line.startswith("#"):
            return
        if line not in seen:
            seen.add(line)
            targets.append(line)

    for t in args.targets:
        add(t)
    if args.input:
        for line in Path(args.input).read_text(encoding="utf-8", errors="ignore").splitlines():
            add(line)
    if not args.targets and not args.input and not sys.stdin.isatty():
        for line in sys.stdin:
            add(line)

    return targets


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="cms-detect",
        description="Detect whether websites run WordPress, Joomla, or neither.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Targets may be given as arguments, via -i/--input (one per line, "
            "'#' comments allowed), or piped on stdin.\n\n"
            "Results are written to wordpress.txt, joomla.txt, none.txt and "
            "errors.txt in the output directory."
        ),
    )
    p.add_argument("targets", nargs="*", metavar="URL",
                   help="One or more websites (e.g. example.com or https://example.com)")
    p.add_argument("-i", "--input", metavar="FILE",
                   help="Read targets from FILE (one per line)")
    p.add_argument("-o", "--output-dir", default=".", metavar="DIR",
                   help="Directory for the output text files (default: current dir)")
    p.add_argument("-t", "--threads", type=int, default=30, metavar="N",
                   help="Number of concurrent workers (default: 30)")
    p.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS",
                   help="Per-request timeout in seconds (default: 10)")
    p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, metavar="N",
                   help=f"Max bytes to read per page (default: {DEFAULT_MAX_BYTES})")
    p.add_argument("--no-probe", action="store_true",
                   help="Skip deep endpoint probing; rely on the homepage only")
    p.add_argument("--insecure", action="store_true",
                   help="Do not verify TLS certificates (useful for self-signed sites)")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="Suppress the per-site progress lines")
    args = p.parse_args(argv)

    global MAX_BYTES
    MAX_BYTES = args.max_bytes

    targets = _read_targets(args)
    if not targets:
        print("[!] No targets given. Pass URLs as arguments, use -i FILE, or "
              "pipe them on stdin.", file=sys.stderr)
        return EXIT_ERROR

    out_dir = Path(args.output_dir)
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print(f"[!] Cannot create output directory: {e}", file=sys.stderr)
        return EXIT_ERROR

    # Open all output files up front (truncating any previous run).
    handles: Dict[str, TextIO] = {}
    try:
        for cms, name in OUTPUT_FILES.items():
            handles[cms] = (out_dir / name).open("w", encoding="utf-8")
    except OSError as e:
        for h in handles.values():
            h.close()
        print(f"[!] Cannot open output file: {e}", file=sys.stderr)
        return EXIT_ERROR

    counts: Dict[str, int] = {cms: 0 for cms in OUTPUT_FILES}
    lock = threading.Lock()

    def handle(res: Result) -> None:
        with lock:
            counts[res.cms] += 1
            fh = handles[res.cms]
            if res.cms == "error":
                fh.write(f"{res.url}\t{res.error}\n")
            else:
                fh.write(f"{res.url}\n")
            fh.flush()
            if not args.quiet:
                detail = res.error if res.cms == "error" else \
                    (f"{res.confidence}: {', '.join(res.evidence)}" if res.evidence else "")
                suffix = f"  ({detail})" if detail else ""
                print(f"[{TAGS[res.cms]}] {res.url}{suffix}", file=sys.stderr, flush=True)

    if not args.quiet:
        print(f"[*] Checking {len(targets)} site(s) with {args.threads} worker(s)…",
              file=sys.stderr)

    opener = build_opener(args.insecure)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
            futures = [
                pool.submit(detect, t, opener, args.timeout, not args.no_probe)
                for t in targets
            ]
            for fut in concurrent.futures.as_completed(futures):
                handle(fut.result())
    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
    finally:
        for h in handles.values():
            h.close()

    print(
        f"\nDone — WordPress: {counts['wordpress']} | Joomla: {counts['joomla']} | "
        f"none: {counts['none']} | errors: {counts['error']}\n"
        f"Output written to: {out_dir.resolve()}",
        file=sys.stderr,
    )
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
