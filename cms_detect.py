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

Scales to millions of domains: input is streamed line-by-line and only a bounded
window of requests is kept in flight, so memory stays flat regardless of list
size. Progress is reported live (count, rate, ETA) and runs are resumable.

Standard library only — no third-party dependencies.

Examples:
    python cms_detect.py example.com blog.example.org
    python cms_detect.py -i sites.txt
    python cms_detect.py -i sites.txt -o results/ -t 50 --timeout 8
    python cms_detect.py -i huge.txt --resume          # continue a crashed run
    zcat domains.gz | python cms_detect.py --no-dedup   # stream a giant list
"""

from __future__ import annotations

import argparse
import concurrent.futures
import gzip
import re
import socket
import ssl
import sys
import time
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
    # Sequential with early-exit. We deliberately avoid spawning a thread pool
    # per site here: at millions of targets that would mean millions of
    # short-lived pools fighting the main worker pool for scheduler time.
    wp: List[str] = []
    for path, rx in WORDPRESS_PROBES:
        r = _safe_open(origin + path, opener, timeout)
        if r and r[0] == 200 and rx.search(r[2]):
            wp.append(f"probe {path}")
            break
    jo: List[str] = []
    for path, rx in JOOMLA_PROBES:
        r = _safe_open(origin + path, opener, timeout)
        if r and r[0] == 200 and rx.search(r[2]):
            jo.append(f"probe {path}")
            break
    return wp, jo


def detect(raw_url: str, opener: urllib.request.OpenerDirector,
           timeout: float, do_probe: bool, retries: int = 0) -> Result:
    # Try each candidate scheme until one connects. A timeout on https means
    # http would almost certainly time out too, so don't pay for it twice.
    # On a connection-level failure, retry the whole site up to `retries` times.
    fetched: Optional[Tuple[int, object, str, str]] = None
    last_err: Optional[str] = None
    for attempt in range(retries + 1):
        for candidate in _candidate_urls(raw_url):
            try:
                fetched = _open(candidate, opener, timeout)
                break
            except Exception as e:  # noqa: BLE001 — report any failure verbatim
                last_err = f"{type(e).__name__}: {e}"
                if _is_timeout(e):
                    break
        if fetched is not None:
            break
        if attempt < retries:
            time.sleep(min(2.0, 0.5 * (attempt + 1)))  # brief backoff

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


class Writer:
    """Owns the four output files. All writing happens on a single thread (the
    collector loop), so no locking is needed. Flushes periodically so a crash
    loses at most `flush_every` lines instead of the whole buffer."""

    def __init__(self, out_dir: Path, append: bool, flush_every: int = 2000):
        mode = "a" if append else "w"
        self.handles: Dict[str, TextIO] = {
            cms: (out_dir / name).open(mode, encoding="utf-8")
            for cms, name in OUTPUT_FILES.items()
        }
        self.counts: Dict[str, int] = {cms: 0 for cms in OUTPUT_FILES}
        self.flush_every = flush_every
        self._pending = 0

    def write(self, res: "Result", target: str) -> None:
        # Record the original input (not the post-redirect URL) so the files
        # match what the user fed in and --resume can match them exactly.
        self.counts[res.cms] += 1
        fh = self.handles[res.cms]
        fh.write(f"{target}\t{res.error}\n" if res.cms == "error" else f"{target}\n")
        self._pending += 1
        if self._pending >= self.flush_every:
            self.flush()

    def flush(self) -> None:
        for fh in self.handles.values():
            fh.flush()
        self._pending = 0

    def close(self) -> None:
        self.flush()
        for fh in self.handles.values():
            fh.close()


def load_completed(out_dir: Path) -> set:
    """For --resume: collect URLs already recorded by a previous run so they can
    be skipped. Holds one short string per completed target in memory."""
    done: set = set()
    for name in OUTPUT_FILES.values():
        path = out_dir / name
        if not path.exists():
            continue
        with path.open(encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    done.add(line.split("\t", 1)[0])
    return done


def iter_targets(args: argparse.Namespace, done: set):
    """Stream targets one at a time so the full list never lives in memory.
    Sources, in order: positional args, --input file, then stdin."""
    seen: Optional[set] = None if args.no_dedup else set()

    def clean(line: str) -> Optional[str]:
        line = line.strip()
        if not line or line.startswith("#"):
            return None
        if line in done:          # already processed in a previous run
            return None
        if seen is not None:
            if line in seen:
                return None
            seen.add(line)
        return line

    for t in args.targets:
        v = clean(t)
        if v:
            yield v
    if args.input:
        with open(args.input, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                v = clean(line)
                if v:
                    yield v
    if not args.targets and not args.input and not sys.stdin.isatty():
        for line in sys.stdin:
            v = clean(line)
            if v:
                yield v


def count_targets(args: argparse.Namespace) -> Optional[int]:
    """Best-effort total for the ETA: a cheap line count that stores nothing.
    Returns None when the total can't be known up front (stdin) or --no-eta."""
    if args.no_eta or (not args.targets and not args.input):
        return None
    total = sum(1 for t in args.targets if t.strip() and not t.strip().startswith("#"))
    if args.input:
        try:
            with open(args.input, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    s = line.strip()
                    if s and not s.startswith("#"):
                        total += 1
        except OSError:
            return None
    return total


def _fmt_secs(s: float) -> str:
    s = int(s)
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return f"{h}:{m:02d}:{sec:02d}"


class Progress:
    """Live progress on stderr. Default: overwrite a single status line
    (count, rate, per-class tally, ETA). --verbose: one line per site.
    --quiet: nothing."""

    def __init__(self, total: Optional[int], quiet: bool, verbose: bool):
        self.total = total
        self.quiet = quiet
        self.verbose = verbose
        self.n = 0
        self.counts: Dict[str, int] = {cms: 0 for cms in OUTPUT_FILES}
        self.t0 = time.monotonic()
        self._last = 0.0

    def update(self, res: "Result", target: str) -> None:
        self.n += 1
        self.counts[res.cms] += 1
        if self.quiet:
            return
        if self.verbose:
            detail = res.error if res.cms == "error" else \
                (f"{res.confidence}: {', '.join(res.evidence)}" if res.evidence else "")
            suffix = f"  ({detail})" if detail else ""
            print(f"[{TAGS[res.cms]}] {target}{suffix}", file=sys.stderr, flush=True)
            return
        now = time.monotonic()
        if now - self._last >= 0.5 or self.n == self.total:
            self._render(now)

    def _render(self, now: float) -> None:
        self._last = now
        elapsed = max(now - self.t0, 1e-6)
        rate = self.n / elapsed
        c = self.counts
        head = f"{self.n:,}"
        if self.total:
            pct = 100.0 * self.n / self.total
            eta = _fmt_secs((self.total - self.n) / rate) if rate > 0 else "?"
            head = f"{self.n:,}/{self.total:,} {pct:4.1f}%  eta {eta}"
        print(f"\r[*] {head} | {rate:,.0f}/s | wp {c['wordpress']:,}  "
              f"jo {c['joomla']:,}  none {c['none']:,}  err {c['error']:,}\033[K",
              end="", file=sys.stderr, flush=True)

    def finish(self) -> None:
        if not self.quiet and not self.verbose and self.n:
            print("", file=sys.stderr)  # newline after the live line


# ── Orchestration ────────────────────────────────────────────────────────────
def run(targets, opener, args, writer: Writer, progress: Progress) -> bool:
    """Bounded producer/consumer: keep only ~2x threads requests in flight,
    pulling the next target as each finishes. Memory stays O(window) no matter
    how many millions of targets are queued. Returns True if interrupted."""
    window = max(args.threads * 2, args.threads + 8)
    it = iter(targets)
    interrupted = False
    exhausted = False

    def submit_next(pool, inflight) -> None:
        nonlocal exhausted
        try:
            t = next(it)
        except StopIteration:
            exhausted = True
            return
        fut = pool.submit(detect, t, opener, args.timeout, not args.no_probe, args.retries)
        inflight[fut] = t

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        inflight: Dict[concurrent.futures.Future, str] = {}
        for _ in range(window):
            if exhausted:
                break
            submit_next(pool, inflight)

        while inflight:
            try:
                done_set, _ = concurrent.futures.wait(
                    inflight, return_when=concurrent.futures.FIRST_COMPLETED)
            except KeyboardInterrupt:
                if not interrupted and not args.quiet:
                    print("\n[!] Stopping — draining in-flight requests…", file=sys.stderr)
                interrupted = True
                exhausted = True  # stop feeding; drain what's already running
                continue
            for fut in done_set:
                t = inflight.pop(fut)
                try:
                    res = fut.result()
                except Exception as e:  # worker-level crash: never drop the row
                    res = Result(url=t, cms="error", error=f"worker error: {e}")
                writer.write(res, t)
                progress.update(res, t)
                if not exhausted:
                    submit_next(pool, inflight)

    return interrupted


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="cms-detect",
        description="Detect whether websites run WordPress, Joomla, or neither.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Targets may be given as arguments, via -i/--input (one per line, "
            "'#' comments allowed), or piped on stdin. Input is streamed and work "
            "is bounded, so it scales to millions of domains in constant memory.\n\n"
            "Results are written to wordpress.txt, joomla.txt, none.txt and "
            "errors.txt in the output directory."
        ),
    )
    p.add_argument("targets", nargs="*", metavar="URL",
                   help="One or more websites (e.g. example.com or https://example.com)")
    p.add_argument("-i", "--input", metavar="FILE",
                   help="Read targets from FILE (one per line; streamed)")
    p.add_argument("-o", "--output-dir", default=".", metavar="DIR",
                   help="Directory for the output text files (default: current dir)")
    p.add_argument("-t", "--threads", type=int, default=30, metavar="N",
                   help="Number of concurrent workers (default: 30)")
    p.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS",
                   help="Per-request timeout in seconds (default: 10)")
    p.add_argument("--retries", type=int, default=0, metavar="N",
                   help="Retry a failed site N times before giving up (default: 0)")
    p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, metavar="N",
                   help=f"Max bytes to read per page (default: {DEFAULT_MAX_BYTES})")
    p.add_argument("--no-probe", action="store_true",
                   help="Skip deep endpoint probing; rely on the homepage only (fastest)")
    p.add_argument("--no-dedup", action="store_true",
                   help="Do not de-duplicate inputs (saves memory on huge lists)")
    p.add_argument("--resume", action="store_true",
                   help="Append to existing output and skip targets already recorded")
    p.add_argument("--no-eta", action="store_true",
                   help="Skip the upfront line count used for the ETA")
    p.add_argument("--insecure", action="store_true",
                   help="Do not verify TLS certificates (useful for self-signed sites)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="Print one line per site instead of the live counter")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="Suppress all progress output")
    args = p.parse_args(argv)

    global MAX_BYTES
    MAX_BYTES = args.max_bytes

    if not args.targets and not args.input and sys.stdin.isatty():
        print("[!] No targets given. Pass URLs as arguments, use -i FILE, or "
              "pipe them on stdin.", file=sys.stderr)
        return EXIT_ERROR

    out_dir = Path(args.output_dir)
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print(f"[!] Cannot create output directory: {e}", file=sys.stderr)
        return EXIT_ERROR

    done: set = set()
    if args.resume:
        done = load_completed(out_dir)
        if not args.quiet:
            print(f"[*] Resume: {len(done):,} target(s) already done — skipping them.",
                  file=sys.stderr)

    try:
        writer = Writer(out_dir, append=args.resume)
    except OSError as e:
        print(f"[!] Cannot open output file: {e}", file=sys.stderr)
        return EXIT_ERROR

    total = count_targets(args)
    if total is not None and args.resume:
        total = max(total - len(done), 0)

    opener = build_opener(args.insecure)
    progress = Progress(total, quiet=args.quiet, verbose=args.verbose)

    if not args.quiet:
        scope = f"{total:,} site(s)" if total is not None else "streamed input"
        print(f"[*] Checking {scope} with {args.threads} worker(s)…", file=sys.stderr)

    interrupted = False
    try:
        interrupted = run(iter_targets(args, done), opener, args, writer, progress)
    finally:
        writer.close()
        progress.finish()

    c = writer.counts
    if interrupted:
        print("[!] Interrupted — partial results saved (re-run with --resume to continue).",
              file=sys.stderr)
    print(
        f"Done — WordPress: {c['wordpress']:,} | Joomla: {c['joomla']:,} | "
        f"none: {c['none']:,} | errors: {c['error']:,}\n"
        f"Output written to: {out_dir.resolve()}",
        file=sys.stderr,
    )
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
