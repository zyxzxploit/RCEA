# RCEA — Remote Code Execution Anything

**Wolfmask Security Team (WST)**
Terminal-based scanner & exploitation framework untuk authorized pentest, lab lokal, CTF, dan edukasi.

> ⚠️ **Disclaimer** — Penggunaan terhadap sistem tanpa izin tertulis adalah ilegal. Penulis tidak bertanggung jawab atas penyalahgunaan.

## Features

- **9 plugin** — command injection (GET/POST/JSON/header), eval injection (Python/PHP/Node/Ruby/Java), SSTI (Jinja2/Twig/Freemarker/SpEL/Velocity), LFI → log poisoning, SQLi → RCE (MySQL/MSSQL/Postgres), deserialization (Python/Java/PHP), SSRF (internal/metadata/gopher/dict), XXE (file read/OOB), XSS (reflected).
- **WAF-aware** — deteksi Cloudflare/WAF block, adaptive rate limiting, exponential backoff, UA rotation, proxy rotation.
- **Multi-vector shell** — `upload`, `download`, `revshell`, `persistence`, `harvest`, `pivot`.
- **Reporting** — JSON, CSV, Markdown.
- **Resume** — SQLite state DB (`--db`, `--resume`).
- **Interactive mode** — `--int` buat input URL manual.

## Install

```bash
git clone https://github.com/zyxzxploit/RCEA.git
cd RCEA
pip install -r requirements.txt
```

## Usage

```bash
# Help lengkap
python rcea.py -h
python rcea.py --list-plugins

# Scan single target, semua plugin
python rcea.py -u http://127.0.0.1:5000

# Paksa plugin eval aja
python rcea.py -u http://127.0.0.1:5000 --plugin eval -v

# Mode interaktif
python rcea.py --int

# Multi-target dari file + JSON report
python rcea.py -l targets.txt --output-json out.json

# Bypass WAF / Cloudflare
python rcea.py -u https://target.com --evasion stealth --max-retries 6

# Manual cf_clearance + proxy rotasi
python rcea.py -u https://target.com \
  --cookie cf_clearance=xxx \
  --user-agent 'Mozilla/5.0 ...' \
  --proxy-file proxies.txt \
  --evasion stealth
```

## Plugins

| Name    | Vector         | Description                                     |
|---------|-----------------|-------------------------------------------------|
| cmdinj  | cmd_injection   | GET/POST/JSON/header command injection          |
| eval    | eval            | Python/PHP/Node/Ruby/Java eval injection         |
| ssti    | ssti            | Jinja2/Twig/Freemarker/SpEL/Velocity             |
| lfi     | lfi             | Path traversal → log poisoning RCE               |
| sqli    | sqli            | MySQL/MSSQL/Postgres → RCE                       |
| deser   | deser           | Python pickle / Java / PHP deserialization       |
| ssrf    | ssrf            | Internal probe, metadata, gopher/dict            |
| xxe     | xxe             | XML external entity file read / OOB              |
| xss     | xss             | Reflected XSS detection (raw reflection)         |

## Shell Commands

Setelah finding ketemu dan masuk `RCEA-Shell#`:

| Command                      | Description                      |
|-------------------------------|-----------------------------------|
| `exit` / `quit`               | Keluar shell                      |
| `recheck`                     | Cek target masih hidup            |
| `upload <local> <remote>`     | Upload file via base64            |
| `download <remote> <local>`   | Download file via base64          |
| `revshell <host> <port>`      | Kirim reverse shell one-liner     |
| `persistence`                 | Cron / bashrc / systemd           |
| `harvest`                     | Env, bash_history, passwd, ssh    |
| `pivot <port>`                | SSH -R / socat tunnel             |

## Exit Codes

| Code | Meaning          |
|------|------------------|
| 0    | Vuln found       |
| 1    | Target not alive |
| 2    | Argument error   |
| 3    | No vuln          |
| 130  | SIGINT (Ctrl+C)  |

## Struktur

```
rcea/
├── rcea.py              # main script
├── requirements.txt     # dependencies
├── README.md
├── LICENSE
└── db/
    ├── endpoints.ewf.txt   # wordlist endpoint
    └── params.txt          # wordlist parameter
```

## Legal

Tool ini dibuat untuk:

- Authorized penetration testing
- Lab lokal (VulnLab, DVWA, dll)
- CTF
- Edukasi keamanan

Penggunaan terhadap sistem tanpa izin tertulis = ilegal. Penulis tidak bertanggung jawab atas penyalahgunaan.

