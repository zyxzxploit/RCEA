<div align="center">

# RCEA — Remote Code Execution Anything

**Wolfmask Security Team (WST)**

**Language:** English | [Bahasa Indonesia](README-id.md)

Terminal-based scanner & exploitation framework for authorized pentest, local labs, CTF, and education.

<br>

![Status](https://img.shields.io/badge/status-active-brightgreen)
![Version](https://img.shields.io/badge/version-2.0.0-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Authorized](https://img.shields.io/badge/use-authorized%20pentest%20only-red)

</div>

> ⚠️ **Disclaimer** — Using this against systems without written permission is illegal. The author is not responsible for misuse.

---

## ✨ Features

- **9 plugins** — command injection (GET/POST/PUT/PATCH/DELETE/JSON/header), eval injection (Python/PHP/Node/Ruby/Java), SSTI (Jinja2/Twig/Freemarker/SpEL/Velocity), LFI → log poisoning, SQLi → RCE (MySQL/MSSQL/Postgres), deserialization (Python/Java/PHP), SSRF (internal/metadata/gopher/dict), XXE (file read/OOB), XSS (reflected).
- **Flexible request** — `--method`, `--extra-field`, `--json-body`, and `--content-type` for DVWA / JSON APIs / classic PHP forms; applied consistently across plugins (deser/XXE default to POST unless `--method` is explicitly set).
- **WAF-aware** — Cloudflare/WAF block detection, adaptive rate limiting (requests are actually throttled), exponential backoff, UA rotation, proxy rotation (proxy file is used from the first request).
- **Multi-vector shell** — `upload`, `download`, `revshell`, `persistence`, `harvest`, `pivot`.
- **Reporting** — JSON (sensitive config values are redacted), CSV, Markdown.
- **Resume** — SQLite state DB (`--db`, `--resume`) stores target/endpoint queue entries and findings.
- **Wordlist & endpoints** — `--ewf` for endpoint wordlists (all modes), `--endpoint` to scan one exact URL across all plugins.
- **Interactive mode** — `--int` for manual URL input.

## 📋 Requirements

- Python 3.9+
- pip
- Termux / Linux / macOS (Windows via WSL)

## 🚀 Install

### Manual

```bash
git clone https://github.com/zyxzxploit/RCEA.git
cd RCEA
pip install -r requirements.txt
python rcea.py -h
```

### Install To System

```bash
chmod +x install.sh
./install.sh
```

The installer will:

- Detect Termux / Linux / macOS
- Run `pip install -r requirements.txt` (falls back to `.venv` on failure)
- `chmod +x rcea.py` and copy it to `$PREFIX/bin` / `/usr/local/bin` / `~/.local/bin`
- Verify `rcea --version`

After installation:

```bash
rcea -h
rcea --list-plugins
```

### One-Liner Installer

```bash
curl -sfSL https://raw.githubusercontent.com/zyxzxploit/RCEA/master/install.sh | bash
```

> 💡 Want to inspect the script first? Use two steps:
>
> ```bash
> curl -sfSL https://raw.githubusercontent.com/zyxzxploit/RCEA/master/install.sh -o install.sh
> less install.sh
> bash install.sh
> ```

## 🛠️ Usage

```bash
# Show full help / list plugins
python rcea.py -h
python rcea.py --list-plugins

# Scan a single target with all plugins
python rcea.py -u http://127.0.0.1:5000

# Force only the eval plugin
python rcea.py -u http://127.0.0.1:5000 --plugin eval -v

# Only selected plugins (comma-separated, works in every mode)
python rcea.py -u http://127.0.0.1:5000 --plugins cmdinj,xss -v

# Scan one specific endpoint (works for all plugins)
python rcea.py -u http://127.0.0.1:5000 --endpoint /ping --param host

# Use an endpoint wordlist
python rcea.py -u http://127.0.0.1:5000 --ewf db/endpoints.ewf.txt

# Interactive mode
python rcea.py --int

# Multi-target from file + JSON report
python rcea.py -l targets.txt --output-json out.json

# Scan with a state DB, then resume unfinished work
python rcea.py -l targets.txt --db state.db
python rcea.py --resume --db state.db

# Bypass WAF / Cloudflare
python rcea.py -u https://target.com --evasion stealth --max-retries 6

# Manual cf_clearance + proxy rotation
python rcea.py -u https://target.com \
  --cookie cf_clearance=xxx \
  --user-agent 'Mozilla/5.0 ...' \
  --proxy-file proxies.txt \
  --evasion stealth

# DVWA command injection (POST form + Submit=Submit)
python rcea.py -u http://dvwa.local/vulnerabilities/exec/ \
  --plugin cmdinj --method POST --param ip \
  --extra-field Submit=Submit -v

# API JSON command injection
python rcea.py -u http://api.local/api/exec \
  --plugin cmdinj --method POST --param cmd \
  --json-body '{"host":"x","cmd":"y"}' -v
```

## 🔌 Plugins

| Name   | Vector        | Description                                |
|--------|---------------|--------------------------------------------|
| cmdinj | cmd_injection | GET/POST/PUT/PATCH/DELETE/JSON/header command injection |
| eval   | eval          | Python/PHP/Node/Ruby/Java eval injection   |
| ssti   | ssti          | Jinja2/Twig/Freemarker/SpEL/Velocity       |
| lfi    | lfi           | Path traversal → log poisoning RCE         |
| sqli   | sqli          | MySQL/MSSQL/Postgres → RCE                 |
| deser  | deser         | Python pickle / Java / PHP deserialization |
| ssrf   | ssrf          | Internal probe, metadata, gopher/dict      |
| xxe    | xxe           | XML external entity file read / OOB        |
| xss    | xss           | Reflected XSS detection (raw reflection)   |

## 🐚 Shell Commands

After a finding is confirmed and `RCEA-Shell#` opens:

| Command                     | Description                    |
|-----------------------------|--------------------------------|
| `exit` / `quit`             | Leave the shell                |
| `recheck`                   | Check whether the target is still alive |
| `upload <local> <remote>`   | Upload a file via base64       |
| `download <remote> <local>` | Download a file via base64     |
| `revshell <host> <port>`    | Send a reverse shell one-liner |
| `persistence`               | Cron / bashrc / systemd        |
| `harvest`                   | Env, bash_history, passwd, ssh |
| `pivot <port>`              | SSH -R / socat tunnel          |

Full details (in Indonesian): [docs/SHELL_COMMANDS.md](docs/SHELL_COMMANDS.md).

## 🛡️ WAF / Cloudflare

| Flag                        | Description                                 |
|-----------------------------|---------------------------------------------|
| `--evasion stealth`         | UA rotation + request jitter                |
| `--max-retries <N>`         | Retry attempts on WAF block (default: 4)    |
| `--max-backoff <SEC>`       | Max backoff seconds (default: 60)           |
| `--proxy-file <FILE>`       | Rotate proxies per request (used from first request) |
| `--no-adaptive`             | Disable adaptive rate limiting              |
| `--cookie cf_clearance=xxx` | Manual CF clearance cookie                  |
| `--user-agent <UA>`         | Override User-Agent                         |
| `--method POST`             | POST form — often bypasses GET-based WAF rules |
| `--extra-field Submit=Submit` | Required field for classic PHP forms      |

Block detection: 429, Cloudflare 503, 403 WAF, 200 challenge pages (`Just a moment`, `cf-chl-`, `__cf_chl_`).

## 🚦 Exit Codes

| Code | Meaning          |
|------|------------------|
| 0    | Vulnerability found |
| 1    | Target not alive |
| 2    | Argument error   |
| 3    | No vulnerability |
| 130  | SIGINT (Ctrl+C)  |

<details>
<summary><b>📺 Example Output</b></summary>

```
[+] Target alive: http://127.0.0.1:5000 (HTTP 200)
                       Findings
┏━━━┳━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━┓
┃ # ┃ Endpoint         ┃ Vector       ┃ Param  ┃ Severity ┃
┡━━━╇━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━┩
│ 1 │ http://127.0.0.… │ cmd_ping_get │ host   │ high     │
└───┴──────────────────┴──────────────┴────────┴──────────┘
RCEA-Shell# pwd
/data/data/com.termux/files/home
```

</details>

## 📁 Structure

```
rcea/
├── LICENSE
├── README.md
├── README-id.md
├── db/
│   ├── endpoints.ewf.txt   # sample endpoint wordlist
│   └── params.txt          # sample parameter wordlist
├── docs/
│   └── SHELL_COMMANDS.md   # shell command reference (Indonesian)
├── install.sh              # auto installer
├── rcea.py                 # main script
└── requirements.txt        # dependencies
```

## ⚠️ Known Limitations

- Stored XSS & DOM XSS are not implemented yet (needs a headless browser)
- No built-in OOB listener — use `--oob-host` (interact.sh / Burp Collaborator). For SSRF OOB, automatic findings are only reported when the marker appears in-band in the response; verifying blind callbacks still requires your external listener.
- Blind XXE needs an external DTD server
- Cloudflare Turnstile / JS challenge needs a browser (Playwright) — not supported yet
- `--ewf` reads an endpoint wordlist (one endpoint per line). Sample files in `db/` are not loaded automatically — pass the path manually relative to CWD.
- `--resume` requires `--db <file>`, processes pending target/endpoint queue entries, and reloads previous findings into the report.
- MySQL SQLi RCE writes a webshell to `/var/www/html/shell.php` and invokes it via `?c=<cmd>`; the docroot path is still hardcoded.
- No CSRF token extraction yet — if a form needs `user_token`, pass it manually with `--extra-field user_token=xxx`.

## ❓ FAQ

<details>
<summary><b>Why does a Cloudflare-protected target return "Target not alive"?</b></summary>

`is_alive()` checks redirects. If the target redirects to `/login` + a CF challenge, try `--evasion stealth` + `--cookie cf_clearance=...`. If it is still blocked, that is a CF bot fight — you need `curl_cffi` / Playwright.

</details>

<details>
<summary><b>How do I use an endpoint wordlist (`--ewf`)?</b></summary>

The file contains one endpoint per line (blank lines and `#` comments are ignored; a leading `/` is added automatically when missing). It works in every scan mode, including `-u`, `-l`, and `--int`:

```bash
python rcea.py -u http://127.0.0.1:5000 --ewf db/endpoints.ewf.txt
```

</details>

<details>
<summary><b>How do I resume an interrupted scan?</b></summary>

Run the scan with `--db <file>`, then continue with `--resume --db <file>`. Pending target/endpoint queue entries are processed and previous findings are loaded into reports:

```bash
python rcea.py -l targets.txt --db state.db
python rcea.py --resume --db state.db --output-json out.json
```

`--resume` without `--db` exits with an argument error.

</details>

<details>
<summary><b>Can it run on Windows?</b></summary>

Via WSL. Native Windows is not tested yet.

</details>

<details>
<summary><b>Why can't I find `rcea` after installation?</b></summary>

`~/.local/bin` may not be in your PATH. Add `export PATH="$HOME/.local/bin:$PATH"` to `.bashrc`.

</details>

<details>
<summary><b>How do I scan DVWA which needs POST + Submit=Submit?</b></summary>

Use `--method POST`, `--param ip`, and `--extra-field Submit=Submit`:

```bash
python rcea.py -u http://dvwa.local/vulnerabilities/exec/ \
  --plugin cmdinj --method POST --param ip \
  --extra-field Submit=Submit -v
```

If the form needs a CSRF token, add `--extra-field user_token=xxx` (extract it manually from the form page).

</details>

## 🗺️ Roadmap

- [ ] Stored XSS
- [ ] DOM XSS (Playwright)
- [ ] Built-in OOB listener
- [ ] curl_cffi / cloudscraper integration
- [ ] Unit tests + VulnLab fixture
- [ ] Docker image

## 📝 Changelog

<details open>
<summary><b>v2.0.0</b></summary>

- 9 plugins (cmdinj, eval, ssti, lfi, sqli, deser, ssrf, xxe, xss)
- Flexible request: `--method`, `--extra-field`, `--json-body`, `--content-type`
- WAF-aware (is_blocked, adaptive rate, backoff, UA/proxy rotation)
- Multi-vector shell (upload/download/revshell/persistence/harvest/pivot)
- Reporting JSON/CSV/MD
- Resume SQLite
- Interactive mode `--int`
- `install.sh` auto installer
- Bug fixes: proxy rotation, `--max-retries` validation, rate limiting/adaptive throttle, `--plugins`, `--ewf`, `--endpoint` for all plugins, method/form/JSON consistency, MySQL SQLi RCE, SSRF OOB false positive, SQLite queue/resume, multi-thread SQLite lock, Retry-After cap, secret redaction in JSON reports, stealth delay, comments in targets file

</details>

## 🤝 Contributing

PRs are welcome for:

- New plugins (stored XSS, DOM XSS, blind SSRF, etc.)
- WAF bypass (curl_cffi, cloudscraper, Playwright)
- Bug fixes
- Documentation

Fork → branch → PR. Please test against a local lab before submitting.

## 📄 License

MIT — see [LICENSE](LICENSE) for details.
