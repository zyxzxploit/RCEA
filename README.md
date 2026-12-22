<div align="center">

# RCEA — Remote Code Execution Anything

**Wolfmask Security Team (WST)**

Terminal-based scanner & exploitation framework untuk authorized pentest, lab lokal, CTF, dan edukasi.

<br>

![Status](https://img.shields.io/badge/status-active-brightgreen)
![Version](https://img.shields.io/badge/version-2.0.0-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Authorized](https://img.shields.io/badge/use-authorized%20pentest%20only-red)

</div>

> ⚠️ **Disclaimer** — Penggunaan terhadap sistem tanpa izin tertulis adalah ilegal. Penulis tidak bertanggung jawab atas penyalahgunaan.

---

## ✨ Features

- **9 plugin** — command injection (GET/POST/PUT/PATCH/DELETE/JSON/header), eval injection (Python/PHP/Node/Ruby/Java), SSTI (Jinja2/Twig/Freemarker/SpEL/Velocity), LFI → log poisoning, SQLi → RCE (MySQL/MSSQL/Postgres), deserialization (Python/Java/PHP), SSRF (internal/metadata/gopher/dict), XXE (file read/OOB), XSS (reflected).
- **Flexible request** — `--method`, `--extra-field`, `--json-body`, `--content-type` buat DVWA / API JSON / form PHP klasik.
- **WAF-aware** — deteksi Cloudflare/WAF block, adaptive rate limiting, exponential backoff, UA rotation, proxy rotation.
- **Multi-vector shell** — `upload`, `download`, `revshell`, `persistence`, `harvest`, `pivot`.
- **Reporting** — JSON, CSV, Markdown.
- **Resume** — SQLite state DB (`--db`, `--resume`).
- **Interactive mode** — `--int` buat input URL manual.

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

### Install Ke System

```bash
chmod +x install.sh
./install.sh
```

Installer akan:

- Detect Termux / Linux / macOS
- `pip install -r requirements.txt` (fallback ke `.venv` kalau gagal)
- `chmod +x rcea.py` + copy ke `$PREFIX/bin` / `/usr/local/bin` / `~/.local/bin`
- Verify `rcea --version`

Setelah install:

```bash
rcea -h
rcea --list-plugins
```

### One Liner Installer

```bash
curl -sfSL https://raw.githubusercontent.com/zyxzxploit/RCEA/master/install.sh | bash
```

> 💡 Mau lihat dulu isi script sebelum dijalankan? Pakai dua langkah:
>
> ```bash
> curl -sfSL https://raw.githubusercontent.com/zyxzxploit/RCEA/master/install.sh -o install.sh
> less install.sh
> bash install.sh
> ```

## 🛠️ Usage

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

# DVWA command injection (POST form + Submit=Submit)
python rcea.py -u http://dvwa.local/vulnerabilities/exec/ \
  --plugin cmdinj --method POST --param ip \
  --extra-field Submit=Submit -v

# API JSON command injection
python rcea.py -u http://api.local/api/exec \
  --plugin cmdinj --method POST --param cmd \
  --json-body '{"host":"x","cmd":"y"}' -v

# Manual cf_clearance + proxy rotasi
python rcea.py -u https://target.com \
  --cookie cf_clearance=xxx \
  --user-agent 'Mozilla/5.0 ...' \
  --proxy-file proxies.txt \
  --evasion stealth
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

Setelah finding ketemu dan masuk `RCEA-Shell#`:

| Command                     | Description                    |
|-----------------------------|--------------------------------|
| `exit` / `quit`             | Keluar shell                   |
| `recheck`                   | Cek target masih hidup         |
| `upload <local> <remote>`   | Upload file via base64         |
| `download <remote> <local>` | Download file via base64       |
| `revshell <host> <port>`    | Kirim reverse shell one-liner  |
| `persistence`               | Cron / bashrc / systemd        |
| `harvest`                   | Env, bash_history, passwd, ssh |
| `pivot <port>`              | SSH -R / socat tunnel          |

Detail lengkap ada di [docs/SHELL_COMMANDS.md](docs/SHELL_COMMANDS.md).

## 🛡️ WAF / Cloudflare

| Flag                        | Description                                 |
|-----------------------------|---------------------------------------------|
| `--evasion stealth`         | UA rotation + request jitter                |
| `--max-retries <N>`         | Retry attempts on WAF block (default: 4)    |
| `--max-backoff <SEC>`       | Max backoff seconds (default: 60)           |
| `--proxy-file <FILE>`       | Rotate proxy per request                    |
| `--no-adaptive`             | Disable adaptive rate limit                 |
| `--cookie cf_clearance=xxx` | Manual CF clearance cookie                  |
| `--user-agent <UA>`         | Override User-Agent                         |
| `--method POST`             | POST form — sering lolos GET-based WAF rule |
| `--extra-field Submit=Submit` | Field wajib form PHP klasik               |

Block detection: 429, 503 Cloudflare, 403 WAF, 200 challenge page (`Just a moment`, `cf-chl-`, `__cf_chl_`).

## 🚦 Exit Codes

| Code | Meaning          |
|------|------------------|
| 0    | Vuln found       |
| 1    | Target not alive |
| 2    | Argument error   |
| 3    | No vuln          |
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

## 📁 Struktur

```
rcea/
├── LICENSE
├── README.md
├── db/
│   ├── endpoints.ewf.txt   # wordlist endpoint
│   └── params.txt          # wordlist parameter
├── docs/
│   └── SHELL_COMMANDS.md   # referensi shell commands
├── install.sh              # auto installer
├── rcea.py                 # main script
└── requirements.txt        # dependencies
```

## ⚠️ Known Limitations

- Stored XSS & DOM XSS belum diimplementasi (butuh headless browser)
- OOB listener belum built-in — pakai `--oob-host` (interact.sh / Burp Collaborator)
- XXE blind butuh DTD server eksternal
- Cloudflare Turnstile / JS challenge butuh browser (Playwright) — belum ada
- `--ewf` wordlist di mode `-u` belum kepakai (cuma di `--int`)
- `db/` path relatif ke CWD, bukan ke lokasi script
- CSRF token extraction belum ada — kalau form butuh `user_token`, pakai `--extra-field user_token=xxx` manual

## ❓ FAQ

<details>
<summary><b>Kenapa target di belakang Cloudflare balik "Target not alive"?</b></summary>

`is_alive()` cek redirect. Kalau target redirect ke `/login` + CF challenge, coba `--evasion stealth` + `--cookie cf_clearance=...`. Kalau masih block, itu CF bot fight — perlu `curl_cffi` / Playwright.

</details>

<details>
<summary><b>`--ewf` nggak jalan di mode `-u`?</b></summary>

Betul, wordlist cuma dipakai di `--int` (prompt). Di `-u`, plugin pakai `ENDPOINTS` hardcoded.

</details>

<details>
<summary><b>Bisa jalan di Windows?</b></summary>

Via WSL. Native Windows belum dites.

</details>

<details>
<summary><b>Kenapa `rcea` nggak ketemu setelah install?</b></summary>

`~/.local/bin` belum di PATH. Tambah `export PATH="$HOME/.local/bin:$PATH"` di `.bashrc`.

</details>
<details>
<summary><b>Gimana scan DVWA yang butuh POST + Submit=Submit?</b></summary>

Pakai `--method POST`, `--param ip`, `--extra-field Submit=Submit`:

```bash
python rcea.py -u http://dvwa.local/vulnerabilities/exec/ \
  --plugin cmdinj --method POST --param ip \
  --extra-field Submit=Submit -v
```
Kalau form butuh CSRF token, tambah --extra-field user_token=xxx (extract manual dari halaman form).

</details>
```

## 🗺️ Roadmap

- [ ] Stored XSS
- [ ] DOM XSS (Playwright)
- [ ] OOB listener built-in
- [ ] curl_cffi / cloudscraper integration
- [ ] Unit test + VulnLab fixture
- [ ] Docker image

## 📝 Changelog

<details open>
<summary><b>v2.0.0</b></summary>

- 9 plugin (cmdinj, eval, ssti, lfi, sqli, deser, ssrf, xxe, xss)
- Flexible request: `--method`, `--extra-field`, `--json-body`, `--content-type`
- WAF-aware (is_blocked, adaptive rate, backoff, UA/proxy rotation)
- Multi-vector shell (upload/download/revshell/persistence/harvest/pivot)
- Reporting JSON/CSV/MD
- Resume SQLite
- Interactive mode `--int`
- `install.sh` auto installer

</details>

## 🤝 Contributing

PR welcome untuk:

- Plugin baru (XSS stored, DOM XSS, SSRF blind, dll)
- WAF bypass (curl_cffi, cloudscraper, Playwright)
- Bug fix
- Dokumentasi

Fork → branch → PR. Pastikan test di lab lokal sebelum submit.

## 📄 License

MIT — see [LICENSE](LICENSE) for details.

