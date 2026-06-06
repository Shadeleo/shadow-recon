# 🔍 shadow-recon

> OSINT passive reconnaissance tool — by [@shade](https://github.com/shade)

[![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)]()

---

## What it does

`shadow-recon` is a passive OSINT tool that gathers public information about any domain or IP address. No active exploitation — just recon.

```
  _____ _               _                 ____
 / ____| |             | |               |  _ \
| (___ | |__   __ _  __| | _____      __ | |_) | ___  ___ ___  _ __
 \___ \| '_ \ / _` |/ _` |/ _ \ \ /\ / / |  _ < / _ \/ __/ _ \| '_ \
 ____) | | | | (_| | (_| | (_) \ V  V /  | |_) |  __/ (_| (_) | | | |
|_____/|_| |_|\__,_|\__,_|\___/ \_/\_/   |____/ \___|\___\___/|_| |_|
```

---

## Features

| Module | Description |
|--------|-------------|
| `whois_scan` | Domain registration info — registrar, dates, name servers |
| `dns_scan` | A, AAAA, MX, NS, TXT, CNAME records |
| `port_scan` | Fast threaded TCP port scanner with banner grabbing |
| `http_scan` | HTTP headers, security header analysis, tech detection |
| `report` | Generates JSON + styled HTML report with a security score |

---

## Installation

```bash
# Clone the repo
git clone https://github.com/shade/shadow-recon.git
cd shadow-recon

# Install dependencies
pip install -r requirements.txt
```

---

## Usage

```bash
# Basic scan
python shadow_recon.py example.com

# Scan specific ports
python shadow_recon.py example.com -p 22,80,443,8080,8443

# Scan a port range
python shadow_recon.py example.com -p 1-1000

# Save HTML + JSON report
python shadow_recon.py example.com -o reports/example

# Verbose (show closed ports too)
python shadow_recon.py example.com -v
```

---

## Example output

```
[*] WHOIS Lookup
────────────────────────────────────────
  registrar            NameCheap, Inc.
  creation_date        2010-03-15 12:00:00
  expiration_date      2026-03-15 12:00:00
  registrant_country   US

[*] DNS Records
────────────────────────────────────────
  ✓ A       → 93.184.216.34
  ✓ MX      → 10 mail.example.com
  ✓ NS      → ns1.example.com
  ✓ TXT     → v=spf1 include:_spf.google.com ~all

[*] Port Scan (80,443,22)
────────────────────────────────────────
  ✓ Port 22     OPEN   [SSH]   — SSH-2.0-OpenSSH_8.9
  ✓ Port 80     OPEN   [HTTP]
  ✓ Port 443    OPEN   [HTTPS]

[*] HTTP Headers Analysis
────────────────────────────────────────
  Status Code          200
  Server               nginx/1.24
  Final URL            https://example.com/
  Security Headers:
  ✓ Strict-Transport-Security
  ✓ X-Frame-Options
  ⚠ Content-Security-Policy — MISSING
  ⚠ Permissions-Policy — MISSING
```

---

## HTML Report

Running with `-o reports/target` generates a dark-themed HTML report including:

- **Security score** (0–100) based on open ports + missing security headers
- WHOIS details table
- DNS records
- Open ports table with banner info
- Security headers checklist

---

## Project structure

```
shadow-recon/
├── shadow_recon.py       # Main entry point
├── requirements.txt      # Dependencies
├── reports/              # Generated reports (gitignored)
└── modules/
    ├── __init__.py
    ├── whois_scan.py     # WHOIS lookup
    ├── dns_scan.py       # DNS record enumeration
    ├── port_scan.py      # TCP port scanner (threaded)
    ├── http_scan.py      # HTTP headers + security analysis
    └── report.py         # JSON + HTML report generator
```

---

## Legal notice

> This tool is intended for **educational purposes** and **authorized security testing only**.
> Always obtain permission before scanning systems you do not own.
> The author is not responsible for misuse.

---

## Author

Made by **[@shade](https://github.com/shade)** — security researcher & app developer.

---

## License

MIT — free to use, modify, and share.
