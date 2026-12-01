# ReconX — Reconnaissance Automation Framework

![Python](https://img.shields.io/badge/python-3.9%2B-blue) ![Platform](https://img.shields.io/badge/platform-Linux-lightgrey) ![License](https://img.shields.io/badge/license-MIT-green)

A command-line workflow that organises **authorised** reconnaissance tasks and presents results in a structured, repeatable way. Built with **web application and API security testing** in mind: findings are mapped to the OWASP Top 10 (2021) and OWASP API Security Top 10 (2023).

> ⚠️ **Authorised use only.** ReconX refuses to run without a scope file and re-checks every host against it. Only test systems you own or have written permission to assess.

## Objective
Make reconnaissance tasks and outputs easier to run, review, and document.

## Features
- **Scope enforcement** – mandatory allow-list (domains, IPs, CIDRs); out-of-scope targets and look-alike domains are rejected at every stage.
- **Modular pipeline** – `dns` → `ports` → `http` → `tls` → `web` → `content` → `api` → `nmap`, each stage feeding the next.
- **Subdomain discovery** – threaded wordlist resolution.
- **TCP port scanning** – concurrent connect scan with banner grabbing and rate limiting (`--delay`).
- **HTTP probing** – status, title, server header, missing security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).
- **Optional Nmap integration** – service/version detection parsed from XML when `nmap` is installed.
- **Web checks** – cookie flags (HttpOnly/Secure/SameSite), CORS origin reflection, risky HTTP methods and TRACE, technology disclosure, robots.txt/sitemap/security.txt.
- **Content discovery** – ffuf/dirb-style path discovery with soft-404 filtering and body-signature validation for sensitive files (`.git/HEAD`, `.env`, actuator, phpinfo, backups); custom list via `--paths-wordlist`.
- **API reconnaissance** – finds OpenAPI/Swagger specs, builds an endpoint inventory, flags specs without auth schemes, and safely probes GET endpoints the spec says require auth (broken-authentication indicator). Read-only: GET only, max 20 probes, never follows redirects.
- **OWASP mapping** – every finding carries its OWASP category in the report.
- **TLS analysis** – certificate expiry, self-signed/untrusted chains, hostname mismatch and legacy TLS 1.0/1.1 support on 443/465/993/995/8443.
- **Severity-rated findings** – exposed databases/Telnet/Redis (high), exposed RDP/SMB/FTP and missing HSTS on HTTPS (medium), missing CSP/X-Frame-Options/X-Content-Type-Options (low), plain HTTP and Referrer-Policy (info), with a summary count per run.
- **Custom wordlists** – `--wordlist words.txt` for subdomain discovery.
- **Structured reports** – JSON, Markdown, HTML.
- **Zero dependencies** – Python standard library only.

## Install
```bash
git clone https://github.com/Mxnojx4/ReconX.git && cd ReconX
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Usage
```bash
cp scope.example.txt scope.txt          # edit: list ONLY authorised assets
reconx scope-check 192.168.56.10 --scope scope.txt
reconx run 192.168.56.10 --scope scope.txt --modules dns,ports,http --format json,md,html
reconx run lab.example.local --scope scope.txt --ports 22,80,443,8080 --threads 30 --delay 0.05
```

| Flag | Purpose |
|---|---|
| `--scope` | Required authorised-asset file |
| `--modules` | `dns,ports,http,tls,web,content,api,nmap` (default: all but nmap) |
| `--ports` | Custom port list |
| `--wordlist` | Custom subdomain wordlist |
| `--paths-wordlist` | Custom path list for content discovery |
| `--threads / --timeout / --delay` | Concurrency, socket timeout, rate limiting |
| `--format` | `json,md,html` |

## Sample output (authorised local lab)
```
## Findings
Summary: high 0, medium 0, low 3, info 2
| LOW | Missing Content-Security-Policy header | http://127.0.0.1:8000/ |

## Open ports
| Host | Port | Banner |
| 127.0.0.1 | 8000 | - |

## Web findings
| URL | Status | Title | Missing headers |
| http://127.0.0.1:8000/ | 200 | Directory listing for / | HSTS, CSP, X-Frame-Options, ... |
```
*(Add your own sanitised screenshots from your lab to `docs/screenshots/`.)*

## Architecture
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Limitations
- TCP connect scan only (no SYN/UDP scanning); wordlist DNS discovery only.
- Certificate decoding uses a CPython stdlib helper (no third-party crypto library), so TLS details need CPython.
- HTTP/TLS probes skip TLS verification by design, to observe misconfigured certificates.
- Web/API checks are read-only recon (GET/OPTIONS/TRACE): no payload injection, fuzzing, or authenticated testing. Findings are indicators to verify manually (e.g. in Burp Suite).
- No vulnerability exploitation – reconnaissance and reporting only.

## Roadmap
Authenticated API probing with a supplied token · IDOR/BOLA test helpers · YAML workflow files · CSV export · plugin interface.

## Testing
```bash
pip install pytest && pytest
```
CI runs the tests on Python 3.9 and 3.12 via GitHub Actions (`.github/workflows/tests.yml`).

## Learning outcomes
CLI design, workflow automation, concurrency in Python, and responsible reconnaissance practices.

## License
MIT
