# ReconX — Study Guide (read before interviews)

## 1. 30-second pitch
"ReconX is a Python command-line framework I built to automate the reconnaissance phase of an authorised security assessment. You give it a target and a scope file; it discovers hosts, scans ports, probes web services, inspects TLS, rates what it finds by severity, and writes JSON/Markdown/HTML reports. The key design idea is scope enforcement: it refuses to touch anything that isn't on the authorised list, at every stage."

## 2. What problem it solves
Recon is repetitive (resolve names, scan ports, check web servers) and the output is usually scattered across tools and terminals. ReconX chains those steps into one repeatable workflow with one consistent report, and builds in a safety control (scope) so it can't be pointed at the wrong target by accident.

## 3. How it works (end to end)
1. **CLI (`cli.py`)** parses arguments (`argparse`): target, scope file, modules, ports, wordlist, threads, timeout, delay, output formats.
2. **Scope (`scope.py`)** loads the allow-list (domains, IPs, CIDRs). `allows()` returns true only for an exact domain, a real subdomain, or an IP inside an allowed network. `evil-example.com` does NOT match `example.com` because subdomains must end with `.example.com`.
3. **Pipeline (`pipeline.py`)** checks the target is in scope, then runs the chosen modules in a fixed order (dns → ports → http → tls → nmap). A shared `Context` object carries discovered hosts and open ports from one stage to the next.
4. **Modules (`modules/`)**
   - `dns_enum`: builds candidate names from a wordlist (`www.target`, `api.target`...) and resolves them with `socket.getaddrinfo` in a thread pool. Resolved names are kept only if still in scope.
   - `portscan`: TCP **connect** scan using `socket.create_connection` on a list of common ports, threaded; tries to read a short banner from open ports; `--delay` throttles probes.
   - `httpprobe`: requests `http(s)://host:port/` on web ports, records status, `<title>`, `Server` header and which security headers are missing.
   - `tls_check`: for TLS ports, does a handshake to get protocol/cipher/certificate, computes days to expiry, detects self-signed (subject == issuer), checks hostname/IP match, runs a second verified handshake to learn if the chain is trusted, and probes whether TLS 1.0/1.1 is still accepted.
   - `nmap_wrap`: optional. If `nmap` is installed it runs `-sV` on the open ports and parses the XML output for service/version.
5. **Findings (`findings.py`)** converts raw data into rated findings using simple rules (see §5).
6. **Report (`report.py`)** writes JSON (for machines), Markdown and HTML (for people).

## 4. Key design decisions (be ready to explain)
- **Scope-first, defence in depth:** scope is mandatory, checked in the pipeline AND again inside each module. DNS results that resolve to out-of-scope names are dropped.
- **Modular pipeline with shared context:** each module is small and testable; adding a module = one file + one registry entry.
- **Standard library only:** no install friction, easy to audit. Nmap is an optional extra, not a requirement.
- **Threads, not asyncio:** the work is network I/O with simple blocking sockets; `ThreadPoolExecutor` is the simplest correct choice.
- **Connect scan:** needs no root privileges and works anywhere, at the cost of being noisier and slower than SYN scanning.
- **Certificate verification disabled for probing:** the goal is to *observe* bad certificates, not refuse to talk to them. A second, verifying handshake separately records whether the chain is trusted.
- **Rate limiting (`--delay`, `--threads`):** polite scanning avoids overloading lab or client systems.

## 5. Severity rules (what "rated findings" means)
- **High:** expired certificate; database/cache services reachable (MySQL, PostgreSQL, MSSQL, Redis, MongoDB, Elasticsearch); Telnet.
- **Medium:** FTP, SMB/NetBIOS/MS-RPC, RDP, VNC exposed; cert expiring in <30 days; self-signed or untrusted cert; hostname mismatch; TLS 1.0/1.1 accepted; missing HSTS on HTTPS.
- **Low:** missing Content-Security-Policy, X-Frame-Options, X-Content-Type-Options.
- **Info:** plain HTTP service; missing Referrer-Policy.
These are rule-based indicators of exposure, **not** confirmed vulnerabilities.

## 6. Concepts you should be able to explain
- **Reconnaissance:** information gathering before testing; passive vs active (ReconX is active).
- **TCP three-way handshake (SYN, SYN-ACK, ACK):** a connect scan completes it; a SYN ("half-open") scan stops after SYN-ACK.
- **Banner grabbing:** reading the greeting a service sends (SSH, FTP, SMTP often do).
- **DNS resolution / subdomain enumeration:** `getaddrinfo` asks the resolver; a name that resolves exists.
- **Security headers:** HSTS (force HTTPS), CSP (limit script sources, mitigates XSS), X-Frame-Options (anti-clickjacking), X-Content-Type-Options: nosniff (stop MIME sniffing), Referrer-Policy (limit referrer leakage).
- **TLS basics:** certificate = identity + public key signed by a CA; validity period; SAN (Subject Alternative Name) is what hostname matching uses; self-signed = issuer equals subject; TLS 1.0/1.1 are deprecated.
- **CIDR:** `192.168.56.0/24` = 256 addresses.
- **Threading:** `ThreadPoolExecutor` runs probes concurrently; I/O-bound so the GIL isn't a bottleneck.

## 7. Limitations (say these before they ask)
- TCP connect scan only: no SYN/UDP scanning, no OS fingerprinting.
- Wordlist DNS discovery only (no zone transfers, certificate transparency, or APIs).
- Findings are rule-based; no exploitation or vulnerability verification.
- TLS decoding relies on a CPython stdlib helper; legacy-protocol probe depends on the local OpenSSL build.
- Not tested at scale; designed for authorised lab/small-scope use.

## 8. Likely interview questions
1. **Why build this when Nmap exists?** To learn how scanners work and to add workflow, scope enforcement and unified reporting; Nmap is integrated, not replaced.
2. **How does scope enforcement work and why does it matter?** Allow-list, checked at pipeline and module level; prevents accidental out-of-scope testing, which is a legal and ethical issue.
3. **How do you stop `evil-example.com` matching `example.com`?** Match exact name or `endswith("." + domain)`.
4. **Connect scan vs SYN scan?** Connect completes the handshake, needs no privileges, is logged by targets; SYN is stealthier/faster but needs raw sockets/root.
5. **Why threads?** Network-bound work; many sockets waiting in parallel.
6. **Why disable certificate verification in the HTTP probe?** To read content and headers from servers with bad certs; the TLS module reports the trust problem separately.
7. **How do you detect self-signed?** Subject equals issuer, plus the verified handshake failing.
8. **How would you scale or speed it up?** asyncio, batching, per-host concurrency limits, retries, SYN scanning via raw sockets or Nmap.
9. **How did you test it?** Unit tests for scope and findings logic; live runs against local HTTP/HTTPS servers I control.
10. **What would you add next?** YAML workflows, CSV export, certificate transparency lookups, JSON schema for reports.
11. **What are the risks of a tool like this?** Misuse against unauthorised targets, load on fragile systems; hence mandatory scope, rate limiting, and the authorised-use notice.
12. **False positives?** Yes: e.g. a missing header on an internal tool may be accepted risk; findings need analyst review.
13. **How would you extend with a new module?** Create `modules/x.py` with `run(ctx)` returning a dict; register it in `modules/__init__.py`; optionally add rules in `findings.py`.

## 9. Demo script (2 minutes)
1. `reconx scope-check 8.8.8.8 --scope scope.txt` → OUT OF SCOPE (shows the guard).
2. Start a local test server, run `reconx run 127.0.0.1 --scope scope.txt --format md,html`.
3. Open the report: findings table first, then hosts, ports, web, TLS.
4. Point out the code layout and how a module plugs in.

## 10. Honest framing for your CV
Say: "automates authorised recon with scope enforcement and severity-rated findings." Don't say: "vulnerability scanner" or "exploitation framework".

---
# Part 2 - Web & API focus (added modules)

## 11. New modules and how they work
- **`_http.py`**: shared request helper using `urllib` with redirects disabled, so a redirect can never push a request outside the scope. Certificate verification is off so bad certs can be inspected.
- **`webcheck`**: for each web service it sends a normal GET (with a fake `Origin` header), OPTIONS and TRACE, and fetches `robots.txt`, `sitemap.xml`, `/.well-known/security.txt`. It parses every `Set-Cookie` for HttpOnly/Secure/SameSite, checks whether CORS reflects an arbitrary origin (and allows credentials), lists risky methods, and notes `X-Powered-By`/`Server` version disclosure.
- **`content`**: ffuf/dirb-style discovery from a built-in list (or `--paths-wordlist`). It first requests a random non-existent path to learn the "soft-404" response and filters matching results. Sensitive files are only reported when the response body matches a signature (e.g. `.git/HEAD` starts with `ref:`), which cuts false positives.
- **`apirecon`**: tries common OpenAPI/Swagger URLs, parses the JSON, builds an endpoint inventory (method, path, auth required per spec), and checks whether the spec defines any security scheme. It then sends up to 20 GET requests to endpoints without path parameters; if the spec says auth is required but the server answers 200 with no credentials, that is flagged as a likely broken-authentication issue. Only the spec's path is used, never a host from the spec.
- **OWASP mapping (`findings.py`)**: each finding carries a category: A02 Cryptographic Failures (TLS, plain HTTP), A05 Security Misconfiguration (headers, CORS, exposed files/ports), A07 Identification and Authentication Failures (session cookie flags), API2 Broken Authentication, API4 Unrestricted Resource Consumption (no rate-limit headers), API9 Improper Inventory Management (exposed spec).

## 12. Web/API concepts to know cold
- **Cookie flags:** HttpOnly (JavaScript can't read it, limits XSS session theft), Secure (HTTPS only), SameSite (limits CSRF).
- **CORS:** browsers enforce it. `Access-Control-Allow-Origin` reflecting any origin together with `Allow-Credentials: true` lets a malicious site read authenticated responses. `*` with credentials is rejected by browsers but signals sloppy config.
- **TRACE / risky methods:** TRACE can reflect request headers (cross-site tracing); PUT/DELETE on a public endpoint need strict authorisation.
- **Soft-404:** apps that return 200 for unknown paths; naive discovery tools drown in false positives, hence baseline filtering.
- **OpenAPI/Swagger:** machine-readable API description (paths, methods, parameters, security). Exposed specs give attackers a free endpoint map.
- **OWASP API Top 10 (2023):** API1 BOLA (object-level authorisation), API2 Broken Authentication, API3 Broken Object Property Level Authorisation, API4 Unrestricted Resource Consumption, API5 Broken Function Level Authorisation, API9 Improper Inventory Management.
- **What ReconX does NOT test:** BOLA/IDOR, mass assignment, injection, business logic. These need manual testing with an authenticated session (Burp Suite), and you should say so.

## 13. More interview questions
1. **How does your tool relate to the OWASP Top 10?** It surfaces indicators for Security Misconfiguration, Cryptographic Failures, auth-related cookie issues and API2/API4/API9, and tags each finding with the category.
2. **How do you avoid false positives in content discovery?** Soft-404 baseline filtering and body signature checks for sensitive files.
3. **Why is your unauthenticated API probe safe?** GET only, capped at 20 requests, skips endpoints with path parameters, no redirects, honours scope and rate limiting.
4. **What does "documented as protected but answers 200" prove?** It is an indicator, not proof. The spec may be wrong or the endpoint may return a public subset; confirm manually.
5. **Why does CORS reflection with credentials matter?** A malicious origin's JavaScript could call the API with the victim's cookies and read the response.
6. **How would you test for IDOR/BOLA in an API?** Manually: authenticate as user A, request user B's object IDs, compare responses (Burp Repeater/Autorize). Possible future module: replay with two supplied tokens.
7. **How would you extend ReconX for authenticated testing?** Add a `--header "Authorization: Bearer ..."` option, scope-limited, and diff responses between two roles.
8. **Why not fuzz parameters or inject payloads?** Out of scope for a recon framework; it keeps the tool low-risk and safe to run in authorised assessments. Injection testing belongs in a manual or dedicated DAST workflow.

## 14. Updated demo (web/API angle)
Run against a deliberately weak lab app (DVWA, Juice Shop, or crAPI): show the findings table with OWASP column, the content discovery hits, then the API inventory table, and finish by reproducing one finding manually in Burp Suite. That "tool finds it, I verify it manually" story is exactly what an AppSec interviewer wants to hear.
