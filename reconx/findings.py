"""Turns raw module output into rated findings, each tagged with an OWASP category."""
from urllib.parse import urlparse

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
A02, A05, A07 = ("A02:2021 Cryptographic Failures", "A05:2021 Security Misconfiguration",
                 "A07:2021 Identification and Authentication Failures")
API2, API4, API8, API9 = ("API2:2023 Broken Authentication", "API4:2023 Unrestricted Resource Consumption",
                          "API8:2023 Security Misconfiguration", "API9:2023 Improper Inventory Management")

RISKY_PORTS = {
    23: ("high", "Telnet exposed (cleartext remote login)"),
    21: ("medium", "FTP exposed (cleartext credentials/data)"),
    445: ("medium", "SMB exposed"), 139: ("medium", "NetBIOS/SMB exposed"),
    135: ("medium", "MS-RPC exposed"), 3389: ("medium", "RDP exposed"), 5900: ("medium", "VNC exposed"),
    3306: ("high", "MySQL exposed to the network"), 5432: ("high", "PostgreSQL exposed to the network"),
    1433: ("high", "MSSQL exposed to the network"), 6379: ("high", "Redis exposed (often unauthenticated)"),
    27017: ("high", "MongoDB exposed (often unauthenticated)"), 9200: ("high", "Elasticsearch exposed"),
}
HEADER_RULES = {
    "Strict-Transport-Security": ("medium", "https"), "Content-Security-Policy": ("low", None),
    "X-Frame-Options": ("low", None), "X-Content-Type-Options": ("low", None),
    "Referrer-Policy": ("info", None),
}
SESSIONISH = ("sess", "token", "auth", "jwt", "sid", "login")


def analyse(report):
    out = []

    def add(sev, title, asset, owasp=""):
        out.append({"severity": sev, "title": title, "asset": asset, "owasp": owasp})

    mods = report.get("modules", {})
    for s in mods.get("ports", {}).get("scan", []):
        for p in s["open"]:
            if p["port"] in RISKY_PORTS:
                sev, title = RISKY_PORTS[p["port"]]
                add(sev, title, f"{s['host']}:{p['port']}", A05)
    for w in mods.get("http", {}).get("web", []):
        if "error" in w:
            continue
        scheme = urlparse(w["url"]).scheme
        if scheme == "http":
            add("info", "Service served over plain HTTP", w["url"], A02)
        for h in w["missing_security_headers"]:
            sev, only = HEADER_RULES[h]
            if not (only and only != scheme):
                add(sev, f"Missing {h} header", w["url"], A05)
    for c in mods.get("tls", {}).get("certs", []):
        if "error" in c:
            continue
        a, d = f"{c['host']}:{c['port']}", c.get("days_left")
        if d is not None and d < 0:
            add("high", f"TLS certificate expired {-d} days ago", a, A02)
        elif d is not None and d < 30:
            add("medium", f"TLS certificate expires in {d} days", a, A02)
        if c.get("self_signed"):
            add("medium", "Self-signed TLS certificate", a, A02)
        elif c.get("verify_error") and "expire" not in c["verify_error"].lower():
            add("medium", f"Untrusted certificate chain ({c['verify_error']})", a, A02)
        if c.get("hostname_match") is False:
            add("medium", "Certificate does not match hostname/IP", a, A02)
        if c.get("legacy_protocol"):
            add("medium", f"Legacy protocol supported ({c['legacy_protocol']})", a, A02)
    for w in mods.get("web", {}).get("checks", []):
        u = w["url"]
        for ck in w["cookies"]:
            sess = any(k in ck["name"].lower() for k in SESSIONISH)
            if not ck["httponly"]:
                add("medium" if sess else "low", f"Cookie '{ck['name']}' missing HttpOnly", u, A07 if sess else A05)
            if ck["https"] and not ck["secure"]:
                add("medium" if sess else "low", f"Cookie '{ck['name']}' missing Secure flag", u, A05)
            if not ck["samesite"]:
                add("low", f"Cookie '{ck['name']}' missing SameSite", u, A05)
        acao, acac = w["cors"]["acao"], w["cors"]["acac"]
        if acao == "https://reconx-test.invalid":
            if acac == "true":
                add("high", "CORS reflects arbitrary Origin with credentials allowed", u, A05)
            else:
                add("medium", "CORS reflects arbitrary Origin", u, A05)
        elif acao == "*":
            add("medium" if acac == "true" else "low", "CORS allows any origin (*)", u, A05)
        if w["trace_enabled"]:
            add("medium", "HTTP TRACE method enabled", u, A05)
        if w["risky_methods"]:
            add("low", f"Risky methods advertised: {', '.join(w['risky_methods'])}", u, A05)
        if w["powered_by"]:
            add("low", f"Technology disclosure via X-Powered-By ({w['powered_by']})", u, A05)
        if not w["files"].get("security.txt"):
            add("info", "No security.txt published", u)
    for f in mods.get("content", {}).get("found", []):
        if "severity" in f:
            add(f["severity"], f["title"], f["url"], A05)
        elif f["status"] in (200, 401, 403):
            add("info", f"Interesting path discovered ({f['status']})", f["url"])
    for a in mods.get("api", {}).get("apis", []):
        add("low", f"API specification publicly exposed ({a['endpoint_count']} endpoints)", a["spec_url"], API9)
        if not a["has_security_schemes"]:
            add("medium", "API spec defines no authentication scheme", a["spec_url"], API2)
        for p in a["exposed_unauth"]:
            add("high", "Endpoint documented as protected answers 200 without credentials", a["base"] + p, API2)
        if a["probed"] and not a["rate_limit_headers"]:
            add("info", "No rate-limit headers observed on API responses", a["base"], API4)
    return sorted(out, key=lambda f: (SEVERITY_ORDER[f["severity"]], f["asset"]))


def summary(findings):
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] += 1
    return counts
