"""HTTP(S) probing: status, title, server banner and missing security headers."""
import re
from ._http import request

SEC_HEADERS = ["Strict-Transport-Security", "Content-Security-Policy",
               "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"]
HTTP_PORTS = {80: "http", 443: "https", 8000: "http", 8080: "http", 8443: "https"}


def run(ctx):
    out = []
    ctx.web_urls = []
    for h in ctx.hosts:
        ctx.scope.require(h["host"])
        for port in h.get("open_ports", []):
            scheme = HTTP_PORTS.get(port)
            if not scheme:
                continue
            base = f"{scheme}://{h['host']}:{port}"
            r = request(base + "/", ctx.timeout)
            if not r:
                out.append({"url": base + "/", "error": "NoResponse"})
                continue
            ctx.web_urls.append(base)
            m = re.search(r"<title[^>]*>(.*?)</title>", r["body"], re.I | re.S)
            present = {k.lower() for k in r["headers"].keys()}
            out.append({
                "url": base + "/", "status": r["status"],
                "title": m.group(1).strip()[:100] if m else "",
                "server": r["headers"].get("Server", ""),
                "redirect": r["headers"].get("Location", ""),
                "missing_security_headers": [x for x in SEC_HEADERS if x.lower() not in present],
            })
    return {"web": out}
