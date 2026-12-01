"""Web hygiene checks (read-only): cookie flags, CORS policy, HTTP methods, well-known files."""
import re
from ._http import request

EVIL_ORIGIN = "https://reconx-test.invalid"
RISKY_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT"}


def _cookie(raw, https):
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0]
    flags = {p.lower() for p in parts[1:]}
    samesite = next((p.split("=", 1)[1] for p in parts[1:] if p.lower().startswith("samesite=")), "")
    return {"name": name, "secure": "secure" in flags, "httponly": "httponly" in flags,
            "samesite": samesite, "https": https}


def run(ctx):
    if not getattr(ctx, "web_urls", None):
        return {"skipped": "no web services found (run the http module first)", "checks": []}
    out = []
    for base in ctx.web_urls:
        r = request(base + "/", ctx.timeout, headers={"Origin": EVIL_ORIGIN})
        if not r:
            continue
        hd = r["headers"]
        https = base.startswith("https")
        entry = {"url": base,
                 "cookies": [_cookie(c, https) for c in (hd.get_all("Set-Cookie") or [])],
                 "cors": {"acao": hd.get("Access-Control-Allow-Origin", ""),
                          "acac": hd.get("Access-Control-Allow-Credentials", "").lower()},
                 "powered_by": hd.get("X-Powered-By", ""),
                 "server_version": bool(re.search(r"\d", hd.get("Server", "")))}
        opt = request(base + "/", ctx.timeout, method="OPTIONS")
        allow = (opt["headers"].get("Allow", "") if opt else "")
        entry["risky_methods"] = sorted(m.strip().upper() for m in allow.split(",")
                                        if m.strip().upper() in RISKY_METHODS)
        tr = request(base + "/", ctx.timeout, method="TRACE")
        entry["trace_enabled"] = bool(tr and tr["status"] == 200 and "TRACE" in tr["body"][:200])
        files = {}
        for name, path in (("robots.txt", "/robots.txt"), ("sitemap.xml", "/sitemap.xml"),
                           ("security.txt", "/.well-known/security.txt")):
            f = request(base + path, ctx.timeout)
            files[name] = bool(f and f["status"] == 200 and "<html" not in f["body"][:200].lower())
            if name == "robots.txt" and files[name]:
                entry["robots_disallow"] = len(re.findall(r"(?im)^disallow:\s*\S", f["body"]))
        entry["files"] = files
        out.append(entry)
    return {"checks": out}
