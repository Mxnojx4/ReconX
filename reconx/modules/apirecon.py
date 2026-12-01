"""API reconnaissance: find OpenAPI/Swagger specs, inventory endpoints, safe unauthenticated GET probes."""
import json
from urllib.parse import urlparse
from ._http import request

SPEC_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs",
              "/api/openapi.json", "/api/swagger.json", "/swagger/v1/swagger.json"]
METHODS = {"get", "post", "put", "patch", "delete"}
MAX_PROBES = 20
RATE_HEADERS = ("x-ratelimit-limit", "ratelimit-limit", "x-rate-limit-limit", "retry-after", "x-ratelimit-remaining")


def _prefix(spec):
    if "swagger" in spec:
        return spec.get("basePath", "").rstrip("/")
    servers = spec.get("servers") or []
    return urlparse(servers[0].get("url", "")).path.rstrip("/") if servers else ""   # path only: never another host


def _inventory(spec):
    glob = spec.get("security")
    eps = []
    for path, ops in (spec.get("paths") or {}).items():
        for method, op in (ops or {}).items():
            if method.lower() not in METHODS or not isinstance(op, dict):
                continue
            sec = op.get("security", glob)
            eps.append({"method": method.upper(), "path": path, "secured": bool(sec)})
    return eps


def run(ctx):
    if not getattr(ctx, "web_urls", None):
        return {"skipped": "no web services found (run the http module first)", "apis": []}
    apis = []
    for base in ctx.web_urls:
        for sp in SPEC_PATHS:
            r = request(base + sp, ctx.timeout, max_bytes=1_000_000)
            if not r or r["status"] != 200:
                continue
            try:
                spec = json.loads(r["body"])
            except ValueError:
                continue
            if not isinstance(spec, dict) or not ("openapi" in spec or "swagger" in spec):
                continue
            eps = _inventory(spec)
            schemes = (spec.get("components", {}).get("securitySchemes")
                       or spec.get("securityDefinitions") or {})
            prefix, exposed, probed, rate = _prefix(spec), [], 0, False
            for ep in eps:
                if ep["method"] != "GET" or "{" in ep["path"] or probed >= MAX_PROBES:
                    continue
                pr = request(base + prefix + ep["path"], ctx.timeout)
                probed += 1
                if not pr:
                    continue
                ep["probe_status"] = pr["status"]
                rate = rate or any(h in {k.lower() for k in pr["headers"].keys()} for h in RATE_HEADERS)
                if pr["status"] == 200 and ep["secured"]:
                    exposed.append(ep["path"])
            apis.append({"base": base, "spec_url": base + sp,
                         "title": (spec.get("info") or {}).get("title", ""),
                         "version": spec.get("openapi") or spec.get("swagger"),
                         "endpoint_count": len(eps), "endpoints": eps[:200],
                         "has_security_schemes": bool(schemes),
                         "probed": probed, "exposed_unauth": exposed, "rate_limit_headers": rate})
            break
    return {"apis": apis}
