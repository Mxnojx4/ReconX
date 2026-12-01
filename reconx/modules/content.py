"""Content discovery (ffuf/dirb-style): wordlist paths with soft-404 filtering and signature checks."""
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from ._http import request

# path -> (severity, title, body validator)  - validators cut false positives
SENSITIVE = {
    ".git/HEAD": ("high", "Exposed Git repository", lambda b: b.startswith("ref:")),
    ".env": ("high", "Exposed .env file", lambda b: "=" in b and "<html" not in b.lower()),
    "actuator/env": ("high", "Spring Boot actuator /env exposed", lambda b: "propertySources" in b or "activeProfiles" in b),
    "phpinfo.php": ("high", "phpinfo() page exposed", lambda b: "phpinfo" in b.lower()),
    "server-status": ("medium", "Apache server-status exposed", lambda b: "Apache Server Status" in b),
    "backup.zip": ("medium", "Backup archive exposed", lambda b: b.startswith("PK")),
    "config.json": ("medium", "Config file exposed", lambda b: b.strip().startswith("{")),
    ".DS_Store": ("low", ".DS_Store file exposed", lambda b: "Bud1" in b),
}
INTERESTING = ["admin", "login", "dashboard", "console", "api", "api/v1", "api/v2", "graphql",
               "swagger-ui.html", "actuator", "actuator/health", "metrics", "debug", "test",
               "upload", "uploads", "register", "signup", "user", "users", "internal", "private", "backup"]
DEFAULT_PATHS = list(SENSITIVE) + INTERESTING
SHOW = {200, 204, 401, 403}


def _probe(args):
    base, path, timeout, delay = args
    if delay:
        time.sleep(delay)
    r = request(f"{base}/{path}", timeout)
    return (path, r) if r else None


def run(ctx):
    if not getattr(ctx, "web_urls", None):
        return {"skipped": "no web services found (run the http module first)", "found": []}
    paths = ctx.options.get("paths") or DEFAULT_PATHS
    found = []
    for base in ctx.web_urls:
        base_r = request(f"{base}/reconx-{uuid.uuid4().hex[:10]}", ctx.timeout)
        soft = (base_r["status"], len(base_r["body"])) if base_r else None
        jobs = [(base, p.lstrip("/"), ctx.timeout, ctx.delay) for p in paths]
        with ThreadPoolExecutor(ctx.threads) as ex:
            for res in ex.map(_probe, jobs):
                if not res:
                    continue
                path, r = res
                size = len(r["body"])
                if soft and r["status"] == soft[0] and abs(size - soft[1]) <= 10:
                    continue                      # catch-all / soft-404 response
                if r["status"] not in SHOW:
                    continue
                item = {"url": f"{base}/{path}", "path": path, "status": r["status"], "size": size}
                sens = SENSITIVE.get(path)
                if sens and r["status"] == 200 and sens[2](r["body"]):
                    item["severity"], item["title"] = sens[0], sens[1]
                found.append(item)
    return {"found": found}
