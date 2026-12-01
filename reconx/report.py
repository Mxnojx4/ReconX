"""Report writers: JSON (machine), Markdown (human), HTML (shareable)."""
import html
import json
from pathlib import Path


def to_markdown(r):
    L = [f"# ReconX Report - {r['target']}", "", f"Started: {r['started']}  \nFinished: {r['finished']}", ""]
    m = r["modules"]
    sm = r.get("summary", {})
    L += ["## Findings", "", "Summary: " + ", ".join(f"{k} {v}" for k, v in sm.items()), ""]
    if r.get("findings"):
        L += ["| Severity | Finding | Asset | OWASP |", "|---|---|---|---|"]
        L += [f"| {f['severity'].upper()} | {f['title']} | {f['asset']} | {f.get('owasp') or '-'} |" for f in r["findings"]] + [""]
    if "dns" in m:
        L += ["## Hosts", "", "| Host | IPs |", "|---|---|"]
        L += [f"| {h['host']} | {', '.join(h['ips'])} |" for h in m["dns"]["hosts"]] + [""]
    if "ports" in m:
        L += ["## Open ports", "", "| Host | Port | Banner |", "|---|---|---|"]
        for s in m["ports"]["scan"]:
            for p in s["open"]:
                L.append(f"| {s['host']} | {p['port']} | {p['banner'] or '-'} |")
        L.append("")
    if "http" in m:
        L += ["## Web findings", "", "| URL | Status | Title | Missing headers |", "|---|---|---|---|"]
        for w in m["http"]["web"]:
            if "error" in w:
                continue
            L.append(f"| {w['url']} | {w['status']} | {w['title'] or '-'} | {', '.join(w['missing_security_headers']) or 'none'} |")
        L.append("")
    if "tls" in m:
        L += ["## TLS", "", "| Host:Port | Protocol | Subject | Issuer | Expires (days) |", "|---|---|---|---|---|"]
        for c in m["tls"]["certs"]:
            if "error" in c:
                continue
            L.append(f"| {c['host']}:{c['port']} | {c['protocol']} | {c['subject'] or '-'} | {c['issuer'] or '-'} | {c['days_left']} |")
        L.append("")
    if m.get("content", {}).get("found"):
        L += ["## Content discovery", "", "| Status | Size | URL |", "|---|---|---|"]
        L += [f"| {c['status']} | {c['size']} | {c['url']} |" for c in m["content"]["found"]] + [""]
    for a in m.get("api", {}).get("apis", []):
        L += [f"## API inventory - {a['spec_url']}", "", f"{a['title']} (spec {a['version']}), {a['endpoint_count']} endpoints, "
              f"{len(a['exposed_unauth'])} secured endpoint(s) answered without credentials", "",
              "| Method | Path | Auth required (per spec) | Unauth probe |", "|---|---|---|---|"]
        L += [f"| {e['method']} | {e['path']} | {'yes' if e['secured'] else 'no'} | {e.get('probe_status', '-')} |"
              for e in a["endpoints"]] + [""]
    return "\n".join(L)


def to_html(r):
    body = html.escape(to_markdown(r))
    return ("<!doctype html><meta charset=utf-8><title>ReconX report</title>"
            "<body style='font-family:monospace;background:#0b1220;color:#d7e0f0;padding:2rem'>"
            f"<pre>{body}</pre></body>")


def write_reports(report, outdir, formats):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"reconx_{report['target'].replace('/', '_')}"
    writers = {"json": lambda: json.dumps(report, indent=2), "md": lambda: to_markdown(report), "html": lambda: to_html(report)}
    paths = []
    for f in formats:
        p = out / f"{stem}.{f}"
        p.write_text(writers[f]())
        paths.append(str(p))
    return paths
