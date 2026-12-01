"""Subdomain discovery via wordlist resolution (scope-checked, no third-party APIs)."""
import socket
from concurrent.futures import ThreadPoolExecutor

DEFAULT_WORDS = ["www", "mail", "dev", "test", "staging", "api", "admin", "portal",
                 "vpn", "app", "beta", "git", "docs", "cdn", "static", "intranet"]


def _resolve(host):
    try:
        return host, sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except socket.gaierror:
        return host, []


def run(ctx):
    target = ctx.target
    hosts = {target}
    if not ctx.is_ip(target):
        words = ctx.options.get("wordlist") or DEFAULT_WORDS
        hosts |= {f"{w}.{target}" for w in words}
    found = []
    with ThreadPoolExecutor(ctx.threads) as ex:
        for host, ips in ex.map(_resolve, sorted(hosts)):
            if ips and ctx.scope.allows(host):
                found.append({"host": host, "ips": ips})
    ctx.hosts = [{"host": f["host"], "ip": f["ips"][0]} for f in found]
    return {"hosts": found}
