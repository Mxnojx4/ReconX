"""Concurrent TCP connect scan with light banner grabbing."""
import socket
import time
from concurrent.futures import ThreadPoolExecutor

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
             1433, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017]


def _probe(args):
    ip, port, timeout, delay = args
    if delay:
        time.sleep(delay)
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            banner = ""
            try:
                banner = s.recv(128).decode(errors="replace").strip()
            except (socket.timeout, OSError):
                pass
            return {"port": port, "state": "open", "banner": banner[:80]}
    except OSError:
        return None


def run(ctx):
    ports = ctx.options.get("ports") or TOP_PORTS
    results = []
    for h in ctx.hosts:
        ctx.scope.require(h["host"])
        jobs = [(h["ip"], p, ctx.timeout, ctx.delay) for p in ports]
        with ThreadPoolExecutor(ctx.threads) as ex:
            open_ports = [r for r in ex.map(_probe, jobs) if r]
        h["open_ports"] = [r["port"] for r in open_ports]
        results.append({"host": h["host"], "ip": h["ip"], "open": open_ports})
    return {"scan": results}
