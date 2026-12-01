import argparse
import sys
from .pipeline import Context, run_pipeline
from .report import write_reports
from .scope import Scope, ScopeError
from .modules import ORDER

BANNER = "ReconX - Reconnaissance Automation Framework | authorised testing only"


def build_parser():
    p = argparse.ArgumentParser(prog="reconx", description=BANNER)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run a recon workflow against an in-scope target")
    r.add_argument("target")
    r.add_argument("--scope", required=True, help="file listing authorised domains / IPs / CIDRs")
    r.add_argument("--modules", default="dns,ports,http,tls,web,content,api", help=f"comma list from: {','.join(ORDER)}")
    r.add_argument("--ports", help="comma-separated port list (default: top ports)")
    r.add_argument("--wordlist", help="file with one subdomain word per line (default: built-in list)")
    r.add_argument("--paths-wordlist", help="file with one URL path per line for content discovery")
    r.add_argument("--threads", type=int, default=20)
    r.add_argument("--timeout", type=float, default=2.0)
    r.add_argument("--delay", type=float, default=0.0, help="seconds between probes (rate limiting)")
    r.add_argument("--out", default="reports")
    r.add_argument("--format", default="json,md", help="json,md,html")
    c = sub.add_parser("scope-check", help="check whether a target is in scope")
    c.add_argument("target")
    c.add_argument("--scope", required=True)
    return p


def main(argv=None):
    a = build_parser().parse_args(argv)
    print(BANNER, file=sys.stderr)
    try:
        scope = Scope.from_file(a.scope)
        if a.cmd == "scope-check":
            ok = scope.allows(a.target)
            print(f"{a.target}: {'IN SCOPE' if ok else 'OUT OF SCOPE'}")
            return 0 if ok else 2
        opts = {"ports": [int(x) for x in a.ports.split(",")]} if a.ports else {}
        if a.wordlist:
            try:
                words = [w.strip() for w in open(a.wordlist) if w.strip() and not w.startswith("#")]
            except OSError as e:
                raise ValueError(f"Cannot read wordlist: {e}")
            if not words:
                raise ValueError("Wordlist is empty.")
            opts["wordlist"] = words
        if a.paths_wordlist:
            try:
                paths = [w.strip() for w in open(a.paths_wordlist) if w.strip() and not w.startswith("#")]
            except OSError as e:
                raise ValueError(f"Cannot read paths wordlist: {e}")
            if not paths:
                raise ValueError("Paths wordlist is empty.")
            opts["paths"] = paths
        ctx = Context(a.target, scope, a.threads, a.timeout, a.delay, opts)
        report = run_pipeline(ctx, [m.strip() for m in a.modules.split(",")])
    except (ScopeError, ValueError) as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    sm = report["summary"]
    print("[*] findings: " + ", ".join(f"{k}={v}" for k, v in sm.items()))
    for path in write_reports(report, a.out, [f.strip() for f in a.format.split(",")]):
        print(f"[+] wrote {path}")
    return 0
