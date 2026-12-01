"""Workflow engine: runs modules in order, sharing discovered hosts between stages."""
import ipaddress
import time
from dataclasses import dataclass, field
from .modules import REGISTRY, ORDER
from .findings import analyse, summary


@dataclass
class Context:
    target: str
    scope: object
    threads: int = 20
    timeout: float = 2.0
    delay: float = 0.0
    options: dict = field(default_factory=dict)
    hosts: list = field(default_factory=list)
    web_urls: list = field(default_factory=list)

    @staticmethod
    def is_ip(value):
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False


def run_pipeline(ctx, modules):
    ctx.scope.require(ctx.target)
    unknown = [m for m in modules if m not in REGISTRY]
    if unknown:
        raise ValueError(f"Unknown module(s): {', '.join(unknown)}")
    report = {"target": ctx.target, "started": time.strftime("%Y-%m-%dT%H:%M:%S"), "modules": {}}
    for name in [m for m in ORDER if m in modules]:
        t0 = time.time()
        report["modules"][name] = REGISTRY[name](ctx)
        report["modules"][name]["_seconds"] = round(time.time() - t0, 2)
    report["findings"] = analyse(report)
    report["summary"] = summary(report["findings"])
    report["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    return report
