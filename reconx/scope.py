"""Scope enforcement. ReconX refuses to touch anything not listed in the scope file."""
from __future__ import annotations
import ipaddress
from pathlib import Path


class ScopeError(Exception):
    pass


class Scope:
    def __init__(self, domains=None, networks=None):
        self.domains = {d.lower().lstrip("*.").rstrip(".") for d in (domains or [])}
        self.networks = list(networks or [])

    @classmethod
    def from_file(cls, path: str) -> "Scope":
        p = Path(path)
        if not p.is_file():
            raise ScopeError(f"Scope file not found: {path}")
        domains, nets = [], []
        for raw in p.read_text().splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                nets.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                domains.append(line)
        if not domains and not nets:
            raise ScopeError("Scope file is empty - list authorised domains/IPs/CIDRs.")
        return cls(domains, nets)

    def allows(self, target: str) -> bool:
        target = target.lower().rstrip(".")
        try:
            ip = ipaddress.ip_address(target)
            return any(ip in n for n in self.networks)
        except ValueError:
            return any(target == d or target.endswith("." + d) for d in self.domains)

    def require(self, target: str) -> None:
        if not self.allows(target):
            raise ScopeError(f"'{target}' is OUT OF SCOPE - refusing to scan.")
