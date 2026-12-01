# ReconX Architecture

```mermaid
flowchart LR
    A[CLI: argparse] --> B[Scope loader]
    B -->|allow-list| C[Pipeline engine]
    C --> D[dns_enum]
    D -->|hosts| E[portscan]
    E -->|open ports| F[httpprobe]
    E -->|open ports| G[nmap_wrap optional]
    D & E & F & G --> H[Report writers]
    H --> I[(JSON / Markdown / HTML)]
    B -. every module re-checks .-> D & E & F & G
```

**Design decisions**
- **Scope-first:** the scope file is mandatory and every module re-validates each host before touching it, so DNS results that resolve outside scope are dropped.
- **Pipeline context:** stages pass discovered hosts/ports forward, so modules stay small and independently testable.
- **Zero dependencies:** standard library only; nmap is an optional enhancer.
- **Repeatable output:** one JSON schema plus human-readable Markdown/HTML for write-ups.
