from . import dns_enum, portscan, httpprobe, tls_check, webcheck, content, apirecon, nmap_wrap

REGISTRY = {
    "dns": dns_enum.run,
    "ports": portscan.run,
    "http": httpprobe.run,
    "tls": tls_check.run,
    "web": webcheck.run,
    "content": content.run,
    "api": apirecon.run,
    "nmap": nmap_wrap.run,
}
ORDER = ["dns", "ports", "http", "tls", "web", "content", "api", "nmap"]
