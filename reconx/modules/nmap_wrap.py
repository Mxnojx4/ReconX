"""Optional service/version detection through nmap (skipped if nmap is not installed)."""
import shutil
import subprocess
import xml.etree.ElementTree as ET


def run(ctx):
    if not shutil.which("nmap"):
        return {"skipped": "nmap not installed"}
    out = []
    for h in ctx.hosts:
        ctx.scope.require(h["host"])
        ports = h.get("open_ports")
        if not ports:
            continue
        cmd = ["nmap", "-sV", "-Pn", "-p", ",".join(map(str, ports)), "-oX", "-", h["ip"]]
        try:
            xml = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=True).stdout
        except (subprocess.SubprocessError, OSError) as e:
            out.append({"host": h["host"], "error": str(e)[:100]})
            continue
        services = []
        for p in ET.fromstring(xml).iter("port"):
            svc = p.find("service")
            if svc is not None:
                services.append({"port": int(p.get("portid")), "service": svc.get("name"),
                                 "product": svc.get("product", ""), "version": svc.get("version", "")})
        out.append({"host": h["host"], "services": services})
    return {"services": out}
