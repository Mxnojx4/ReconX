"""TLS inspection: certificate validity/expiry, self-signed, hostname match, legacy protocols."""
import ipaddress
import os
import socket
import ssl
import tempfile
import time

TLS_PORTS = {443, 465, 993, 995, 8443}


def _is_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _ctx(verify):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if verify:
        c.load_default_certs()
    else:
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
    return c


def _handshake(ip, port, host, ctx, timeout):
    with socket.create_connection((ip, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            return s.version(), s.cipher(), s.getpeercert(True)


def _decode(der):
    """Decode a DER cert with the stdlib's CPython helper (no third-party deps); {} on failure."""
    fd, path = tempfile.mkstemp()
    try:
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(path)
    except Exception:
        return {}
    finally:
        os.unlink(path)


def _flat(name):
    return {k: v for rdn in (name or ()) for k, v in rdn}


def _matches(host, cert, subject):
    sans = cert.get("subjectAltName", ())
    if _is_ip(host):
        return any(t == "IP Address" and v == host for t, v in sans)
    names = [v for t, v in sans if t == "DNS"] or [subject.get("commonName", "")]
    h = host.lower()
    for n in (x.lower() for x in names if x):
        if n == h or (n.startswith("*.") and "." in h and h.split(".", 1)[1] == n[2:]):
            return True
    return False


def _legacy(ip, port, host, timeout):
    c = _ctx(False)
    try:
        c.minimum_version, c.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
        c.set_ciphers("ALL:@SECLEVEL=0")
        return _handshake(ip, port, host, c, timeout)[0]
    except Exception:
        return None


def run(ctx):
    out = []
    for h in ctx.hosts:
        ctx.scope.require(h["host"])
        for port in h.get("open_ports", []):
            if port not in TLS_PORTS:
                continue
            entry = {"host": h["host"], "port": port}
            try:
                version, cipher, der = _handshake(h["ip"], port, h["host"], _ctx(False), ctx.timeout)
            except Exception as e:
                out.append({**entry, "error": type(e).__name__})
                continue
            cert = _decode(der)
            subject, issuer = _flat(cert.get("subject")), _flat(cert.get("issuer"))
            days = None
            if cert.get("notAfter"):
                days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
            verify_error = None
            try:
                _handshake(h["ip"], port, h["host"], _ctx(True), ctx.timeout)
            except ssl.SSLCertVerificationError as e:
                verify_error = e.verify_message
            except Exception:
                pass
            entry.update({
                "protocol": version, "cipher": cipher[0] if cipher else "",
                "subject": subject.get("commonName", ""), "issuer": issuer.get("commonName", ""),
                "not_after": cert.get("notAfter", ""), "days_left": days,
                "self_signed": bool(subject) and subject == issuer,
                "hostname_match": _matches(h["host"], cert, subject) if cert else None,
                "verify_error": verify_error,
                "legacy_protocol": _legacy(h["ip"], port, h["host"], ctx.timeout),
            })
            out.append(entry)
    return {"certs": out}
