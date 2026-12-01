"""Shared HTTP helper: no redirect following (so a redirect can never leave the scope)."""
import ssl
import urllib.error
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def request(url, timeout=3.0, method="GET", headers=None, max_bytes=65536):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False          # recon must be able to inspect bad certificates
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    h = {"User-Agent": "ReconX/0.1 (authorised-scan)"}
    h.update(headers or {})
    try:
        r = opener.open(urllib.request.Request(url, method=method, headers=h), timeout=timeout)
    except urllib.error.HTTPError as e:
        r = e
    except Exception:
        return None
    try:
        status = r.code if isinstance(r, urllib.error.HTTPError) else r.status
        body = r.read(max_bytes).decode(errors="replace")
        return {"status": status, "headers": r.headers, "body": body}
    except Exception:
        return None
    finally:
        r.close()
