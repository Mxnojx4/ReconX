import ipaddress
import pytest
from reconx.scope import Scope, ScopeError
from reconx.pipeline import Context, run_pipeline


def make():
    return Scope(["example.com"], [ipaddress.ip_network("10.0.0.0/24")])


def test_domain_and_subdomain_in_scope():
    s = make()
    assert s.allows("example.com") and s.allows("api.example.com")


def test_lookalike_domain_out_of_scope():
    assert not make().allows("evil-example.com")


def test_cidr():
    s = make()
    assert s.allows("10.0.0.5") and not s.allows("10.0.1.5")


def test_pipeline_refuses_out_of_scope():
    with pytest.raises(ScopeError):
        run_pipeline(Context("8.8.8.8", make()), ["ports"])


def test_findings_severity():
    from reconx.findings import analyse, summary
    rep = {"modules": {
        "ports": {"scan": [{"host": "h", "open": [{"port": 6379}, {"port": 21}, {"port": 80}]}]},
        "http": {"web": [{"url": "http://h:80/", "status": 200,
                          "missing_security_headers": ["Strict-Transport-Security", "Content-Security-Policy"]}]}}}
    f = analyse(rep)
    assert f[0]["severity"] == "high" and "Redis" in f[0]["title"]
    assert summary(f) == {"high": 1, "medium": 1, "low": 1, "info": 1}  # HSTS skipped on plain http


def test_tls_findings():
    from reconx.findings import analyse
    rep = {"modules": {"tls": {"certs": [
        {"host": "h", "port": 443, "days_left": -3, "self_signed": True, "hostname_match": False,
         "verify_error": "self-signed certificate", "legacy_protocol": "TLSv1"}]}}}
    titles = [f["title"] for f in analyse(rep)]
    assert any("expired" in t for t in titles) and any("Self-signed" in t for t in titles)
    assert any("match" in t for t in titles) and any("Legacy" in t for t in titles)


def test_web_and_api_findings():
    from reconx.findings import analyse
    rep = {"modules": {
        "web": {"checks": [{"url": "http://h", "cookies": [{"name": "sessionid", "secure": False, "httponly": False, "samesite": "", "https": False}],
                            "cors": {"acao": "https://reconx-test.invalid", "acac": "true"}, "trace_enabled": False,
                            "risky_methods": [], "powered_by": "", "files": {"security.txt": True}}]},
        "api": {"apis": [{"base": "http://h", "spec_url": "http://h/openapi.json", "endpoint_count": 2,
                          "has_security_schemes": True, "probed": 1, "rate_limit_headers": False,
                          "exposed_unauth": ["/api/users"]}]}}}
    f = analyse(rep)
    titles = [x["title"] for x in f]
    assert any("CORS reflects" in t for t in titles) and any("HttpOnly" in t for t in titles)
    broken = [x for x in f if x["owasp"].startswith("API2")]
    assert broken and broken[0]["severity"] == "high"
