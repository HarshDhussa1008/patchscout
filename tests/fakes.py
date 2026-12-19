"""Offline stand-in for HttpClient, routing URLs to canned responses."""

import re


class FakeHttp:
    def __init__(self, routes):
        self.routes = routes          # list of (regex, response or callable)
        self.calls = []

    def set_min_interval(self, host, seconds):
        pass

    def request_json(self, method, url, params=None, body=None, headers=None, ttl=0, allow_404=False):
        self.calls.append((method, url, params, body))
        for pattern, resp in self.routes:
            if re.search(pattern, url):
                return resp(url, params, body) if callable(resp) else resp
        if allow_404:
            return None
        raise AssertionError(f"unexpected request {method} {url} {params}")

    def get_json(self, url, **kw):
        return self.request_json("GET", url, **kw)

    def post_json(self, url, body, **kw):
        return self.request_json("POST", url, body=body, **kw)


def nvd_cve(cve_id, criteria, severity="HIGH", score=7.5, kev=False, **ranges):
    match = {"vulnerable": True, "criteria": criteria}
    match.update(ranges)
    cve = {
        "id": cve_id,
        "published": "2026-01-02T00:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": f"Test description for {cve_id}"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": severity}}]},
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [match]}]}],
    }
    if kev:
        cve["cisaExploitAdd"] = "2026-01-05"
    return {"cve": cve}
