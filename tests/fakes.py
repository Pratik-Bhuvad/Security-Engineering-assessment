"""HAND-WRITTEN stand-ins for the three APIs. These are NOT recorded responses
and the numbers and CVE ids in them are invented test data.
"""
from urllib.parse import parse_qs, urlsplit

CURRENT = {"visual-studio-code": "1.148.0", "google-chrome": "150.0.7000.1", "anydesk": "9.8.1",
           "qbittorrent": "5.1.4", "docker-desktop": "4.99.0,245822", "wireshark-app": "4.6.9",
           "tor-browser": "16.0.3"}
FETCHED = "2026-01-01T00:00:00+00:00"


def cask(token, **changes):
    data = {"token": token, "version": CURRENT[token], "url": "https://example.invalid/app.dmg",
            "sha256": "a" * 64, "homepage": "https://example.invalid", "deprecated": False,
            "disabled": False, "deprecation_reason": None, "disable_reason": None}
    return data | changes


def cve(number, score=None, exploited=False):
    body = {"id": f"CVE-2000-{number:04d}", "metrics": {}}
    if score is not None:
        body["metrics"] = {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]}
    if exploited:
        body["cisaExploitAdd"] = "2000-01-01"
    return {"cve": body}


class Fake:
    def __init__(self):
        self.casks = {"qbittorrent": {"disabled": True, "disable_reason": "fails_gatekeeper_check"}}
        self.cves = {"chrome:114": [cve(1, 8.8, exploited=True)]}
        self.kev = [f"CVE-1999-{i:04d}" for i in range(600)]
        self.product_known = True
        self.urls = []

    def __call__(self, url, ttl_hours):
        self.urls.append(url)
        parts = urlsplit(url)
        if parts.netloc == "formulae.brew.sh":
            token = parts.path.rsplit("/", 1)[1].removesuffix(".json")
            return cask(token, **self.casks.get(token, {})), FETCHED
        if parts.netloc == "www.cisa.gov":
            return {"vulnerabilities": [{"cveID": i} for i in self.kev]}, FETCHED
        query = parse_qs(parts.query)
        if "virtualMatchString" in query:
            return {"totalResults": int(self.product_known), "vulnerabilities": []}, FETCHED
        _, _, _, _, product, version, *_ = query["cpeName"][0].split(":")
        items = self.cves.get(f"{product}:{version.split('.')[0]}", [])
        return {"totalResults": len(items), "vulnerabilities": items}, FETCHED
