"""The only outbound network access: fixed hosts, no redirects, cached, size limited."""
import hashlib
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx

ALLOWED_HOSTS = {"formulae.brew.sh", "services.nvd.nist.gov", "www.cisa.gov"}
NVD_HOST = "services.nvd.nist.gov"
MAX_BYTES = 40_000_000

_nvd_lock = threading.Lock()
_nvd_last = 0.0


class FetchError(Exception):
    """A source could not give a usable answer. Callers report 'unavailable'."""


def _cache_file(url: str) -> Path:
    return Path(os.environ.get("APP_CACHE", ".cache")) / (hashlib.sha256(url.encode()).hexdigest() + ".json")


def _read_cache(url: str, ttl_hours: int):
    try:
        entry = json.loads(_cache_file(url).read_text(encoding="utf-8"))
        age = datetime.now(timezone.utc) - datetime.fromisoformat(entry["fetched_at"])
        if 0 <= age.total_seconds() < ttl_hours * 3600:
            return entry["data"], entry["fetched_at"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None  # missing, damaged or expired entries are never used


def _wait_for_nvd() -> None:
    """NVD allows 5 requests per 30 seconds without a key, 50 with one."""
    global _nvd_last
    gap = 0.7 if os.environ.get("NVD_API_KEY") else 6.5
    with _nvd_lock:
        time.sleep(max(0.0, _nvd_last + gap - time.monotonic()))
        _nvd_last = time.monotonic()


def _download(url: str, headers: dict) -> bytes:
    with httpx.Client(timeout=30, follow_redirects=False) as client:
        with client.stream("GET", url, headers=headers) as response:
            if response.status_code != 200:
                raise FetchError(f"HTTP {response.status_code} from {urlsplit(url).hostname}")
            body = bytearray()
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > MAX_BYTES:
                    raise FetchError("response too large")
    return bytes(body)


def get_json(url: str, ttl_hours: int) -> tuple[dict, str]:
    """Return (data, time it was fetched)."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc not in ALLOWED_HOSTS:
        raise FetchError("host is not on the outbound allow list")
    cached = _read_cache(url, ttl_hours)
    if cached:
        return cached
    headers = {"User-Agent": "install-approval/0.2", "Accept": "application/json"}
    if parsed.netloc == NVD_HOST:
        if os.environ.get("NVD_API_KEY"):
            headers["apiKey"] = os.environ["NVD_API_KEY"]
        _wait_for_nvd()
    try:
        data = json.loads(_download(url, headers))
    except httpx.HTTPError as error:
        raise FetchError(f"{type(error).__name__} contacting {parsed.netloc}") from error
    except ValueError as error:
        raise FetchError("response is not JSON") from error
    if not isinstance(data, dict):
        raise FetchError("unexpected response shape")
    fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    path = _cache_file(url)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"fetched_at": fetched_at, "data": data}), encoding="utf-8")
    except OSError:
        pass
    return data, fetched_at
