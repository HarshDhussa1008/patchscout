"""Tiny HTTP client: JSON over urllib with an on-disk cache, retries and
per-host rate limiting. Honors HTTPS_PROXY/HTTP_PROXY and an optional
corporate CA bundle."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

from patchscout import __version__

USER_AGENT = f"patchscout/{__version__} (+https://github.com/patchscout/patchscout)"


class HttpError(Exception):
    def __init__(self, url: str, status: Optional[int], message: str):
        super().__init__(f"{status or ''} {message} ({url})".strip())
        self.status = status
        self.url = url


class Cache:
    """SQLite key/value cache with per-entry expiry. Thread safe."""

    def __init__(self, path: Optional[str]):
        self._lock = threading.Lock()
        self._db = None
        if path:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            self._db = sqlite3.connect(path, check_same_thread=False)
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS cache (k TEXT PRIMARY KEY, v TEXT, exp REAL)"
            )
            self._db.commit()

    def get(self, key: str) -> Any:
        if not self._db:
            return None
        with self._lock:
            row = self._db.execute("SELECT v, exp FROM cache WHERE k=?", (key,)).fetchone()
        if not row or row[1] < time.time():
            return None
        return json.loads(row[0])

    def set(self, key: str, value: Any, ttl: float) -> None:
        if not self._db or ttl <= 0:
            return
        with self._lock:
            self._db.execute(
                "REPLACE INTO cache (k, v, exp) VALUES (?, ?, ?)",
                (key, json.dumps(value), time.time() + ttl),
            )
            self._db.commit()


class HttpClient:
    def __init__(
        self,
        cache: Optional[Cache] = None,
        ca_bundle: str = "",
        timeout: float = 30,
        retries: int = 3,
    ):
        self.cache = cache or Cache(None)
        self.timeout = timeout
        self.retries = retries
        self._ctx = ssl.create_default_context(cafile=ca_bundle or None)
        self._intervals: Dict[str, float] = {}
        self._last: Dict[str, float] = {}
        self._host_locks: Dict[str, threading.Lock] = {}
        self._meta_lock = threading.Lock()

    # -- rate limiting -------------------------------------------------
    def set_min_interval(self, host: str, seconds: float) -> None:
        self._intervals[host] = seconds

    def _wait_turn(self, host: str) -> None:
        interval = self._intervals.get(host, 0)
        if not interval:
            return
        with self._meta_lock:
            lock = self._host_locks.setdefault(host, threading.Lock())
        with lock:
            delay = self._last.get(host, 0) + interval - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            self._last[host] = time.monotonic()

    # -- requests ------------------------------------------------------
    def request_json(
        self,
        method: str,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        body: Any = None,
        headers: Optional[Dict[str, str]] = None,
        ttl: float = 0,
        allow_404: bool = False,
    ) -> Any:
        if params:
            url = f"{url}?{urllib.parse.urlencode(params, safe=':*')}"
        cache_key = None
        if ttl:
            raw = method + url + (json.dumps(body, sort_keys=True) if body is not None else "")
            cache_key = hashlib.sha256(raw.encode()).hexdigest()
            hit = self.cache.get(cache_key)
            if hit is not None:
                return hit["v"]

        hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        hdrs.update(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"

        host = urllib.parse.urlparse(url).hostname or ""
        last_err: Optional[Exception] = None
        for attempt in range(self.retries):
            self._wait_turn(host)
            req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=self._ctx) as resp:
                    text = resp.read().decode("utf-8", "replace")
                    value = json.loads(text) if text.strip() else None
                    break
            except urllib.error.HTTPError as e:
                if e.code == 404 and allow_404:
                    value = None
                    break
                last_err = HttpError(url, e.code, e.reason or "")
                if e.code in (403, 429, 500, 502, 503, 504) and attempt + 1 < self.retries:
                    retry_after = e.headers.get("Retry-After") if e.headers else None
                    time.sleep(float(retry_after) if retry_after and retry_after.isdigit() else 2 ** (attempt + 2))
                    continue
                raise last_err from None
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                last_err = HttpError(url, None, str(getattr(e, "reason", e)))
                if attempt + 1 < self.retries:
                    time.sleep(2 ** (attempt + 1))
                    continue
                raise last_err from None
        else:  # pragma: no cover
            raise last_err or HttpError(url, None, "request failed")

        if cache_key:
            self.cache.set(cache_key, {"v": value}, ttl)
        return value

    def get_bytes(self, url: str, timeout: float = 120) -> bytes:
        """Plain binary download (follows redirects), no caching."""
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout, context=self._ctx) as resp:
            return resp.read()

    def get_json(self, url: str, **kw: Any) -> Any:
        return self.request_json("GET", url, **kw)

    def post_json(self, url: str, body: Any, **kw: Any) -> Any:
        return self.request_json("POST", url, body=body, **kw)
