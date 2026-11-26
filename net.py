"""Shared transport: clients, user agents, proxy rotation, live meter."""

from __future__ import annotations

import asyncio
import logging
import random
import threading
import time
from pathlib import Path

import httpx

# Process-wide cancel flag. The TUI sets it; long-running workers check it.
STOP = threading.Event()

logging.getLogger("httpx").setLevel(logging.CRITICAL)
logging.getLogger("httpcore").setLevel(logging.CRITICAL)

UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
]


def ua() -> str:
    return random.choice(UAS)


def headers(extra: dict | None = None) -> dict:
    h = {
        "User-Agent": ua(),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-Dest": "document",
        "Upgrade-Insecure-Requests": "1",
        "Connection": "keep-alive",
    }
    if extra:
        h.update(extra)
    return h


def client(proxy: str | None = None, **kw) -> httpx.AsyncClient:
    opts = dict(
        http2=True,
        timeout=httpx.Timeout(25.0, connect=12.0),
        verify=False,
        follow_redirects=True,
        limits=httpx.Limits(max_connections=None, max_keepalive_connections=None),
    )
    opts.update(kw)
    if proxy:
        opts["proxy"] = proxy
    return httpx.AsyncClient(**opts)


def load_proxies(path: str | None) -> list[str]:
    if not path:
        return []
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "://" not in line:
            line = "http://" + line
        out.append(line)
    return out


class Meter:
    """Live counters for any long-running operation."""

    def __init__(self, label: str = "ops") -> None:
        self.label = label
        self.ok = 0
        self.err = 0
        self.bytes = 0
        self.t0 = time.monotonic()
        self._last = self.t0
        self._last_ok = 0

    def hit(self, ok: bool, nbytes: int = 0) -> None:
        if ok:
            self.ok += 1
            self.bytes += nbytes
        else:
            self.err += 1

    def rps(self) -> float:
        d = time.monotonic() - self.t0
        return self.ok / d if d > 0 else 0.0

    def line(self) -> str:
        now = time.monotonic()
        dt = now - self._last
        dr = self.ok - self._last_ok
        self._last, self._last_ok = now, self.ok
        inst = dr / dt if dt > 0 else 0.0
        return (
            f"[{self.label}] ok={self.ok} err={self.err} "
            f"rps={inst:.1f} avg={self.rps():.1f} "
            f"data={self.bytes / 1048576:.2f}MB t={now - self.t0:.0f}s"
        )


async def reporter(meter: Meter, stop: asyncio.Event, every: float = 2.0) -> None:
    while not stop.is_set():
        print(meter.line(), flush=True)
        try:
            await asyncio.wait_for(stop.wait(), timeout=every)
        except asyncio.TimeoutError:
            continue
