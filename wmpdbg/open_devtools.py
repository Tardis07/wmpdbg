#!/usr/bin/env python3
"""Open a Chrome DevTools (devtools://) front-end for a wmpdbg CDP endpoint.

Chromium no longer allows opening devtools:// URLs from the CLI / omnibox,
so we drive a Chromium instance over its own remote-debugging port and use
Target.createTarget, which still permits it.

Usage:
  python open_devtools.py [--cdp-host 127.0.0.1] [--cdp-port 62000]
                          [--browser-port 9333] [--chromium chromium]

The script starts (or reuses) a Chromium with --remote-debugging-port, then
opens devtools://devtools/bundled/inspector.html?ws=<cdp_host>:<cdp_port>.
"""

import argparse
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

from pathlib import Path


def _port_open(port, host="127.0.0.1"):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _get(url):
    return json.load(urllib.request.urlopen(url, timeout=5))


def _ws_send(ws_url, method, params=None):
    import websockets

    import asyncio

    async def run():
        async with websockets.connect(ws_url, max_size=32 * 1024 * 1024) as ws:
            await ws.send(json.dumps({"id": 1, "method": method, "params": params or {}}))
            return json.loads(await asyncio.wait_for(ws.recv(), 10))

    return asyncio.run(run())


def main():
    p = argparse.ArgumentParser(description="Open DevTools front-end for a wmpdbg CDP endpoint")
    p.add_argument("--cdp-host", default="127.0.0.1", help="wmpdbg CDP host (default 127.0.0.1)")
    p.add_argument("--cdp-port", type=int, default=62000, help="wmpdbg CDP port (default 62000)")
    p.add_argument("--browser-port", type=int, default=9333, help="Chromium remote-debugging port (default 9333)")
    p.add_argument("--chromium", default=None, help="Chromium/Chrome binary (default: auto)")
    args = p.parse_args()

    devtools_url = f"devtools://devtools/bundled/inspector.html?ws={args.cdp_host}:{args.cdp_port}"

    if not _port_open(args.browser_port):
        exe = args.chromium
        if not exe:
            for cand in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome"):
                exe = shutil.which(cand)
                if exe:
                    break
        if not exe:
            print("error: no Chromium/Chrome binary found; pass --chromium", file=sys.stderr)
            return 2
        profile = Path(tempfile.gettempdir()) / f"wmpdbg-devtools-profile-{args.browser_port}"
        subprocess.Popen(
            [exe, f"--user-data-dir={profile}", "--no-first-run", "--window-size=1400,900",
             f"--remote-debugging-port={args.browser_port}", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        for _ in range(40):
            if _port_open(args.browser_port):
                break
            time.sleep(0.25)
        else:
            print(f"error: Chromium did not open port {args.browser_port}", file=sys.stderr)
            return 2

    targets = _get(f"http://127.0.0.1:{args.browser_port}/json/list")
    page = next((t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")), None)
    if not page:
        print("error: no debuggable page found in Chromium", file=sys.stderr)
        return 2

    resp = _ws_send(page["webSocketDebuggerUrl"], "Target.createTarget", {"url": devtools_url})
    if "result" not in resp:
        print(f"error: createTarget failed: {resp}", file=sys.stderr)
        return 2
    print(f"DevTools opened: {devtools_url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
