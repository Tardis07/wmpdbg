import argparse
import asyncio
import json
import os
import signal
import sys
from pathlib import Path

from wmpdbg.core.cdp_server import CdpWebSocketServer
from wmpdbg.core.log import get_logger, setup_logging

_CONFIG = Path(__file__).resolve().parent.parent / "config.json"


def _make_provider(target, config, args):
    if target == "mac":
        from wmpdbg.radium.provider import MacRadiumProvider

        return MacRadiumProvider(config=config, process=args.process)
    if target == "windows":
        from wmpdbg.radium.provider import WindowsRadiumProvider

        return WindowsRadiumProvider(config=config, process=args.process)
    if target == "linux":
        from wmpdbg.radium.provider import LinuxRadiumProvider

        return LinuxRadiumProvider(config=config, process=args.process)
    if target == "android":
        from wmpdbg.android.provider import AndroidInspectorProvider

        return AndroidInspectorProvider(config=config, process=args.process)
    raise SystemExit(f"unsupported target: {target}")


def _build_parser():
    p = argparse.ArgumentParser(prog="wmpdbg", description="WeChat mini-program logic-layer Chrome DevTools debugger")
    p.add_argument("--target", choices=["mac", "windows", "android", "linux"], required=True)
    p.add_argument("--cdp-port", type=int, default=None)
    p.add_argument("--process", default=None)
    return p


def _devtools_url(cdp_port):
    return f"devtools://devtools/bundled/inspector.html?ws=127.0.0.1:{cdp_port}"


def _cyan(text):
    if not sys.stdout.isatty():
        return text
    return f"\033[96m{text}\033[0m"


def main(argv=None):
    args = _build_parser().parse_args(argv)
    setup_logging()
    log = get_logger("cli")

    if not _CONFIG.exists():
        log.error("config not found: %s", _CONFIG)
        return 2
    config = json.loads(_CONFIG.read_text(encoding="utf-8"))
    cdp_port = args.cdp_port or config.get("ports", {}).get("cdp_port", 62000)

    try:
        provider = _make_provider(args.target, config, args)
    except RuntimeError as e:
        log.error("%s", e)
        return 2
    server = CdpWebSocketServer(provider, port=cdp_port, passthrough=provider.passthrough)

    print(f"\n[wmpdbg] open in Chromium:\n{_cyan(_devtools_url(cdp_port))}\n", flush=True)

    async def _serve():
        loop = asyncio.get_running_loop()
        stop = loop.create_future()
        interrupts = {"n": 0}

        def _request_stop():
            interrupts["n"] += 1
            if interrupts["n"] >= 2:
                os._exit(130)
            if not stop.done():
                stop.set_result(None)

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, _request_stop)
            except NotImplementedError:
                signal.signal(sig, lambda *_: loop.call_soon_threadsafe(_request_stop))

        server_task = asyncio.ensure_future(server.run_forever())
        await asyncio.wait({server_task, stop}, return_when=asyncio.FIRST_COMPLETED)

        if server_task.done():
            exc = server_task.exception()
            await server.shutdown()
            try:
                provider.stop()
            except Exception:
                pass
            if exc:
                log.error("%s", exc)
                os._exit(2)
            return

        log.info("shutting down (press Ctrl-C again to force)")
        server_task.cancel()
        try:
            await server_task
        except (asyncio.CancelledError, Exception):
            pass
        await server.shutdown()
        try:
            provider.stop()
        except Exception as e:
            log.warning("provider shutdown error: %s", e)
        os._exit(0)

    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        os._exit(130)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
