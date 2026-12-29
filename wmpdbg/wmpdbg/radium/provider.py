import asyncio
import json
import platform
import random
import threading
import time
from pathlib import Path

from wmpdbg.core.log import get_logger
from wmpdbg.core.provider import Provider
from wmpdbg.radium import detect, offsets, protocol

log = get_logger("radium")

_FRIDA_JS = Path(__file__).resolve().parent / "frida_scripts.js"
RECONNECT_PORT = 9421


class RadiumProvider(Provider):
    passthrough = True

    def __init__(self, config, process=None):
        self.config = config
        self.process = process
        self._cdp_out = None
        self._sessions = []
        self._scripts = []
        self._server = None
        self._runtime_clients = []
        self._loop = None
        self._send_lock = None
        self._seq = 0

    def _detect(self):
        raise NotImplementedError

    def _load_offsets(self, info):
        raise NotImplementedError

    def _attach_hint(self, info):
        return ""

    def _hook_abi(self, resolved):
        raise NotImplementedError

    def start(self, cdp_out):
        self._cdp_out = cdp_out
        info = self._detect()
        resolved = self._load_offsets(info)
        log.info("WeChatAppEx build=%s pids=%s", resolved.get("__build"), info.get("pids"))

        self._start_debug_server()
        self._attach(info, resolved)
        log.info("ready; open a mini-program now")

    def _start_debug_server(self):
        from websockets.asyncio.server import serve

        async def handler(ws):
            self._runtime_clients.append(ws)
            log.info("runtime connected")
            try:
                async for message in ws:
                    raw = message if isinstance(message, (bytes, bytearray)) else message.encode("latin1")
                    try:
                        category, inner = protocol.decode_debug_message(bytes(raw))
                    except Exception:
                        continue
                    if category == protocol.CATEGORY_CHROME_DEVTOOLS_RESULT:
                        payload, jsctx = protocol.decode_chrome_devtools(inner)
                        if payload and self._cdp_out:
                            self._cdp_out(jsctx, payload)
            except Exception:
                pass
            finally:
                if ws in self._runtime_clients:
                    self._runtime_clients.remove(ws)

        async def serve_forever():
            self._send_lock = asyncio.Lock()
            self._server = await serve(handler, "127.0.0.1", RECONNECT_PORT, max_size=32 * 1024 * 1024)
            await asyncio.Future()

        def run():
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)
            try:
                self._loop.run_until_complete(serve_forever())
            except Exception as e:
                log.error("debug server crashed: %s", e)

        threading.Thread(target=run, daemon=True, name="radium-debug-server").start()
        time.sleep(0.4)

    def _attach(self, info, resolved):
        import frida

        device = frida.get_local_device()
        pids = list(info.get("pids") or [])
        if self.process:
            try:
                pids = [int(self.process)]
            except ValueError:
                pass
        pids = detect.alive_pids(pids)
        if not pids:
            raise RuntimeError("WeChatAppEx is not running; open a mini-program first, then re-run.")

        payload = {**resolved, **self._hook_abi(resolved), "reconnectPort": RECONNECT_PORT}
        src = _FRIDA_JS.read_text(encoding="utf-8").replace("@@CONFIG@@", json.dumps(payload, ensure_ascii=False))

        def on_message(message, _data):
            if message.get("type") == "send":
                log.info("%s", message.get("payload"))
            elif message.get("type") == "error":
                log.error("%s", message.get("description") or message)

        attached, last_err = 0, None
        for pid in pids:
            try:
                session = device.attach(pid)
                script = session.create_script(src)
                script.on("message", on_message)
                script.load()
                self._sessions.append(session)
                self._scripts.append(script)
                attached += 1
                log.info("hooked pid=%s", pid)
            except Exception as e:
                last_err = e

        if attached == 0:
            msg = "failed to attach to any WeChatAppEx process."
            if last_err:
                msg += f" last error: {last_err}."
            raise RuntimeError(msg + self._attach_hint(info))

    def send(self, context_key, cdp_json_str):
        self.send_sequence(context_key, [cdp_json_str])

    def send_sequence(self, context_key, messages):
        if not messages or not self._runtime_clients or not self._loop:
            return
        blobs = []
        for cdp_json_str in messages:
            self._seq += 1
            blobs.append(
                protocol.encode_chrome_devtools(
                    cdp_json_str,
                    op_id=random.randint(1, 2**31 - 1),
                    jscontext_id=context_key or "",
                    seq=self._seq,
                )
            )

        async def _send_batch():
            if self._send_lock is not None:
                async with self._send_lock:
                    await _flush()
            else:
                await _flush()

        async def _flush():
            for ws in list(self._runtime_clients):
                for blob in blobs:
                    try:
                        await ws.send(blob)
                    except Exception:
                        if ws in self._runtime_clients:
                            self._runtime_clients.remove(ws)
                        break

        asyncio.run_coroutine_threadsafe(_send_batch(), self._loop)

    def stop(self):
        for script in self._scripts:
            try:
                script.unload()
            except Exception:
                pass
        for session in self._sessions:
            try:
                session.detach()
            except Exception:
                pass
        self._scripts.clear()
        self._sessions.clear()
        if self._loop:
            try:
                self._loop.call_soon_threadsafe(self._loop.stop)
            except Exception:
                pass


class MacRadiumProvider(RadiumProvider):
    def _detect(self):
        return detect.detect_mac()

    def _load_offsets(self, info):
        return offsets.load_mac(self.config, str(info.get("build") or "") or None)

    def _hook_abi(self, resolved):
        return {"module": "WeChatAppEx Framework", "debugReg": "x1", "filterMode": "retval"}

    def _attach_hint(self, info):
        sip = info.get("sip_enabled")
        msg = " macOS WeChatAppEx uses Hardened Runtime, so sudo alone will not help."
        if sip is True:
            msg += " SIP is ENABLED — reboot into Recovery, run `csrutil disable`, reboot, then retry."
        elif sip is False:
            msg += " SIP is disabled; check that WeChatAppEx is alive and Terminal has Developer Tools access."
        else:
            msg += " Check `csrutil status`; if enabled, disable SIP."
        return msg


class WindowsRadiumProvider(RadiumProvider):
    def _detect(self):
        return detect.detect_windows()

    def _load_offsets(self, info):
        return offsets.load_windows(self.config, str(info.get("build") or "") or None)

    def _hook_abi(self, resolved):
        return {"module": "flue.dll", "debugReg": "rdx", "filterMode": "outptr"}


class LinuxRadiumProvider(RadiumProvider):
    def _detect(self):
        return detect.detect_linux()

    def _load_offsets(self, info):
        return offsets.load_linux(self.config, str(info.get("build") or "") or None)

    def _hook_abi(self, resolved):
        build = str(resolved.get("__build") or "")
        is_arm64 = build.endswith("-arm64") or (
            not build.endswith("-x86_64") and platform.machine().lower() in ("aarch64", "arm64")
        )
        return {
            "module": "WeChatAppEx",
            "debugReg": "x1" if is_arm64 else "rsi",
            "filterMode": "retval",
        }

    def _attach_hint(self, info):
        return (
            " On Linux, ensure ptrace is permitted: `kernel.yama.ptrace_scope` must be 0"
            " (`sudo sysctl -w kernel.yama.ptrace_scope=0`), or run as root"
            " (`sudo -E python -m wmpdbg --target linux`)."
        )
