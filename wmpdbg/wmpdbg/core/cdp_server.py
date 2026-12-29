import asyncio
import json
import uuid
from http import HTTPStatus
from urllib.parse import urlsplit

from websockets.asyncio.server import serve

from wmpdbg.core.log import get_logger

log = get_logger("cdp")

_V8_DOMAINS = (
    "Runtime.",
    "Debugger.",
    "Profiler.",
    "HeapProfiler.",
    "Console.",
    "Schema.",
    "Inspector.",
    "Log.",
)

_CONTEXT_BOUND_METHODS = frozenset({
    "Runtime.evaluate",
    "Runtime.callFunctionOn",
    "Runtime.compileScript",
    "Runtime.globalLexicalScopeNames",
    "Runtime.queryObjects",
})

_COMMON_ENABLE_TO_DISABLE = {
    "Runtime.enable": "Runtime.disable",
    "Debugger.enable": "Debugger.disable",
}

_PASSTHROUGH_ENABLE_TO_DISABLE = {
    **_COMMON_ENABLE_TO_DISABLE,
    "Log.enable": "Log.disable",
    "CSS.enable": "CSS.disable",
}

_DISCONNECT_DISABLES_COMMON = (
    "Debugger.disable",
    "Runtime.disable",
)

_DISCONNECT_DISABLES_PASSTHROUGH = (
    "Debugger.disable",
    "Runtime.disable",
    "Log.disable",
    "CSS.disable",
    "Overlay.disable",
)


class CdpWebSocketServer:
    def __init__(self, provider, host="127.0.0.1", port=62000, title="WeChat MiniProgram", passthrough=False):
        self.provider = provider
        self.host = host
        self.port = port
        self.title = title
        self.passthrough = passthrough

        self._clients = set()
        self._server = None
        self._loop = None
        self._target_id = uuid.uuid4().hex.upper()

        self._reply_route = {}
        self._unique_to_numeric = {}
        self._fallback_context = None
        self._drop_reply_ids = set()
        self._inject_id = 990000

    def _ws_url(self):
        return f"ws://{self.host}:{self.port}/devtools/page/{self._target_id}"

    def _json_list(self):
        return [
            {
                "description": "wmpdbg WeChat mini-program logic layer",
                "id": self._target_id,
                "title": self.title,
                "type": "page",
                "url": "https://wmpdbg.local/wechat-miniprogram/logic-layer",
                "devtoolsFrontendUrl": (
                    f"/devtools/inspector.html?ws={self.host}:{self.port}"
                    f"/devtools/page/{self._target_id}"
                ),
                "webSocketDebuggerUrl": self._ws_url(),
            }
        ]

    def _json_version(self):
        return {
            "Browser": "wmpdbg",
            "Protocol-Version": "1.3",
            "User-Agent": "wmpdbg",
            "V8-Version": "wechat-appservice",
            "webSocketDebuggerUrl": self._ws_url(),
        }

    def _discovery_body(self, path):
        p = path.split("?", 1)[0].rstrip("/") or "/"
        if p in ("/json", "/json/list"):
            return json.dumps(self._json_list()).encode()
        if p == "/json/version":
            return json.dumps(self._json_version()).encode()
        if p == "/json/protocol":
            return b'{"version":{"major":1,"minor":3},"domains":[]}'
        return None

    async def _process_request(self, connection, request):
        if request.headers.get("Upgrade", "").lower() == "websocket":
            return None
        path = urlsplit(request.path).path
        body = self._discovery_body(path)
        if body is None:
            if path.startswith("/json"):
                return connection.respond(HTTPStatus.NOT_FOUND, "not found")
            if path in ("/", ""):
                resp = connection.respond(
                    HTTPStatus.OK,
                    "wmpdbg CDP endpoint\n\n"
                    "Open in Chromium:\n"
                    f"  devtools://devtools/bundled/inspector.html?ws={self.host}:{self.port}\n\n"
                    f"Discovery: http://{self.host}:{self.port}/json/list\n",
                )
                resp.headers["Content-Type"] = "text/plain; charset=utf-8"
                return resp
            return None
        resp = connection.respond(HTTPStatus.OK, "")
        resp.body = body
        resp.headers["Content-Type"] = "application/json; charset=utf-8"
        resp.headers["Content-Length"] = str(len(body))
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    def _decorate_context(self, ctx):
        out = dict(ctx)
        cid = out.get("id")
        out.setdefault("origin", "wmpdbg://wechat-appservice")
        aux = dict(out.get("auxData") or {})
        aux["frameId"] = f"{self._target_id}-{cid}" if cid is not None else self._target_id
        aux.setdefault("type", "default")
        aux["isDefault"] = True
        out["auxData"] = aux
        return out

    def _on_cdp_out(self, context_key, cdp_json_str):
        try:
            obj = json.loads(cdp_json_str)
        except Exception:
            obj = None

        if isinstance(obj, dict):
            mid = obj.get("id")
            if mid is not None and mid in self._drop_reply_ids:
                self._drop_reply_ids.discard(mid)
                return

            if not self.passthrough and obj.get("method") == "Runtime.executionContextCreated":
                ctx = (obj.get("params") or {}).get("context") or {}
                cid, uid = ctx.get("id"), ctx.get("uniqueId")
                if isinstance(cid, int):
                    if isinstance(uid, str) and uid:
                        self._unique_to_numeric[uid] = cid
                    if self._fallback_context is None:
                        self._fallback_context = cid
                obj.setdefault("params", {})["context"] = self._decorate_context(ctx)
                cdp_json_str = json.dumps(obj, ensure_ascii=False)

        if not self._loop or not self._clients:
            return

        route = None
        if isinstance(obj, dict) and "id" in obj:
            route = self._reply_route.pop(obj["id"], None)
        targets = [route] if route is not None else list(self._clients)
        for ws in targets:
            asyncio.run_coroutine_threadsafe(self._safe_send(ws, cdp_json_str), self._loop)

    async def _safe_send(self, ws, msg):
        try:
            await ws.send(msg)
        except Exception:
            pass

    def _forwardable(self, method):
        return self.passthrough or not method or method.startswith(_V8_DOMAINS)

    def _attach_context_id(self, obj):
        if self.passthrough or obj.get("method") not in _CONTEXT_BOUND_METHODS:
            return obj
        params = obj.setdefault("params", {})
        if not isinstance(params, dict):
            return obj
        uid = params.pop("uniqueContextId", None)
        exec_id = params.get("executionContextId")
        if params.get("contextId") is None:
            if uid is not None and str(uid) in self._unique_to_numeric:
                params["contextId"] = self._unique_to_numeric[str(uid)]
            elif exec_id is not None:
                params["contextId"] = exec_id
            elif self._fallback_context is not None:
                params["contextId"] = self._fallback_context
        return obj

    def _next_inject_id(self):
        self._inject_id += 1
        if self._inject_id >= 2_000_000_000:
            self._inject_id = 990000
        return self._inject_id

    def _inject_disable_msg(self, disable_method, session_id=None):
        if len(self._drop_reply_ids) > 2048:
            for old_id in sorted(list(self._drop_reply_ids))[:1024]:
                self._drop_reply_ids.discard(old_id)
        rid = self._next_inject_id()
        self._drop_reply_ids.add(rid)
        payload = {"id": rid, "method": disable_method}
        if session_id:
            payload["sessionId"] = session_id
        return json.dumps(payload)

    def _reset_backend_agents(self):
        methods = _DISCONNECT_DISABLES_PASSTHROUGH if self.passthrough else _DISCONNECT_DISABLES_COMMON
        self.provider.send_sequence("", [self._inject_disable_msg(m) for m in methods])

    async def _handler(self, websocket):
        self._clients.add(websocket)
        seen_enables = set()
        enable_map = _PASSTHROUGH_ENABLE_TO_DISABLE if self.passthrough else _COMMON_ENABLE_TO_DISABLE
        log.info("DevTools connected (clients=%d)", len(self._clients))
        try:
            async for message in websocket:
                if isinstance(message, bytes):
                    message = message.decode("utf-8", "replace")
                try:
                    obj = json.loads(message)
                except Exception:
                    obj = None
                method = obj.get("method") if isinstance(obj, dict) else None
                msg_id = obj.get("id") if isinstance(obj, dict) else None
                session_id = obj.get("sessionId") if isinstance(obj, dict) else None

                if method and not self._forwardable(method):
                    if msg_id is not None:
                        stub = {"id": msg_id, "result": {}}
                        if method == "Browser.getVersion":
                            stub["result"] = {
                                "protocolVersion": "1.3",
                                "product": "wmpdbg",
                                "revision": "0",
                                "userAgent": "wmpdbg",
                                "jsVersion": "V8",
                            }
                        await self._safe_send(websocket, json.dumps(stub))
                    continue

                if isinstance(obj, dict) and method:
                    obj = self._attach_context_id(obj)
                    message = json.dumps(obj, ensure_ascii=False)
                if isinstance(msg_id, int):
                    self._reply_route[msg_id] = websocket

                disable = enable_map.get(method)
                enable_key = (session_id or "", method)
                if disable is not None and enable_key not in seen_enables:
                    seen_enables.add(enable_key)
                    self.provider.send_sequence(
                        "",
                        [self._inject_disable_msg(disable, session_id=session_id), message],
                    )
                else:
                    self.provider.send("", message)
        except Exception as e:
            log.info("DevTools disconnected: %s", e)
        finally:
            self._clients.discard(websocket)
            for i in [i for i, ws in self._reply_route.items() if ws is websocket]:
                self._reply_route.pop(i, None)
            if not self._clients:
                self._reset_backend_agents()

    async def run_forever(self):
        self._loop = asyncio.get_running_loop()
        self.provider.start(self._on_cdp_out)
        self._server = await serve(
            self._handler,
            "0.0.0.0",
            self.port,
            max_size=32 * 1024 * 1024,
            process_request=self._process_request,
        )
        log.info("CDP ready on %s:%d", self.host, self.port)
        await asyncio.Future()

    async def shutdown(self):
        if self._server:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            except Exception:
                pass
        try:
            await asyncio.wait_for(asyncio.to_thread(self.provider.stop), timeout=4.0)
        except asyncio.TimeoutError:
            log.warning("provider cleanup timed out; exiting anyway")
        except Exception:
            pass
