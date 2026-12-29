#!/usr/bin/env python3
DOC = """\
================[快速使用]================
GET /search?q=...&page=0

GET /pkg?appid=wx...
GET /pkg?appid=wx1...,wx2...

GET /appinfo?appid=wx...
GET /batchappinfo?appid=wx1...,wx2...



================[完整说明]================
GET /search?q=<keyword>&page=0[&type=raw]
GET /pkg?appid=<id1>[,<id2>,...][&package_type=0][&module=<name>][&encrypt=0][&version=0]
GET /appinfo?appid=<id>
GET /batchappinfo?appid=<id1>[,<id2>,...]



[GET /search]
  Param  Required  Default  Desc
  -----  --------  -------  -------------------------------------------
  q      yes       -        搜索关键词
  page   no        0        页码 (offset = page * 20)
  type   no        -        传 raw 返回微信原始 JSON, 不传返回解析列表

  示例:
    GET /search?q=医院&page=0
    GET /search?q=医院&page=0&type=raw



[GET /pkg]
  Param         Required  Default  Desc
  ------------  --------  -------  -------------------------------------------
  appid         yes       -        单个或逗号分隔多个 AppID
  package_type  no        0        包类型 (整数)
  module        no        null     模块名 (字符串)
  encrypt       no        0        0=明文v0, 1=混合加密v1
  version       no        0        版本 (整数, 0=拉取最新版)

  package_type:
  Type  Module    Format    Desc
  ----  --------  --------  -------------------------------------------
  0     omit      wxapkg    全量整包 (主包 + 分包 + 捆绑插件)
  2     omit      wxapkg    Widget 包 (/widget.js, 极少见)
  4     required  wxapkg    单模块/分包 (含捆绑插件)
  6     omit      wxapkg    独立插件包 (__PLUGINCODE__)
  8     omit      protobuf  JS SourceMap (/__FULL__/app-service.js.map)
  12    omit      wxapkg    去单插件整包
  13    required  wxapkg    去单插件单模块
  15    omit      json      sitemap.json
  22    omit      wxapkg    去多插件整包
  23    required  wxapkg    去多插件单模块
  28    omit      protobuf  插件调用元数据
  999   omit      wxapkg    未编译源码包 (.wxml/.wxss/.js/.json, 极少见)

  说明:
  - 批次内含非法 appid 时, 整批 CGI 返回 cgiErrCode=-10002.
  - 对未发布插件的 appid 传 package_type=6 时, 整批 CGI 返回 cgiErrCode=-217.
  - 对 8/15/22/28 传 module=__APP__ 时 CGI 虽返回 md5, 但 CDN 返回 HTTP 404.
  - appinfo 中的 16/17/24/25 为 0/4/22/23 的 v1 加密版, 直接传作 package_type 返回空 md5,
    需传对应基础类型并配合 encrypt=1 获取.

  示例:
    GET /pkg?appid=wx1...,wx2...
    GET /pkg?appid=wx...&package_type=4&module=__APP__
    GET /pkg?appid=wx...&package_type=4&module=/subpkg/
    GET /pkg?appid=wx...&package_type=6
    GET /pkg?appid=wx...&package_type=0&encrypt=1



[GET /appinfo]
  Param  Required  Default  Desc
  -----  --------  -------  -------------------------------------------
  appid  yes       -        单个 AppID

  示例:
    GET /appinfo?appid=wx...



[GET /batchappinfo]
  Param  Required  Default  Desc
  -----  --------  -------  -------------------------------------------
  appid  yes       -        单个或逗号分隔多个 AppID

  说明:
  - 批次内含非法 appid 时, 整批 CGI 返回 cgiErrCode=-10001.
  - 响应顺序由服务端决定, 与请求顺序可能不一致.
  - 单批请求建议不超过 100 个.

  示例:
    GET /batchappinfo?appid=wx1...,wx2...
"""

import frida
import json
import os
import re
import sys
import threading
import time
import uuid
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
HOOK_JS = os.path.join(SCRIPT_DIR, "hook.js")
SYMBOLS_JSON = os.path.join(SCRIPT_DIR, "symbols.json")
PACKAGE = "com.tencent.mm"
PORT = 5100
MAX_CONCURRENCY = 8
SEARCH_TIMEOUT = 30.0
PKG_TIMEOUT = 60.0
APPINFO_TIMEOUT = 30.0
BATCH_APPINFO_TIMEOUT = 60.0
INIT_TIMEOUT = 60

script = None
session = None  # 需全局持有: Session 对象被回收后 detached 回调不会再触发
init_event = threading.Event()
init_result: dict = {}
rpc_lock = threading.Lock()

pending_searches: dict[str, dict] = {}
pending_lock = threading.Lock()
request_slots = threading.BoundedSemaphore(MAX_CONCURRENCY)

HTML_TAG_RE = re.compile(r"<[^>]+>")


def on_message(message, _data):
    if message["type"] != "send":
        print(f"[frida-err] {message.get('description', message)}", flush=True)
        return

    payload = message["payload"]
    if isinstance(payload, str):
        print(f"[js] {payload}", flush=True)
        return

    msg_type = payload.get("type")

    if msg_type == "init":
        init_result.clear()
        init_result.update(payload)
        init_event.set()

    elif msg_type == "searchResult":
        sid = payload.get("searchId")
        with pending_lock:
            entry = pending_searches.get(sid)
            if entry:
                entry["payload"] = payload
                entry["event"].set()

    elif msg_type == "log":
        print(f"[js] {payload.get('message', '')}", flush=True)


# ── RPC ──
# hook 的 RPC 导出分两类 (命名约定见 hook.js 文件头):
#   trigger_*  异步: 派发 CGI 后立即返回 id, 结果经 send 消息回传
#   fetch_*    同步: 阻塞至 CGI 返回, 结果即 RPC 返回值
# Frida 在 hook 的 JS 线程上逐个执行 RPC, 并发请求会在 hook 侧排队.

def call_rpc(method: str, *args, timeout: float) -> dict:
    deadline = time.monotonic() + timeout
    if not rpc_lock.acquire(timeout=timeout):
        return {"error": f"RPC {method} 等待队列超时 ({timeout}s)"}

    result = [None]
    error = [None]

    def worker():
        try:
            result[0] = getattr(script.exports_sync, method)(*args)
        except Exception as e:
            error[0] = str(e)
        finally:
            rpc_lock.release()

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    rem = max(0.5, deadline - time.monotonic())
    t.join(timeout=rem)

    if t.is_alive():
        return {"error": f"RPC {method} 超时 ({timeout}s)"}
    if error[0]:
        return {"error": f"RPC 调用失败: {error[0]}"}
    return result[0] or {"error": "empty result"}


# ── 搜索 ──

def search(keyword: str, offset: int = 0) -> dict:
    # 先登记再派发: hook 派发失败时, searchResult 会先于 RPC 返回到达
    search_id = uuid.uuid4().hex
    event = threading.Event()
    with pending_lock:
        pending_searches[search_id] = {"event": event, "payload": None}

    ret = call_rpc("trigger_search", search_id, keyword, offset, timeout=SEARCH_TIMEOUT)
    if ret.get("error"):
        with pending_lock:
            pending_searches.pop(search_id, None)
        return ret

    if not event.wait(timeout=SEARCH_TIMEOUT):
        with pending_lock:
            pending_searches.pop(search_id, None)
        return {"error": f"搜索超时 ({SEARCH_TIMEOUT}s)"}

    with pending_lock:
        result = pending_searches.pop(search_id, {}).get("payload", {})

    if result.get("error"):
        return {"error": result["error"]}

    json_str = result.get("json", "")
    if not json_str:
        return {"error": "响应 JSON 为空"}
    return json.loads(json_str)


def strip_html(text: str) -> str:
    return HTML_TAG_RE.sub("", text) if text else ""


def extract_miniapps(raw: dict) -> dict:
    items = []
    for group in raw.get("data") or []:
        for sub_box in group.get("subBoxes", []):
            for item in sub_box.get("items", []):
                parsed = _parse_normal_item(item) or _parse_ad_item(item)
                if parsed:
                    items.append(parsed)
    has_more = raw.get("continueFlag", 0) == 1
    return {"items": items, "total": len(items), "hasMore": has_more}


def _parse_normal_item(item: dict) -> dict | None:
    jump = item.get("jumpInfo")
    if not jump or jump.get("jumpType") != 2:
        return None
    app_id = jump.get("appID", "")
    if not app_id:
        return None

    source = item.get("source", {})
    comment = item.get("serviceComment", {}).get("comment", {})
    result = {
        "appId": app_id,
        "originalId": jump.get("userName", ""),
        "name": strip_html(item.get("title", "")),
        "desc": strip_html(item.get("desc", "")),
        "iconUrl": item.get("iconUrl", ""),
        "owner": strip_html(source.get("title", "")),
        "verified": source.get("auth") == 1,
    }
    if item.get("isMinigame") == 1:
        result["isMinigame"] = True
    if comment.get("score"):
        result["score"] = comment["score"]
        result["scoreCount"] = comment.get("score_times", 0)
    return result


def _parse_ad_item(item: dict) -> dict | None:
    app_id = item.get("app_id", "")
    jump = item.get("jump_info")
    if not app_id or not jump:
        return None
    title = strip_html(item.get("title", ""))
    if not title:
        return None
    return {
        "appId": app_id,
        "originalId": jump.get("user_name", ""),
        "name": title,
        "desc": strip_html(item.get("desc", "")),
        "iconUrl": item.get("icon_url", ""),
        "owner": strip_html(item.get("source", {}).get("title", "")),
        "verified": item.get("source", {}).get("auth") is True,
        "isAd": True,
    }


# ── 包下载 ──

def parse_appids(raw_values: list[str]) -> list[str]:
    app_ids: list[str] = []
    for raw in raw_values:
        for part in raw.split(","):
            aid = part.strip()
            if aid:
                app_ids.append(aid)
    return app_ids


def fetch_pkg(
    app_ids: list[str],
    package_type: int = 0,
    module: str | None = None,
    encrypt: int = 0,
    version: int = 0,
) -> dict:
    opts = {
        "packageType": package_type,
        "module": module,
        "encrypt": encrypt,
        "version": version,
    }
    return call_rpc("fetch_pkg", app_ids, opts, timeout=PKG_TIMEOUT)


# ── appinfo ──

def parse_attrs(attrs: list[dict]) -> dict:
    parsed = {}
    for a in attrs:
        name, value = a.get("name", ""), a.get("value", "")
        if name in ("WxaAppVersionInfo", "WxaAppInfo", "WxaAppDynamic",
                     "BrandInfo", "BindWxaInfo"):
            try:
                parsed[name] = json.loads(value)
            except (json.JSONDecodeError, TypeError):
                parsed[name] = value
        else:
            parsed[name] = value
    return parsed


def fetch_appinfo(app_id: str) -> dict:
    raw = call_rpc("fetch_appinfo", app_id, timeout=APPINFO_TIMEOUT)
    if raw.get("error"):
        return raw

    return {"appId": app_id, "attrs": parse_attrs(raw.get("attrs", []))}


def fetch_batch_appinfo(app_ids: list[str]) -> dict:
    raw = call_rpc("fetch_batch_appinfo", app_ids, timeout=BATCH_APPINFO_TIMEOUT)
    if raw.get("error"):
        return raw

    items = [
        {"username": it.get("username", ""), "attrs": parse_attrs(it.get("attrs", []))}
        for it in raw.get("items", [])
    ]
    return {"items": items}


# ── HTTP 服务 ──

class Server(ThreadingHTTPServer):
    allow_reuse_address = os.name == "posix"
    allow_reuse_port = False

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, ConnectionError):
            print(f"[http] 客户端已断开 {client_address[0]}:{client_address[1]} ({type(exc).__name__})", flush=True)
            return
        super().handle_error(request, client_address)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        with request_slots:
            self._route()

    def _route(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == "/search":
            q = params.get("q", [None])[0]
            if not q:
                self._json({"error": "缺少参数 q"}, 400)
                return
            try:
                page = int(params.get("page", ["0"])[0])
            except (ValueError, TypeError):
                self._json({"error": "page 必须为整数"}, 400)
                return
            offset = page * 20
            is_raw = params.get("type", [None])[0] == "raw"
            print(f"[search] q={q} page={page} raw={is_raw}", flush=True)
            try:
                raw = search(q, offset)
                if "error" in raw:
                    self._json(raw)
                elif is_raw:
                    self._json({"data": raw})
                else:
                    self._json(extract_miniapps(raw))
            except Exception as e:
                self._json({"error": str(e)})
            return

        if parsed.path == "/pkg":
            app_ids = parse_appids(params.get("appid", []))
            if not app_ids:
                self._json({"error": "缺少参数 appid"}, 400)
                return
            try:
                package_type = int(params.get("package_type", ["0"])[0])
                encrypt = int(params.get("encrypt", ["0"])[0])
                version = int(params.get("version", ["0"])[0])
            except (ValueError, TypeError):
                self._json({"error": "package_type/encrypt/version 必须为整数"}, 400)
                return
            module = params.get("module", [None])[0]
            preview = app_ids[0] if len(app_ids) == 1 else f"{app_ids[0]}...({len(app_ids)})"
            print(
                f"[pkg] count={len(app_ids)} appid={preview} pt={package_type} mod={module} enc={encrypt} ver={version}",
                flush=True,
            )
            try:
                result = fetch_pkg(app_ids, package_type, module, encrypt, version)
                self._json(result)
            except Exception as e:
                self._json({"error": str(e)})
            return

        if parsed.path == "/appinfo":
            app_id = params.get("appid", [None])[0]
            if not app_id:
                self._json({"error": "缺少参数 appid"}, 400)
                return
            print(f"[appinfo] appid={app_id}", flush=True)
            try:
                result = fetch_appinfo(app_id)
                self._json(result)
            except Exception as e:
                self._json({"error": str(e)})
            return

        if parsed.path == "/batchappinfo":
            app_ids = parse_appids(params.get("appid", []))
            if not app_ids:
                self._json({"error": "缺少参数 appid"}, 400)
                return
            preview = app_ids[0] if len(app_ids) == 1 else f"{app_ids[0]}...({len(app_ids)})"
            print(f"[batchappinfo] count={len(app_ids)} appid={preview}", flush=True)
            try:
                result = fetch_batch_appinfo(app_ids)
                self._json(result)
            except Exception as e:
                self._json({"error": str(e)})
            return

        self._text(DOC)

    def _json(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _text(self, text: str, status=200):
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def detect_wechat_version(device) -> tuple[str, str]:
    apps = device.enumerate_applications(identifiers=[PACKAGE], scope="metadata")
    if not apps:
        print(f"[fatal] 设备上未找到应用 {PACKAGE}", flush=True)
        sys.exit(1)
    params = apps[0].parameters or {}
    version = str(params.get("version") or "").strip()
    build = str(params.get("build") or "").strip()
    if not version:
        print(f"[fatal] 无法读取 {PACKAGE} 版本号", flush=True)
        sys.exit(1)
    return version, build


def load_symbols(version: str) -> dict:
    with open(SYMBOLS_JSON, encoding="utf-8") as f:
        table = json.load(f)
    if version not in table:
        supported = ", ".join(table.keys())
        print(f"[fatal] 暂不支持微信 {version}，当前 symbols.json 支持版本: {supported}", flush=True)
        sys.exit(1)
    return table[version]


def start_frida():
    global script, session
    device = frida.get_usb_device(timeout=5)
    print(f"[device] {device.name}")

    wechat_version, wechat_build = detect_wechat_version(device)
    symbols = load_symbols(wechat_version)
    build_info = f" (build {wechat_build})" if wechat_build else ""
    print(f"[wechat] version={wechat_version}{build_info}")

    try:
        device.kill(PACKAGE)
        time.sleep(3)
    except frida.ProcessNotFoundError:
        pass

    pid = device.spawn([PACKAGE])
    print(f"[spawn] pid={pid}")
    session = device.attach(pid)

    def on_detached(reason, crash):
        print(f"[detached] {reason}", flush=True)
        if not init_event.is_set():
            init_result.clear()
            init_result.update({"ok": False, "errors": {"frida": f"detached: {reason}"}})
            init_event.set()
        elif reason != "application-requested":
            print("[fatal] Frida 会话已断开, 服务退出", flush=True)
            os._exit(1)

    session.on("detached", on_detached)

    console_bridge = """
    (function() {
        console.log = function() {
            send({type: "log", message: Array.prototype.slice.call(arguments).join(" ")});
        };
    })();
    """
    symbols_bootstrap = f"var SYMBOLS = {json.dumps(symbols, ensure_ascii=False)};\n"
    with open(HOOK_JS, encoding="utf-8") as f:
        js_code = f.read()

    script = session.create_script(console_bridge + symbols_bootstrap + js_code)
    script.on("message", on_message)
    script.load()
    device.resume(pid)
    print("[wait] 等待 hook 初始化...")


def main():
    try:
        httpd = Server(("0.0.0.0", PORT), Handler)
    except OSError as e:
        print(f"[fatal] 端口 {PORT} 不可用 (可能已有实例在运行): {e}", flush=True)
        sys.exit(1)

    start_frida()

    if not init_event.wait(timeout=INIT_TIMEOUT):
        print(f"[fatal] hook 初始化超时 ({INIT_TIMEOUT}s)", flush=True)
        sys.exit(1)

    if not init_result.get("ok"):
        print("[fatal] hook 初始化失败:", flush=True)
        for mod, err in (init_result.get("errors") or {}).items():
            print(f"  [{mod}] {err}", flush=True)
        sys.exit(1)

    print("[ok] hook 初始化成功: search, pkg, appinfo, batchappinfo", flush=True)

    print(f"[http] http://localhost:{PORT}", flush=True)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[exit] 关闭")
        httpd.server_close()


if __name__ == "__main__":
    main()
