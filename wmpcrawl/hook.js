/**
 * triggerSearch(searchId, keyword, offset) — 搜索 (异步)
 *   ServiceManager.c(WebSearchServiceInterface).getSearchLogic() → searchLogic
 *   searchLogic.buildQueryModel(Map) → queryModel, NetSceneWebSearch.$new(queryModel) → netScene
 *   MMKernel.getNetSceneQueue().dispatch(netScene) → 派发 CGI，hook netScene.onGYNetEnd 拦截响应
 *
 * fetchPkg — 包下载 (同步, cmd 1713 wxaapp/batchgetwxadownloadurl)
 *   CgiBatchGetPkgDownloadInfo.$new(req, appId)[cgiSyncMethod]() → 同步返回响应
 *   请求: BatchGetWxaDownloadUrlRequest → [GetDownloadUrlReqItem → RequestPackageInfo]
 *   响应: BatchGetWxaDownloadUrlResponse → [GetDownloadUrlRespItem → CDN URL]
 *
 * fetchAppinfo — 元信息 (同步, cmd 1151 wxaattr/wxaattrsync)
 *   CgiWxaAttrSync.$new("", appId, true)[cgiSyncMethod]() → 同步返回 WxaAttrSyncResponse
 *
 * fetchBatchAppinfo — 批量元信息 (同步, cmd 1192 wxaattr/batchwxaattrsync)
 *   CgiBatchWxaAttrSync.$new("") → [setReqMethod](req) 替换请求体 → [cgiSyncMethod]() → 同步返回 BatchWxaAttrSyncResponse
 *   请求: BatchWxaAttrSyncRequest → [WxaAttrSyncSingleReqInfo (appId)]
 *   响应: BatchWxaAttrSyncResponse → [WxaAttrSyncSingleRespInfo (username) → [WxaAttrKeyValue]]
 */
"use strict";

if (typeof SYMBOLS === "undefined" || !SYMBOLS) {
    throw new Error("SYMBOLS not injected by server.py");
}

var HOOK_DELAY_MS = 2000;

var COMMON        = SYMBOLS.common;
var SEARCH        = SYMBOLS.search;
var PKG           = SYMBOLS.pkg;
var APPINFO       = SYMBOLS.appinfo;
var BATCH_APPINFO = SYMBOLS.batchappinfo;

// === 运行时状态 ===
var gFactory = null;

var gSearchNetSceneCls = null;
var gNetSceneQueue = null;
var gSearchLogic = null;
var pendingSearches = {};

var gPkgCgiCls = null;
var gPkgReqCls = null;
var gPkgReqItemCls = null;
var gPkgInfoCls = null;
var gReqSourceCls = null;
var gPkgRespCls = null;
var gPkgRespItemCls = null;

var gAppinfoCgiCls = null;
var gAppinfoRespCls = null;

var gBatchAppinfoCgiCls = null;
var gBatchAppinfoReqCls = null;
var gBatchAppinfoReqItemCls = null;
var gBatchAppinfoRespCls = null;
var gBatchAppinfoRespItemCls = null;
var gAttrItemCls = null;
var gProtoBytesCls = null;

// === 常用类缓存（避免热路径重复 Java.use / gFactory.use 堆积 JNI GlobalRef） ===
var gCgiBackCls = null;
var gLinkedListCls = null;
var gSystemCls = null;
var gHashMapCls = null;
var gUuidCls = null;
var gSearchHelperCls = null;
var gNetSceneBaseCls = null;

function runGc() {
    try {
        if (typeof gc === "function") gc();
    } catch (_) {}
}

function runSyncRpc(tag, fn) {
    var result = { error: "not executed" };
    try {
        Java.performNow(function () {
            try {
                result = fn();
            } catch (e) {
                console.log(tag + " error: " + (e.stack || e));
                result = { error: String(e) };
            }
        });
    } finally {
        runGc();
    }
    return result;
}

// === ClassLoader 查找（Tinker 优先） ===
function findClassLoader(callback) {
    var found = false;
    var fallback = null;
    Java.enumerateClassLoaders({
        onMatch: function (loader) {
            if (found) return;
            try { loader.loadClass(SEARCH.netSceneClass); } catch (_) { return; }
            if (loader.toString().indexOf("tinker") >= 0) {
                found = true;
                callback(loader);
            } else if (!fallback) {
                fallback = loader;
            }
        },
        onComplete: function () {
            if (!found && fallback) {
                found = true;
                callback(fallback);
            } else if (!found) {
                console.log("[hook] classes not found, retry in 5s");
                setTimeout(function () {
                    Java.perform(function () { findClassLoader(callback); });
                }, 5000);
            }
        }
    });
}

// === 搜索模块初始化 ===
function initSearch() {
    gSearchNetSceneCls = gFactory.use(SEARCH.netSceneClass);
    gHashMapCls = Java.use("java.util.HashMap");
    gUuidCls = Java.use("java.util.UUID");
    gSearchHelperCls = gFactory.use(SEARCH.helperClass);
    gNetSceneBaseCls = gFactory.use(SEARCH.netSceneBaseClass);
    gNetSceneQueue = gFactory.use(SEARCH.kernelClass)[SEARCH.getNetSceneQueueMethod]();
    var serviceRaw = gFactory.use(SEARCH.serviceManagerClass).c(gFactory.use(SEARCH.serviceInterface).class);
    var serviceInst = Java.cast(serviceRaw, gFactory.use(SEARCH.serviceImplClass));
    gSearchLogic = Java.cast(serviceInst[SEARCH.getSearchLogicMethod](), gFactory.use(SEARCH.searchLogicClass));
    if (!gNetSceneQueue || !gSearchLogic) {
        throw new Error("netSceneQueue=" + Boolean(gNetSceneQueue) + " searchLogic=" + Boolean(gSearchLogic));
    }
    installResponseHook();
}

// === 包下载模块初始化 ===
function initPkg() {
    gPkgCgiCls      = gFactory.use(PKG.cgiClass);
    gPkgReqCls      = gFactory.use(PKG.reqClass);
    gPkgReqItemCls  = gFactory.use(PKG.reqItemClass);
    gPkgInfoCls     = gFactory.use(PKG.pkgInfoClass);
    gReqSourceCls   = gFactory.use(PKG.reqSourceClass);
    gPkgRespCls     = gFactory.use(PKG.respClass);
    gPkgRespItemCls = gFactory.use(PKG.respItemClass);
}

// === appinfo 模块初始化 ===
function initAppinfo() {
    gAppinfoCgiCls  = gFactory.use(APPINFO.cgiClass);
    gAppinfoRespCls = gFactory.use(APPINFO.respClass);
}

// === 批量 appinfo 模块初始化 ===
function initBatchAppinfo() {
    gBatchAppinfoCgiCls      = gFactory.use(BATCH_APPINFO.cgiClass);
    gBatchAppinfoReqCls      = gFactory.use(BATCH_APPINFO.reqClass);
    gBatchAppinfoReqItemCls  = gFactory.use(BATCH_APPINFO.reqItemClass);
    gBatchAppinfoRespCls     = gFactory.use(BATCH_APPINFO.respClass);
    gBatchAppinfoRespItemCls = gFactory.use(BATCH_APPINFO.respItemClass);
    gProtoBytesCls           = gFactory.use(COMMON.protoBytesClass);
}

// === 统一初始化入口 ===
function initialize(loader) {
    gFactory = Java.ClassFactory.get(loader);
    gCgiBackCls = gFactory.use(COMMON.cgiBackClass);
    gLinkedListCls = Java.use("java.util.LinkedList");
    gSystemCls = Java.use("java.lang.System");
    gAttrItemCls = gFactory.use(APPINFO.attrItemClass);
    var errors = {};
    var modules = [
        ["search", initSearch],
        ["pkg", initPkg],
        ["appinfo", initAppinfo],
        ["batchappinfo", initBatchAppinfo],
    ];
    for (var i = 0; i < modules.length; i++) {
        try {
            modules[i][1]();
        } catch (e) {
            errors[modules[i][0]] = String(e.stack || e);
        }
    }
    send({ type: "init", ok: Object.keys(errors).length === 0, errors: errors });
}

// === 搜索响应 Hook ===
function installResponseHook() {
    gSearchNetSceneCls.onGYNetEnd.implementation = function (netId, errType, errCode, errMsg, rr, cookie) {
        var hash = gSystemCls.identityHashCode(this);
        var searchId = pendingSearches[hash];
        if (!searchId) {
            this.onGYNetEnd(netId, errType, errCode, errMsg, rr, cookie);
            return;
        }
        delete pendingSearches[hash];
        this.onGYNetEnd(netId, errType, errCode, errMsg, rr, cookie);

        if (errType !== 0 || errCode !== 0) {
            send({ type: "searchResult", searchId: searchId,
                   error: "CGI err=" + errType + "/" + errCode + " " + errMsg });
            return;
        }
        try {
            var respField = this.getClass().getDeclaredField(SEARCH.respField);
            respField.setAccessible(true);
            var resp = respField.get(this);
            if (!resp) { send({ type: "searchResult", searchId: searchId, error: "response null" }); return; }
            var jsonField = resp.getClass().getDeclaredField(SEARCH.jsonField);
            jsonField.setAccessible(true);
            var jsonStr = jsonField.get(resp);
            if (!jsonStr) { send({ type: "searchResult", searchId: searchId, error: "json null" }); return; }
            send({ type: "searchResult", searchId: searchId, json: String(jsonStr) });
        } catch (e) {
            send({ type: "searchResult", searchId: searchId, error: String(e) });
        }
    };
}

// === Frida UTF-8 修复 ===
function fixUtf8(garbled) {
    var bytes = [];
    for (var i = 0; i < garbled.length; i++) {
        var c = garbled.charCodeAt(i);
        if (c > 255) return garbled;
        bytes.push(c);
    }
    var result = "";
    var i = 0;
    while (i < bytes.length) {
        var b = bytes[i];
        if (b < 0x80) {
            result += String.fromCharCode(b);
            i++;
        } else if (b < 0xE0) {
            result += String.fromCharCode(((b & 0x1F) << 6) | (bytes[i + 1] & 0x3F));
            i += 2;
        } else if (b < 0xF0) {
            result += String.fromCharCode(((b & 0x0F) << 12) | ((bytes[i + 1] & 0x3F) << 6) | (bytes[i + 2] & 0x3F));
            i += 3;
        } else {
            var cp = ((b & 0x07) << 18) | ((bytes[i + 1] & 0x3F) << 12) | ((bytes[i + 2] & 0x3F) << 6) | (bytes[i + 3] & 0x3F);
            cp -= 0x10000;
            result += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF));
            i += 4;
        }
    }
    return result;
}

// === 搜索：派发 CGI (异步，结果由 installResponseHook 经 send 回传) ===
function doTriggerSearch(keywordRaw, offset, searchId) {
    try {
        var keyword = fixUtf8(keywordRaw);
        var map = gHashMapCls.$new();
        map.put("query",               keyword);
        map.put("offset",              String(offset));
        map.put("scene",               "20");
        map.put("sessionId",           gSearchHelperCls[SEARCH.sessionIdMethod](20));
        map.put("type",                "262208");
        map.put("isHomePage",          "false");
        map.put("sceneActionType",     "1");
        map.put("webview_instance_id", "-1");
        map.put("isWeAppMore",         "0");
        map.put("searchId",            gUuidCls.randomUUID().toString());
        map.put("requestId",           "");
        map.put("subSessionId",        "");

        var queryModel = gSearchLogic[SEARCH.buildQueryModelMethod](map);
        var netScene = gSearchNetSceneCls.$new(queryModel);
        var idHash = gSystemCls.identityHashCode(netScene);
        pendingSearches[idHash] = searchId;

        var netSceneBase = Java.cast(netScene, gNetSceneBaseCls);
        var ok = gNetSceneQueue[SEARCH.dispatchMethod](netSceneBase);
        if (!ok) {
            delete pendingSearches[idHash];
            send({ type: "searchResult", searchId: searchId, error: "dispatch returned false" });
        }
    } catch (e) {
        console.log("[search] error: " + (e.stack || e));
        send({ type: "searchResult", searchId: searchId, error: String(e) });
    }
}

// === 包下载：构建请求 ===
function buildPkgRequest(appIds, opts) {
    var ids = Array.isArray(appIds) ? appIds : [appIds];
    opts = opts || {};
    var pkgType = (opts.packageType !== undefined && opts.packageType !== null) ? opts.packageType : 0;
    var modName = (opts.module !== undefined && opts.module !== null && opts.module !== "")
        ? String(opts.module) : null;
    var encrypt = (opts.encrypt !== undefined && opts.encrypt !== null) ? opts.encrypt : 0;
    var version = (opts.version !== undefined && opts.version !== null) ? opts.version : 0;

    var req = gPkgReqCls.$new();
    var list = req.d.value;
    if (list === null) {
        list = gLinkedListCls.$new();
        req.d.value = list;
    }

    for (var i = 0; i < ids.length; i++) {
        var pkgInfo = gPkgInfoCls.$new();
        pkgInfo.d.value = String(ids[i]);
        if (modName !== null) {
            pkgInfo.f.value = modName;
        }
        pkgInfo.g.value = pkgType;
        pkgInfo.h.value = 0;

        var reqItem = gPkgReqItemCls.$new();
        reqItem.d.value = pkgInfo;
        reqItem.f.value = encrypt;
        reqItem.g.value = version;
        reqItem.h.value = (version === 0);
        reqItem.i.value = false;

        list.add(reqItem);
    }

    req.e.value = 0;

    var reqSource = gReqSourceCls.$new();
    reqSource.f.value = 1;
    req.f.value = reqSource;
    return req;
}

// === 包下载：解析响应 ===
function reflectGet(obj, name) {
    var f = obj.getClass().getDeclaredField(name);
    f.setAccessible(true);
    return f.get(obj);
}

function findPkgRespInResult(resultObj) {
    try {
        var wrapper = Java.cast(resultObj, gCgiBackCls);
        var d = wrapper.d.value;
        if (d) return Java.cast(d, gPkgRespCls);
    } catch (_) {}
    try {
        var d = reflectGet(resultObj, "d");
        if (d) return Java.cast(d, gPkgRespCls);
    } catch (_) {}
    var fields = resultObj.getClass().getDeclaredFields();
    for (var i = 0; i < fields.length; i++) {
        fields[i].setAccessible(true);
        try {
            var val = fields[i].get(resultObj);
            if (val === null) continue;
            return Java.cast(val, gPkgRespCls);
        } catch (_) {}
    }
    return null;
}

function readCgiError(resultObj) {
    var errType = 0;
    var errCode = 0;
    var errMsg = "";
    try {
        var cgiBack = Java.cast(resultObj, gCgiBackCls);
        if (cgiBack.a.value !== null && cgiBack.a.value !== undefined) errType = parseInt(String(cgiBack.a.value), 10);
        if (cgiBack.b.value !== null && cgiBack.b.value !== undefined) errCode = parseInt(String(cgiBack.b.value), 10);
        if (cgiBack.c.value !== null && cgiBack.c.value !== undefined) errMsg = String(cgiBack.c.value);
    } catch (_) {
        try {
            var et = reflectGet(resultObj, "a");
            if (et !== null) errType = parseInt(String(et), 10);
        } catch (_) {}
        try {
            var ec = reflectGet(resultObj, "b");
            if (ec !== null) errCode = parseInt(String(ec), 10);
        } catch (_) {}
        try {
            var em = reflectGet(resultObj, "c");
            if (em !== null) errMsg = String(em);
        } catch (_) {}
    }
    if (errType !== 0 || errCode !== 0) {
        return {
            error: "CGI err=" + errType + "/" + errCode + (errMsg ? " " + errMsg : ""),
            cgiErrType: errType,
            cgiErrCode: errCode
        };
    }
    return null;
}

function extractPkgResult(resultObj) {
    if (!resultObj) return { error: "CGI returned null", packages: [] };

    var cgiErr = readCgiError(resultObj);
    if (cgiErr) {
        cgiErr.packages = [];
        return cgiErr;
    }

    var resp = findPkgRespInResult(resultObj);
    if (!resp) return { error: "could not locate response object", packages: [] };

    var list;
    try { list = resp.d.value; } catch (_) {
        list = reflectGet(resp, "d");
    }
    if (!list) {
        return { packages: [] };
    }

    var packages = [];
    var size = list.size();
    for (var i = 0; i < size; i++) {
        var item = Java.cast(list.get(i), gPkgRespItemCls);
        var pkg = {};
        try { pkg.errCode = item.d.value; } catch (_) {}
        try { var u = item.e.value; if (u) pkg.url = String(u); } catch (_) {}
        try { var m = item.f.value; if (m) pkg.md5 = String(m); } catch (_) {}
        // g = URL 过期时间 (如 10800s), h = 真实小程序版本号 (app_version)
        try { pkg.version = item.h.value; } catch (_) {}
        try { pkg.expireTime = item.g.value; } catch (_) {}
        try {
            var pkgInfo = item.n.value;
            if (pkgInfo) {
                var pkgInfoCast = Java.cast(pkgInfo, gPkgInfoCls);
                var aid = pkgInfoCast.d.value; if (aid) pkg.appId = String(aid);
                var mod = pkgInfoCast.f.value; if (mod) pkg.module = String(mod);
                pkg.packageType = pkgInfoCast.g.value;
            }
        } catch (_) {}
        packages.push(pkg);
    }
    return { packages: packages };
}

function doFetchPkg(appIds, opts) {
    var list = Array.isArray(appIds) ? appIds : [appIds];
    var req = buildPkgRequest(list, opts);
    var cgi = gPkgCgiCls.$new(req, list.length === 1 ? String(list[0]) : "");
    var result = cgi[COMMON.cgiSyncMethod]();
    return extractPkgResult(result);
}

// === appinfo 公共：取响应体、解析属性列表 ===

// 从 modelbase.f 中取出响应 protobuf (字段 d) 并 cast 为 cls
function unwrapResp(resultObj, cls) {
    var d = null;
    try {
        d = Java.cast(resultObj, gCgiBackCls).d.value;
    } catch (_) {}
    if (!d) {
        try { d = reflectGet(resultObj, "d"); } catch (_) {}
    }
    if (!d) return null;
    try { return Java.cast(d, cls); } catch (_) { return null; }
}

// 属性条目列表 (d=name, e=value) → [{name, value}]
function readAttrs(list) {
    var attrs = [];
    if (!list) return attrs;
    var size = list.size();
    for (var i = 0; i < size; i++) {
        var attrItem = Java.cast(list.get(i), gAttrItemCls);
        attrs.push({ name: String(attrItem.d.value || ""), value: String(attrItem.e.value || "") });
    }
    return attrs;
}

// === appinfo CGI (cmd 1151 wxaattr/wxaattrsync) ===

function doFetchAppinfo(appId) {
    // CgiWxaAttrSync(username, appId, cleanUpdate) — username 传空，cleanUpdate=true 强制刷新
    var cgi = gAppinfoCgiCls.$new("", appId, true);
    var resultObj = cgi[COMMON.cgiSyncMethod]();
    if (!resultObj) return { error: "CGI returned null" };

    var cgiErr = readCgiError(resultObj);
    if (cgiErr) return cgiErr;

    var resp = unwrapResp(resultObj, gAppinfoRespCls);
    if (!resp) return { error: "could not locate appinfo response" };

    return { appId: appId, attrs: readAttrs(resp.e.value) };
}

// === 批量 appinfo CGI (cmd 1192 wxaattr/batchwxaattrsync) ===

function doFetchBatchAppinfo(appIds) {
    // 请求体与 JsApiBatchGetContact 一致：单项只填 appId，
    // syncVersion 填空字节使服务端返回全量属性；scene=107 (WXA_PLUGIN_JSAPI)
    var req = gBatchAppinfoReqCls.$new();
    req.e.value = 107;
    var reqList = req.d.value;
    var emptyBytes = gProtoBytesCls.$new(Java.array("byte", []), 0, 0);
    for (var i = 0; i < appIds.length; i++) {
        var reqItem = gBatchAppinfoReqItemCls.$new();
        reqItem.f.value = String(appIds[i]);
        reqItem.e.value = emptyBytes;
        reqList.add(reqItem);
    }

    // 两个构造器都不支持按 appId 组包，构造后调用 setReqMethod(req) 替换请求体
    var cgi = gBatchAppinfoCgiCls.$new("");
    cgi[BATCH_APPINFO.setReqMethod](req);
    var resultObj = cgi[COMMON.cgiSyncMethod]();
    if (!resultObj) return { error: "CGI returned null" };

    var cgiErr = readCgiError(resultObj);
    if (cgiErr) return cgiErr;

    var resp = unwrapResp(resultObj, gBatchAppinfoRespCls);
    if (!resp) return { error: "could not locate batchappinfo response" };

    var items = [];
    var list = resp.d.value;
    if (list) {
        var size = list.size();
        for (var j = 0; j < size; j++) {
            var respItem = Java.cast(list.get(j), gBatchAppinfoRespItemCls);
            items.push({ username: String(respItem.d.value || ""), attrs: readAttrs(respItem.f.value) });
        }
    }
    return { items: items };
}

// === RPC 导出 ===
rpc.exports = {
    triggerSearch: function (searchId, keyword, offset) {
        Java.performNow(function () {
            doTriggerSearch(keyword, offset || 0, searchId);
        });
        return { searchId: searchId };
    },

    fetchPkg: function (appIdRaw, opts) {
        var appIds = [];
        if (Array.isArray(appIdRaw)) {
            for (var i = 0; i < appIdRaw.length; i++) {
                var s = String(appIdRaw[i] || "").trim();
                if (s) appIds.push(s);
            }
        } else {
            var single = String(appIdRaw || "").trim();
            if (single) appIds.push(single);
        }
        if (appIds.length === 0) return { error: "appId is required" };

        return runSyncRpc("[pkg] fetchPkg", function () {
            return doFetchPkg(appIds, opts);
        });
    },

    fetchAppinfo: function (appIdRaw) {
        var appId = String(appIdRaw || "");
        if (!appId) return { error: "appId is required" };

        return runSyncRpc("[appinfo]", function () {
            return doFetchAppinfo(appId);
        });
    },

    fetchBatchAppinfo: function (appIdRaw) {
        var appIds = [];
        var raw = Array.isArray(appIdRaw) ? appIdRaw : [appIdRaw];
        for (var i = 0; i < raw.length; i++) {
            var s = String(raw[i] || "").trim();
            if (s) appIds.push(s);
        }
        if (appIds.length === 0) return { error: "appId is required" };

        return runSyncRpc("[batchappinfo]", function () {
            return doFetchBatchAppinfo(appIds);
        });
    }
};

// === 入口 ===
Java.perform(function () {
    console.log("hook loads in " + HOOK_DELAY_MS + "ms...");
    setTimeout(function () {
        Java.perform(function () { findClassLoader(initialize); });
    }, HOOK_DELAY_MS);
});
