import collections
import os
import platform
import re
import subprocess
from pathlib import Path

_MAC_APP_DEFAULT = Path("/Applications/WeChat.app")
_MAC_PROC = "/MacOS/WeChatAppEx.app/Contents/MacOS/WeChatAppEx"
_WIN_RADIUM_REL = ("Tencent", "xwechat", "xplugin", "Plugins", "RadiumWMPF")


def sip_enabled():
    if platform.system() != "Darwin":
        return None
    try:
        out = subprocess.check_output(["csrutil", "status"], text=True, stderr=subprocess.STDOUT).lower()
        if "enabled" in out:
            return True
        if "disabled" in out:
            return False
    except Exception:
        pass
    return None


def _pid_alive(pid):
    if platform.system() == "Windows":
        import ctypes

        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(pid))
        if not handle:
            return False
        ctypes.windll.kernel32.CloseHandle(handle)
        return True
    try:
        state = subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "state="], text=True, stderr=subprocess.DEVNULL
        ).strip()
        return bool(state) and not state.startswith("Z")
    except Exception:
        return False


def alive_pids(pids):
    return [p for p in pids if _pid_alive(p)]


def _mac_app():
    if _MAC_APP_DEFAULT.exists():
        return _MAC_APP_DEFAULT
    try:
        found = subprocess.check_output(
            ["mdfind", "kMDItemCFBundleIdentifier == 'com.tencent.xinWeChat'"], text=True
        ).strip().splitlines()
        if found:
            return Path(found[0])
    except Exception:
        pass
    return _MAC_APP_DEFAULT


def _mac_build(app):
    plist = app / "Contents/MacOS/WeChatAppEx.app/Contents/Info.plist"
    try:
        raw = subprocess.check_output(["defaults", "read", str(plist), "CFBundleVersion"], text=True).strip()
    except Exception:
        return None
    parts = re.findall(r"\d+", raw)
    if len(parts) >= 2:
        return parts[1]
    return parts[0] if parts else None


def _mac_pids():
    try:
        out = subprocess.check_output(["pgrep", "-f", _MAC_PROC], text=True).strip()
        return alive_pids([int(x) for x in out.split()]) if out else []
    except Exception:
        return []


def detect_mac():
    return {
        "pids": _mac_pids(),
        "build": _mac_build(_mac_app()),
        "sip_enabled": sip_enabled(),
    }


def _radium_roots():
    roots = []
    for key in ("APPDATA", "LOCALAPPDATA"):
        base = os.environ.get(key)
        if base:
            roots.append(Path(base).joinpath(*_WIN_RADIUM_REL))
    return roots


def _has_flue(build_dir):
    return (build_dir / "flue.dll").is_file() or (build_dir / "extracted" / "runtime" / "flue.dll").is_file()


def _newest_build(roots):
    found = []
    for root in roots:
        if not root.is_dir():
            continue
        for d in root.iterdir():
            if d.name.isdigit() and _has_flue(d):
                found.append(d.name)
    return sorted(found, key=int, reverse=True)[0] if found else None


def _win_pid_path(pid):
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.windll.kernel32
    handle = k32.OpenProcess(0x1000, False, int(pid))
    if not handle:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buf))
        if k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
    finally:
        k32.CloseHandle(handle)
    return ""


def detect_windows():
    import frida

    procs = [p for p in frida.get_local_device().enumerate_processes() if p.name and "WeChatAppEx" in p.name]
    build = None
    for p in procs:
        path = (getattr(p, "parameters", None) or {}).get("path", "") or ""
        if not path:
            path = _win_pid_path(p.pid)
        m = re.search(r"[\\/]RadiumWMPF[\\/](\d+)[\\/]", path)
        if m:
            build = m.group(1)
            break
    if not build:
        build = _newest_build(_radium_roots())

    ppids = [getattr(p, "ppid", None) for p in procs if getattr(p, "ppid", None)]
    if ppids:
        mode = collections.Counter(ppids).most_common(1)[0][0]
        pids = [p.pid for p in procs if getattr(p, "ppid", None) == mode]
    else:
        pids = [p.pid for p in procs]

    return {"pids": pids, "build": build}


_FLATPAK_ID = "com.tencent.WeChat"


def _flatpak_version():
    try:
        out = subprocess.check_output(
            ["flatpak", "info", _FLATPAK_ID], text=True, stderr=subprocess.DEVNULL
        )
    except Exception:
        return None
    for line in out.splitlines():
        if line.strip().startswith("Version:"):
            ver = line.split(":", 1)[1].strip()
            if ver:
                return ver
    return None


def _linux_apex_pids():
    """WeChatAppEx processes from the flatpak sandbox (visible on the host too)."""
    pids = []
    for pid_dir in Path("/proc").iterdir():
        if not pid_dir.name.isdigit():
            continue
        try:
            comm = (pid_dir / "comm").read_text().strip()
        except OSError:
            continue
        if comm != "WeChatAppEx":
            continue
        try:
            cmdline = (pid_dir / "cmdline").read_bytes().split(b"\x00")
        except OSError:
            cmdline = []
        # skip helper sub-processes (zygote / gpu / utility); keep browser + renderers
        argv = [c.decode("utf-8", "replace") for c in cmdline if c]
        if "--type=zygote" in argv or "--type=gpu-process" in argv or "--type=utility" in argv:
            continue
        pids.append(int(pid_dir.name))
    return sorted(pids)


def detect_linux():
    return {
        "pids": _linux_apex_pids(),
        "build": _flatpak_version(),
        "flatpak": True,
    }
