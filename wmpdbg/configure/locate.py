import os
import re
import subprocess
from pathlib import Path

from wmpdbg.radium.detect import (
    elf_build_tag,
    linux_appex_pids,
    linux_disk_appex,
    linux_pid_appex,
)

_MAC_APP_DEFAULT = Path("/Applications/WeChat.app")
_MAC_FRAMEWORK_ROOTS = (
    "Contents/MacOS/WeChatAppEx.app/Contents/Resources/WeChatAppEx Framework.framework/Versions",
    "Contents/MacOS/WeChatAppEx.app/Contents/Frameworks/WeChatAppEx Framework.framework/Versions",
)
_WIN_RADIUM_REL = ("Tencent", "xwechat", "xplugin", "Plugins", "RadiumWMPF")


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


def _mac_framework(app):
    candidates = []
    seen = set()
    for rel_root in _MAC_FRAMEWORK_ROOTS:
        versions_dir = app / rel_root
        if not versions_dir.is_dir():
            continue
        ver_dirs = [versions_dir / v for v in ("Current", "C", "A")]
        try:
            ver_dirs.extend(sorted(versions_dir.iterdir()))
        except OSError:
            pass
        for vdir in ver_dirs:
            cand = vdir / "WeChatAppEx Framework"
            if not cand.is_file():
                continue
            try:
                resolved = cand.resolve()
                size = resolved.stat().st_size
            except OSError:
                continue
            if resolved in seen:
                continue
            seen.add(resolved)
            candidates.append((size, str(resolved)))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def locate_mac():
    app = _mac_app()
    return {"build": _mac_build(app), "binary": _mac_framework(app)}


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


def _find_flue(roots, build):
    seen = set()
    for root in (r / str(build) if build else r for r in roots):
        if not root.is_dir() or root in seen:
            continue
        seen.add(root)
        for cand in (root / "flue.dll", root / "extracted" / "runtime" / "flue.dll"):
            if cand.is_file():
                return str(cand)
        for dirpath, _dirs, files in os.walk(root):
            if "flue.dll" in files:
                return str(Path(dirpath) / "flue.dll")
    return None


def locate_windows(build=None):
    roots = _radium_roots()
    build = str(build) if build else _newest_build(roots)
    return {"build": build, "binary": _find_flue(roots, build)}


def locate_linux(build=None):
    binary = None
    for pid in linux_appex_pids():
        binary = linux_pid_appex(pid)
        if binary is not None:
            break
    if binary is None:
        binary = linux_disk_appex()
    resolved_build = str(build) if build else (elf_build_tag(binary) if binary is not None else None)
    return {"build": resolved_build, "binary": str(binary) if binary is not None else None}
