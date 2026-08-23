import os
import re
import subprocess
from pathlib import Path

_MAC_APP_DEFAULT = Path("/Applications/WeChat.app")
_MAC_FRAMEWORK_ROOTS = (
    "Contents/MacOS/WeChatAppEx.app/Contents/Resources/WeChatAppEx Framework.framework/Versions",
    "Contents/MacOS/WeChatAppEx.app/Contents/Frameworks/WeChatAppEx Framework.framework/Versions",
)
_WIN_RADIUM_REL = ("Tencent", "xwechat", "xplugin", "Plugins", "RadiumWMPF")
_FLATPAK_ID = "com.tencent.WeChat"
_FLATPAK_APPEX_REL = Path("files") / "extra" / "wechat" / "RadiumWMPF" / "runtime" / "WeChatAppEx"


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


def _flatpak_install_dirs():
    dirs = []
    for base in (
        Path("/var/lib/flatpak/app"),
        Path.home() / ".local/share/flatpak/app",
        Path("/var/lib/flatpak"),
    ):
        cand = base / _FLATPAK_ID
        if cand.is_dir():
            dirs.append(cand)
    return dirs


def _flatpak_newest(dirs):
    best = None
    seen = set()
    for d in dirs:
        for arch in ("x86_64", "aarch64"):
            arch_dir = d / arch
            if not arch_dir.is_dir():
                continue
            for sub in arch_dir.iterdir():
                if sub.name in ("current",) or not sub.is_dir():
                    continue
                cand = sub.joinpath(_FLATPAK_APPEX_REL)
                if not cand.is_file():
                    continue
                real = cand.resolve()
                if real in seen:
                    continue
                seen.add(real)
                mtime = cand.stat().st_mtime
                if best is None or mtime > best[0]:
                    best = (mtime, sub.name, cand)
    if best is None:
        return None, None
    return best[1], best[2]


def _flatpak_build(binary):
    """Use the full flatpak WeChat version (e.g. 4.1.1.7) as the Radium build key."""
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


def locate_linux(build=None):
    binary = None
    dirs = _flatpak_install_dirs()
    _branch, binary = _flatpak_newest(dirs)
    if binary is None:
        # last resort: ask flatpak itself
        try:
            loc = subprocess.check_output(
                ["flatpak", "info", "--show-location", _FLATPAK_ID], text=True, stderr=subprocess.DEVNULL
            ).strip()
            if loc:
                cand = Path(loc).joinpath(_FLATPAK_APPEX_REL)
                if cand.is_file():
                    binary = cand
        except Exception:
            pass
    resolved_build = str(build) if build else _flatpak_build(binary)
    return {"build": resolved_build, "binary": str(binary) if binary else None}
