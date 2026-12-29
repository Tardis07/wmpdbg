import os
import platform
import re
import struct
import subprocess
from pathlib import Path

_MAC_APP_DEFAULT = Path("/Applications/WeChat.app")
_MAC_PROC = "/MacOS/WeChatAppEx.app/Contents/MacOS/WeChatAppEx"
_WIN_RADIUM_REL = ("Tencent", "xwechat", "xplugin", "Plugins", "RadiumWMPF")
_LINUX_NATIVE_APPEX = (
    Path("/opt/wechat/RadiumWMPF/runtime/WeChatAppEx"),
    Path("/usr/lib/wechat/RadiumWMPF/runtime/WeChatAppEx"),
)
_FLATPAK_ID = "com.tencent.WeChat"
_FLATPAK_APPEX_REL = Path("files") / "extra" / "wechat" / "RadiumWMPF" / "runtime" / "WeChatAppEx"

_EM_X86_64 = 62
_EM_AARCH64 = 183
_ELF_ARCH_NAME = {_EM_X86_64: "x86_64", _EM_AARCH64: "arm64"}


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


def _build_from_win_argv(argv):
    if not isinstance(argv, (list, tuple)):
        return None
    for idx, raw in enumerate(argv):
        arg = str(raw)
        val = None
        if arg.startswith("--flue-runtime-dir="):
            val = arg.split("=", 1)[1]
        elif arg == "--flue-runtime-dir" and idx + 1 < len(argv):
            val = str(argv[idx + 1])
        if not val:
            continue
        m = re.search(r"[\\/]RadiumWMPF[\\/](\d+)(?:[\\/\"'\s]|$)", val)
        if m:
            return m.group(1)
        nums = re.findall(r"\d+", val)
        if nums:
            return nums[-1]
    return None


def detect_windows():
    import frida

    device = frida.get_local_device()
    try:
        all_procs = device.enumerate_processes(scope="metadata")
    except TypeError:
        all_procs = device.enumerate_processes()
    procs = [p for p in all_procs if p.name and "WeChatAppEx" in p.name]

    with_argv = [p for p in procs if (getattr(p, "parameters", None) or {}).get("argv")]
    if with_argv:
        roots = [
            p for p in with_argv
            if not any(str(a).startswith("--type=") for a in (p.parameters or {}).get("argv") or ())
        ]
    else:
        appex_pids = {p.pid for p in procs}
        has_ppid = any(
            (getattr(p, "parameters", None) or {}).get("ppid") or getattr(p, "ppid", None)
            for p in procs
        )
        if has_ppid:
            roots = [
                p for p in procs
                if ((getattr(p, "parameters", None) or {}).get("ppid") or getattr(p, "ppid", None)) not in appex_pids
            ]
        else:
            roots = []

    target_procs = roots or procs
    pids = [p.pid for p in target_procs]

    build = None
    for p in target_procs + [x for x in procs if x not in target_procs]:
        params = getattr(p, "parameters", None) or {}
        build = _build_from_win_argv(params.get("argv"))
        if build:
            break
        path = params.get("path", "") or _win_pid_path(p.pid)
        m = re.search(r"[\\/]RadiumWMPF[\\/](\d+)[\\/]", path)
        if m:
            build = m.group(1)
            break
    if not build:
        build = _newest_build(_radium_roots())

    return {"pids": pids, "build": build}


def _read_elf_notes_and_arch(path):
    try:
        with Path(path).open("rb") as f:
            hdr = f.read(64)
            if len(hdr) < 64 or hdr[:4] != b"\x7fELF" or hdr[4] != 2 or hdr[5] != 1:
                return None, None
            e_machine, = struct.unpack_from("<H", hdr, 18)
            e_phoff, = struct.unpack_from("<Q", hdr, 32)
            e_phentsize, e_phnum = struct.unpack_from("<HH", hdr, 54)
            arch = _ELF_ARCH_NAME.get(e_machine)
            if not arch or not e_phoff or not e_phnum:
                return arch, None

            f.seek(e_phoff)
            phdrs = f.read(e_phentsize * e_phnum)
            for i in range(e_phnum):
                off = i * e_phentsize
                p_type, _flags, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from("<IIQQQQ", phdrs, off)
                if p_type != 4 or p_filesz <= 16 or p_filesz > 0x10000:
                    continue
                f.seek(p_offset)
                nbuf = f.read(p_filesz)
                pos = 0
                while pos + 12 <= len(nbuf):
                    namesz, descsz, ntype = struct.unpack_from("<III", nbuf, pos)
                    pos += 12
                    name = nbuf[pos:pos + namesz].rstrip(b"\x00")
                    pos += (namesz + 3) & ~3
                    desc = nbuf[pos:pos + descsz]
                    pos += (descsz + 3) & ~3
                    if name == b"GNU" and ntype == 3 and desc:
                        return arch, desc.hex()
    except OSError:
        return None, None
    return arch, None


def elf_build_tag(binary):
    """Derive a deterministic, packaging-agnostic Linux build key (`<build>-<arch>` or `id-<buildid>-<arch>`)."""
    if not binary:
        return None
    path = Path(binary)
    arch, build_id = _read_elf_notes_and_arch(path)
    if not arch:
        return None
    try:
        data = path.read_bytes()
    except OSError:
        return f"id-{build_id[:12]}-{arch}" if build_id else None

    m = re.search(rb"wmpf_release/[^\x00]*?_(\d+\.\d+\.\d+)\x00", data)
    if m:
        prefix = re.escape(m.group(1))
        m2 = re.search(prefix + rb"\.(\d{3,6})\x00", data)
        if m2:
            return f"{m2.group(1).decode()}-{arch}"

    m3 = re.search(rb"\x00,\d+\.\d+\.\d+\.(\d{3,6})\x00[^\x00]{4,200}\.(?:cc|h|cpp):\d+\x00", data)
    if m3:
        return f"{m3.group(1).decode()}-{arch}"

    vers = {m4.group(1).decode() for m4 in re.finditer(rb"\x002\.[3-9]\.\d{1,3}\.(\d{4,6})\x00", data)}
    if len(vers) == 1:
        return f"{next(iter(vers))}-{arch}"

    if build_id:
        return f"id-{build_id[:12]}-{arch}"
    return None


def _is_readable_elf(path):
    try:
        with Path(path).open("rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def flatpak_newest_appex():
    best = None
    seen = set()
    for base in (
        Path("/var/lib/flatpak/app"),
        Path.home() / ".local/share/flatpak/app",
        Path("/var/lib/flatpak"),
    ):
        app_dir = base / _FLATPAK_ID
        if not app_dir.is_dir():
            continue
        for arch in ("x86_64", "aarch64"):
            arch_dir = app_dir / arch
            if not arch_dir.is_dir():
                continue
            try:
                subs = list(arch_dir.iterdir())
            except OSError:
                continue
            for sub in subs:
                if sub.name == "current" or not sub.is_dir():
                    continue
                cand = sub.joinpath(_FLATPAK_APPEX_REL)
                if not cand.is_file():
                    continue
                try:
                    real = cand.resolve()
                    mtime = cand.stat().st_mtime
                except OSError:
                    continue
                if real in seen:
                    continue
                seen.add(real)
                if best is None or mtime > best[0]:
                    best = (mtime, cand)
    if best is not None:
        return best[1]
    try:
        loc = subprocess.check_output(
            ["flatpak", "info", "--show-location", _FLATPAK_ID], text=True, stderr=subprocess.DEVNULL
        ).strip()
        if loc:
            cand = Path(loc).joinpath(_FLATPAK_APPEX_REL)
            if cand.is_file():
                return cand
    except Exception:
        pass
    return None


def linux_disk_appex():
    for cand in _LINUX_NATIVE_APPEX:
        if cand.is_file() and _is_readable_elf(cand):
            return cand
    return flatpak_newest_appex()


def linux_pid_appex(pid):
    proc_exe = Path(f"/proc/{pid}/exe")
    link = None
    try:
        raw_link = os.readlink(proc_exe)
        if raw_link.endswith(" (deleted)"):
            raw_link = raw_link[:-10]
        link = raw_link
    except OSError:
        pass

    if link:
        host_path = Path(link)
        if host_path.is_file() and _is_readable_elf(host_path):
            return host_path
        if link.startswith("/app/"):
            fp = flatpak_newest_appex()
            if fp is not None and _is_readable_elf(fp):
                return fp
        ns_path = Path(f"/proc/{pid}/root{link}")
        if _is_readable_elf(ns_path):
            return ns_path

    if _is_readable_elf(proc_exe):
        return proc_exe
    return None


def linux_appex_pids():
    roots = []
    fallbacks = []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    for pid_dir in proc_root.iterdir():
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
        argv = [c.decode("utf-8", "replace") for c in cmdline if c]
        pid = int(pid_dir.name)
        if argv and not any(a.startswith("--type=") for a in argv):
            roots.append(pid)
        elif not any(
            a in argv
            for a in ("--type=zygote", "--type=gpu-process", "--type=utility", "--type=renderer", "--type=crashpad-handler")
        ):
            fallbacks.append(pid)
    return sorted(roots or fallbacks)


def detect_linux():
    pids = linux_appex_pids()
    binary = None
    for pid in pids:
        binary = linux_pid_appex(pid)
        if binary is not None:
            break
    if binary is None:
        binary = linux_disk_appex()
    build = elf_build_tag(binary) if binary is not None else None
    return {
        "pids": pids,
        "build": build,
    }
