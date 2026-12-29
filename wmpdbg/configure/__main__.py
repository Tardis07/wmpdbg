import argparse
import json
from pathlib import Path

from configure.schema import RADIUM_KEYS, TARGET_OSNAME, apply, missing

_CONFIG = Path(__file__).resolve().parent.parent / "config.json"


def _load_config():
    if _CONFIG.exists():
        return json.loads(_CONFIG.read_text(encoding="utf-8"))
    return {
        "ports": {"cdp_port": 62000},
        "radium": {"macos": {}, "windows": {}, "linux": {}},
    }


def _write_config(config):
    _CONFIG.parent.mkdir(parents=True, exist_ok=True)
    tmp = _CONFIG.with_suffix(_CONFIG.suffix + ".tmp")
    tmp.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(_CONFIG)


def _binary_and_build(located, args):
    build = str(args.build or located.get("build") or "") or None
    if args.binary:
        return Path(args.binary), build
    raw = located.get("binary")
    return (Path(raw) if raw else None), build


def _commit(osname, build, extracted, target):
    got = [k for k in extracted if not str(k).startswith("__")]
    absent = missing(extracted)
    config = _load_config()
    apply(config, osname, build, extracted)
    _write_config(config)

    print(f"[configure] wrote radium.{osname}.{build} -> {_CONFIG}", flush=True)
    print(f"[configure] extracted: {', '.join(got) or 'none'}", flush=True)
    if absent:
        print(f"[configure] incomplete, missing: {', '.join(absent)}; fill them into config.json by hand", flush=True)
        return 2
    print(f"[configure] next: python -m wmpdbg --target {target}", flush=True)
    return 0


def _configure_mac(args):
    from configure.extract import extract_mac
    from configure.locate import locate_mac

    binary, build = _binary_and_build(locate_mac(), args)
    print(f"[configure] mac build={build or '?'}", flush=True)
    if not build:
        print("[configure] cannot detect the WeChatAppEx build; pass --build <build> or install WeChat", flush=True)
        return 2
    if not binary or not binary.exists():
        print("[configure] WeChatAppEx Framework not found; pass --binary <path> or check the path", flush=True)
        return 2

    print(f"[configure] extracting from {binary}", flush=True)
    try:
        extracted = extract_mac(binary)
    except Exception as e:
        print(f"[configure] extraction failed: {e}", flush=True)
        return 2
    return _commit(TARGET_OSNAME["mac"], build, extracted, "mac")


def _configure_windows(args):
    from configure.extract import extract_windows
    from configure.locate import locate_windows

    binary, build = _binary_and_build(locate_windows(build=args.build), args)
    print(f"[configure] windows build={build or '?'}", flush=True)
    if not build:
        print("[configure] cannot detect the Radium build; open a mini-program once or pass --build <build>", flush=True)
        return 2
    if not binary or not binary.exists():
        print("[configure] flue.dll not found; open a mini-program once or pass --binary <path> or check the path", flush=True)
        return 2

    print(f"[configure] extracting from {binary}", flush=True)
    try:
        extracted = extract_windows(binary)
    except Exception as e:
        print(f"[configure] extraction failed: {e}", flush=True)
        return 2
    return _commit(TARGET_OSNAME["windows"], build, extracted, "windows")


def _configure_linux(args):
    from configure.extract import extract_linux
    from configure.locate import locate_linux
    from wmpdbg.radium.detect import elf_build_tag

    located = {} if (args.binary and args.build) else locate_linux(build=args.build)
    binary, build = _binary_and_build(located, args)
    if not build and binary and Path(binary).exists():
        build = elf_build_tag(binary)
    print(f"[configure] linux build={build or '?'}", flush=True)
    if not binary or not Path(binary).exists():
        print("[configure] WeChatAppEx ELF not found; open a mini-program once or pass --binary <path>", flush=True)
        return 2
    if not build:
        print("[configure] cannot detect the WeChatAppEx build; pass --build <build>", flush=True)
        return 2

    print(f"[configure] extracting from {binary}", flush=True)
    try:
        extracted = extract_linux(Path(binary))
    except Exception as e:
        print(f"[configure] extraction failed: {e}", flush=True)
        return 2
    return _commit(TARGET_OSNAME["linux"], build, extracted, "linux")


def main(argv=None):
    p = argparse.ArgumentParser(prog="configure", description="Extract Radium offsets into config.json (macOS / Windows / Linux)")
    p.add_argument("--target", choices=["mac", "windows", "linux"], required=True)
    p.add_argument("--binary", type=Path, default=None, help="mac: Framework; windows: flue.dll; linux: WeChatAppEx ELF")
    p.add_argument("--build", default=None, help="WeChatAppEx build number (default: detect)")
    args = p.parse_args(argv)

    if args.target == "mac":
        return _configure_mac(args)
    if args.target == "linux":
        return _configure_linux(args)
    return _configure_windows(args)


if __name__ == "__main__":
    raise SystemExit(main())
