import subprocess
import tempfile
from pathlib import Path

_FAT_MAGICS = (
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
)


def _omit_none(result):
    return {k: v for k, v in result.items() if v is not None}


def extract_mac(binary):
    from configure.extract_macho import extract_arm64

    src = Path(binary)
    with src.open("rb") as f:
        magic = f.read(4)
    if magic in _FAT_MAGICS:
        with tempfile.TemporaryDirectory(prefix="wmpdbg-extract-") as td:
            dst = Path(td) / "WeChatAppEx_arm64"
            subprocess.check_call(["lipo", str(src), "-thin", "arm64", "-output", str(dst)])
            result = extract_arm64(dst)
    else:
        result = extract_arm64(src)
    return _omit_none(result)


def extract_windows(binary):
    from configure.extract_pe import extract_pe

    return _omit_none(extract_pe(Path(binary)))


def extract_linux(binary):
    from configure.extract_elf import extract_elf

    return _omit_none(extract_elf(Path(binary)))
