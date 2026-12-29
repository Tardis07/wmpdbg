import bisect
import struct

from configure.extract_x64 import extract_x64, leaf_end_to_int3

_DIR_EXCEPTION = 3


def _u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


class _PeImage:
    addr_mask = 0xFFFFFFFF

    def __init__(self, data):
        if data[:2] != b"MZ":
            raise ValueError("not a PE (missing MZ)")
        e_lfanew = _u32(data, 0x3C)
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError("not a PE (missing PE signature)")
        coff = e_lfanew + 4
        nsects = _u16(data, coff + 2)
        opt_size = _u16(data, coff + 16)
        opt = coff + 20
        if _u16(data, opt) != 0x20B:
            raise ValueError("only PE32+ (x64) is supported")
        num_dirs = _u32(data, opt + 108)
        dirs = opt + 112
        sects_off = opt + opt_size

        self.data = data
        self.sections = []
        self.text_va = self.text_size = 0
        for i in range(nsects):
            s = sects_off + i * 40
            name = data[s:s + 8].split(b"\x00")[0]
            vsize = _u32(data, s + 8)
            va = _u32(data, s + 12)
            raw = _u32(data, s + 20)
            self.sections.append((va, vsize, raw))
            if name == b".text" or (name.startswith(b".text") and not self.text_va):
                self.text_va, self.text_size = va, vsize
        if not self.text_va:
            raise ValueError("no .text section")

        exc_rva = exc_size = 0
        if num_dirs > _DIR_EXCEPTION:
            exc_rva = _u32(data, dirs + _DIR_EXCEPTION * 8)
            exc_size = _u32(data, dirs + _DIR_EXCEPTION * 8 + 4)
        self.funcs = self._parse_pdata(exc_rva, exc_size)
        self._func_starts = [b for b, _e in self.funcs]

    def _parse_pdata(self, exc_rva, exc_size):
        if not exc_rva or exc_size < 12:
            return []
        off = self.va_to_off(exc_rva)
        if off is None:
            return []
        funcs = []
        for i in range(exc_size // 12):
            begin = _u32(self.data, off + i * 12)
            end = _u32(self.data, off + i * 12 + 4)
            if begin and end > begin:
                funcs.append((begin, end))
        funcs.sort()
        return funcs

    def va_to_off(self, rva):
        for va, vsize, raw in self.sections:
            if va <= rva < va + max(vsize, 1):
                return raw + (rva - va)
        return None

    def off_to_va(self, foff):
        for va, vsize, raw in self.sections:
            if raw <= foff < raw + max(vsize, 1):
                return va + (foff - raw)
        return None

    def in_text(self, rva):
        return self.text_va <= rva < self.text_va + self.text_size

    def cstring_at(self, rva):
        off = self.va_to_off(rva)
        if off is None:
            return b""
        end = self.data.find(b"\x00", off)
        return self.data[off:end if end >= 0 else off]

    def containing_fn(self, rva):
        i = bisect.bisect_right(self._func_starts, rva) - 1
        if i >= 0:
            b, e = self.funcs[i]
            if b <= rva < e:
                return b, e
        return None

    def span(self, rva):
        fn = self.containing_fn(rva)
        if fn and fn[0] == rva:
            return fn
        end = leaf_end_to_int3(self, rva, limit=0x80)
        if fn:
            end = min(end, fn[1])
        return rva, end

    def span_full(self, rva):
        fn = self.containing_fn(rva)
        if fn and fn[0] == rva:
            return fn
        end = leaf_end_to_int3(self, rva, limit=0x100)
        if fn:
            end = min(end, fn[1])
        return rva, end


def extract_pe(binary):
    return extract_x64(_PeImage(binary.read_bytes()), abi="win64")
