import bisect
import struct
from array import array

_ANCHOR_FILTER = b"SendToClientFilter"
_ANCHOR_DROP_NON_DICT = b"drop non-dictionary DevTools message"
_ANCHOR_FILTER_APPLET = b"devtools_message_filter_applet_webview.cc"
_ANCHOR_FILTER_BASE = b"devtools_message_filter.cc"
_ANCHOR_DEVTOOLS_WS = b"devtools_web_socket_server.cc"
_ANCHOR_INDEX_CC = b"applet_index_container.cc"
_ANCHOR_LOADSTART_NAME = b"OnLoadStart"
_ANCHOR_OSR_CC = b"_osr.cc"
_ANCHOR_9421 = b"9421"

_LOADSTART_FALLBACK_ANCHORS = (
    b"virtual void applet::AppletIndexContainer::OnLoadStart",
    b"[Perf] AppletIndexContainer::OnLoadStart",
    b"[perf] AppletIndexContainer::OnLoadStart",
    b"AppletIndexContainer::OnLoadStart",
)

_MIN_FRAMEWORK_TEXT_SIZE = 0x100000
_SCENE_CONST = 0x44D
_FILTER_DROP_STATE = 6
_FILTER_STATE_OFF = 8
_EMPTY_JSON_OBJ_IMM16 = 0x7D7B  # "{}" little-endian


def _find_offsets(data, needle):
    hits, i = [], 0
    while True:
        i = data.find(needle, i)
        if i < 0:
            return hits
        hits.append(i)
        i += 1


class _Image:
    preset_entries = ()

    def __init__(self, data):
        if data[:4] != b"\xcf\xfa\xed\xfe":
            raise ValueError("not a thin 64-bit Mach-O (run lipo -thin arm64)")
        self.data = data
        self.segments = []
        text = None
        ncmds = struct.unpack_from("<I", data, 16)[0]
        cursor = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, cursor)
            if cmd == 0x19:
                vmaddr, vmsize = struct.unpack_from("<QQ", data, cursor + 24)
                fileoff, filesize = struct.unpack_from("<QQ", data, cursor + 40)
                self.segments.append((vmaddr, vmsize, fileoff, filesize))
                nsects = struct.unpack_from("<I", data, cursor + 64)[0]
                sect = cursor + 72
                for _s in range(nsects):
                    name = data[sect:sect + 16].split(b"\x00")[0]
                    addr, size = struct.unpack_from("<QQ", data, sect + 32)
                    foff = struct.unpack_from("<I", data, sect + 48)[0]
                    if name == b"__text":
                        text = (addr, size, foff)
                    sect += 80
            cursor += cmdsize
        if text is None:
            raise ValueError("no __text section")
        self.text_va, self.text_size, self.text_off = text
        if self.text_size < _MIN_FRAMEWORK_TEXT_SIZE:
            raise ValueError(
                f"__text section too small ({self.text_size:#x} bytes); this looks like a "
                "trampoline stub instead of the real WeChatAppEx Framework binary "
                "(check Contents/Resources/WeChatAppEx Framework.framework/...)"
            )
        self.code = memoryview(data)[self.text_off:self.text_off + self.text_size].cast("I")
        self.ninsn = len(self.code)

    def va_to_off(self, va):
        for vmaddr, _vmsize, fileoff, filesize in self.segments:
            if vmaddr <= va < vmaddr + filesize:
                return fileoff + (va - vmaddr)
        return None

    def off_to_va(self, off):
        for vmaddr, _vmsize, fileoff, filesize in self.segments:
            if fileoff <= off < fileoff + filesize:
                return vmaddr + (off - fileoff)
        return None

    def in_text(self, va):
        return self.text_va <= va < self.text_va + self.text_size

    def at(self, va):
        return self.code[(va - self.text_va) >> 2]

    def cstring_start_va(self, needle):
        out = []
        for h in _find_offsets(self.data, needle):
            start = self.data.rfind(b"\x00", 0, h) + 1
            va = self.off_to_va(start)
            if va is not None and va not in out:
                out.append(va)
        return out

    def cstring_at(self, va):
        off = self.va_to_off(va)
        if off is None:
            return b""
        end = self.data.find(b"\x00", off)
        return self.data[off:end if end >= 0 else off]


def _is_prologue(w):
    if (w & 0xFF0003FF) == 0xD10003FF:
        return True
    if (w & 0xFFC003E0) == 0xA98003E0 and (w >> 21) & 1:
        return True
    if w in (0xD503237F, 0xD503233F, 0xD50323BF, 0xD50323FF, 0xD503245F):
        return True
    return False


def _is_terminator(w):
    if w == 0xD65F03C0:
        return True
    if (w & 0xFC000000) == 0x14000000:
        return True
    if (w & 0xFFFFFC1F) == 0xD61F0000:
        return True
    if (w & 0xFFE0001F) == 0xD4200000:
        return True
    return False


def _bl_target(w, pc):
    if (w & 0xFC000000) != 0x94000000:
        return None
    imm = w & 0x03FFFFFF
    if imm & 0x02000000:
        imm |= ~0x03FFFFFF
    return pc + imm * 4


def _b_target(w, pc):
    if (w & 0xFC000000) != 0x14000000:
        return None
    imm = w & 0x03FFFFFF
    if imm & 0x02000000:
        imm |= ~0x03FFFFFF
    return pc + imm * 4


def _b_cond_target(w, pc):
    if (w & 0xFF000010) != 0x54000000:
        return None
    cond = w & 0xF
    imm = (w >> 5) & 0x7FFFF
    if imm & 0x40000:
        imm |= ~0x7FFFF
    return cond, pc + imm * 4


def _tbz_tbnz_target(w, pc):
    if (w & 0x7E000000) != 0x36000000:
        return None
    is_tbnz = (w >> 24) & 1
    rt = w & 0x1F
    imm = (w >> 5) & 0x3FFF
    if imm & 0x2000:
        imm |= ~0x3FFF
    return bool(is_tbnz), rt, pc + imm * 4


def _ldr_uimm(w):
    if (w & 0xFFC00000) == 0xF9400000:
        return "X", w & 0x1F, (w >> 5) & 0x1F, ((w >> 10) & 0xFFF) * 8
    if (w & 0xFFC00000) == 0xB9400000:
        return "W", w & 0x1F, (w >> 5) & 0x1F, ((w >> 10) & 0xFFF) * 4
    return None


def _ldr_byte_uimm(w):
    op = w & 0xFFC00000
    if op in (0x39800000, 0x39C00000, 0x39400000):
        return w & 0x1F, (w >> 5) & 0x1F, (w >> 10) & 0xFFF
    return None


def _add_uimm(w):
    if (w & 0xFF000000) != 0x91000000:
        return None
    rd = w & 0x1F
    rn = (w >> 5) & 0x1F
    imm12 = (w >> 10) & 0xFFF
    shift = (w >> 22) & 1
    return rd, rn, imm12 << (12 if shift else 0)


def _csel_x(w):
    # CSEL Xd, Xn, Xm, cond
    if (w & 0xFFE00C00) == 0x9A800000:
        return w & 0x1F, (w >> 5) & 0x1F, (w >> 16) & 0x1F, (w >> 12) & 0xF
    return None


def _and_untag_ptr(w):
    # AND Xd, Xn, #0xfffffffffffffffc (N=1, immr=62, imms=61 -> 0x927EF400)
    if (w & 0xFFFFFC00) == 0x927EF400:
        return w & 0x1F, (w >> 5) & 0x1F
    return None


def _is_cmp_w_imm(w, imm12):
    return (w & 0xFFC0001F) == 0x7100001F and ((w >> 10) & 0xFFF) == imm12


def _is_mov_reg(w):
    if (w & 0xFFE0FFE0) == 0xAA0003E0:
        return w & 0x1F, (w >> 16) & 0x1F
    if (w & 0xFFFFFC00) == 0x91000000:
        rd, rn = w & 0x1F, (w >> 5) & 0x1F
        if rd != 31 and rn != 31:
            return rd, rn
    return None


def _is_movz_imm16(w, imm16):
    return (w & 0x7F800000) == 0x52800000 and ((w >> 5) & 0xFFFF) == imm16


def _is_movk_imm16(w, imm16):
    return (w & 0x7F800000) == 0x72800000 and ((w >> 5) & 0xFFFF) == imm16


def _is_stp_xzr_zero(w):
    if (w & 0xFFFFFC1F) == 0xA9007C1F:
        return (w >> 5) & 0x1F
    return None


def _is_str_xzr_off16(w):
    if (w & 0xFFFFFC1F) == 0xF900081F:
        return (w >> 5) & 0x1F
    return None


class _Scan:
    def __init__(self, image, anchor_pages):
        code = image.code
        n = image.ninsn
        base = image.text_va

        bl_site = array("q")
        bl_dst = array("q")
        cmp_scene = []
        text_end = base + image.text_size
        entry_set = {e for e in getattr(image, "preset_entries", ()) if base <= e < text_end}
        has_exact_entries = bool(entry_set)
        adrp_sites = []

        prev = 0
        for i in range(n):
            w = code[i]
            top = w & 0xFC000000
            if top == 0x94000000:
                imm = w & 0x03FFFFFF
                if imm & 0x02000000:
                    imm |= ~0x03FFFFFF
                dst = base + i * 4 + imm * 4
                if base <= dst < text_end:
                    bl_site.append(base + i * 4)
                    bl_dst.append(dst)
                    entry_set.add(dst)
            elif (w & 0x9F000000) == 0x90000000:
                pc = base + i * 4
                imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
                if imm & (1 << 20):
                    imm |= ~((1 << 21) - 1)
                page = (pc & ~0xFFF) + (imm << 12)
                if page in anchor_pages:
                    adrp_sites.append((i, w & 0x1F, page))
            if _is_cmp_w_imm(w, _SCENE_CONST):
                cmp_scene.append(i)
            if not has_exact_entries and _is_prologue(w) and i > 0 and _is_terminator(prev):
                entry_set.add(base + i * 4)
            prev = w

        self.image = image
        self.bl_site = bl_site
        self.bl_dst = bl_dst
        self.cmp_scene = cmp_scene
        self.adrp_sites = adrp_sites
        self.entry_set = entry_set
        self.entries = sorted(entry_set)

    def entry_of(self, va):
        i = bisect.bisect_right(self.entries, va) - 1
        return self.entries[i] if i >= 0 else None

    def _next_entry(self, entry):
        if hasattr(self.image, "func_end"):
            fe = self.image.func_end(entry)
            if fe is not None:
                return fe
        i = bisect.bisect_right(self.entries, entry)
        return self.entries[i] if i < len(self.entries) else (self.image.text_va + self.image.text_size)

    def callees(self, entry):
        end = self._next_entry(entry)
        lo = bisect.bisect_left(self.bl_site, entry)
        hi = bisect.bisect_left(self.bl_site, end)
        out = set(self.bl_dst[lo:hi])
        base = self.image.text_va
        code = self.image.code
        i0 = (entry - base) >> 2
        i1 = (end - base) >> 2
        for idx in range(i0, i1):
            t = _b_target(code[idx], base + idx * 4)
            if t is not None and (t < entry or t >= end) and t in self.entry_set:
                out.add(t)
        return out

    def bfs_down(self, root, max_depth):
        dist = {root: 0}
        frontier = [root]
        for depth in range(1, max_depth + 1):
            nxt = []
            for fn in frontier:
                for c in self.callees(fn):
                    if c not in dist:
                        dist[c] = depth
                        nxt.append(c)
            frontier = nxt
            if not frontier:
                break
        return dist

    def xrefs(self, targets):
        code = self.image.code
        base = self.image.text_va
        n = self.image.ninsn
        out = {t: [] for t in targets}
        for i, rd, page in self.adrp_sites:
            for j in range(1, 12):
                if i + j >= n:
                    break
                nxt = code[i + j]
                if (nxt & 0xFF000000) == 0x91000000 and ((nxt >> 5) & 0x1F) == rd:
                    imm12 = (nxt >> 10) & 0xFFF
                    shift = (nxt >> 22) & 1
                    dest = page + (imm12 << (12 if shift else 0))
                    if dest in out:
                        out[dest].append(base + i * 4)
                    break
                if (nxt & 0x9F000000) == 0x90000000 and (nxt & 0x1F) == rd:
                    break
        return out


def _pages_of(vas):
    return {va & ~0xFFF for va in vas}


def _funcs_referencing(scan, xr, vas):
    d = {}
    for s in vas:
        for site in xr.get(s, []):
            e = scan.entry_of(site)
            if e is not None:
                d.setdefault(e, []).append(site)
    return d


def _find_onloadstart(image, scan):
    osr_cc = [va for va in image.cstring_start_va(_ANCHOR_INDEX_CC)
              if _ANCHOR_OSR_CC in image.cstring_at(va)]
    index_cc = [va for va in image.cstring_start_va(_ANCHOR_INDEX_CC)
                if _ANCHOR_OSR_CC not in image.cstring_at(va)]
    load_name = image.cstring_start_va(_ANCHOR_LOADSTART_NAME)

    fallback_vas = {}
    for needle in _LOADSTART_FALLBACK_ANCHORS:
        fallback_vas[needle] = image.cstring_start_va(needle)

    all_targets = set(osr_cc) | set(index_cc) | set(load_name)
    for vas in fallback_vas.values():
        all_targets.update(vas)

    if not all_targets:
        raise RuntimeError("anchor string not found: applet_index_container.cc / OnLoadStart")

    xr = scan.xrefs(all_targets)
    osr_funcs = set(_funcs_referencing(scan, xr, osr_cc))

    if index_cc and load_name:
        both = sorted(
            (set(_funcs_referencing(scan, xr, index_cc)) & set(_funcs_referencing(scan, xr, load_name)))
            - osr_funcs
        )
        if len(both) == 1:
            return both[0]

    for needle in _LOADSTART_FALLBACK_ANCHORS:
        vas = fallback_vas[needle]
        if not vas:
            continue
        cands = sorted(set(_funcs_referencing(scan, xr, vas)) - osr_funcs)
        if len(cands) == 1:
            return cands[0]

    if not index_cc:
        raise RuntimeError("anchor string not found: applet_index_container.cc (and fallback OnLoadStart signatures did not uniquely resolve)")
    if not load_name:
        raise RuntimeError("no cstring contains OnLoadStart")
    both = sorted(
        (set(_funcs_referencing(scan, xr, index_cc)) & set(_funcs_referencing(scan, xr, load_name)))
        - osr_funcs
    )
    raise RuntimeError(
        "cannot uniquely identify AppletIndexContainer::OnLoadStart: "
        f"{len(both)} candidates ({', '.join(hex(x) for x in both[:8]) or 'none'})"
    )


def _mov_from_x0(code, i0, i1, reg):
    for j in range(i0, i1):
        mv = _is_mov_reg(code[j])
        if mv and mv[0] == reg and mv[1] == 0:
            return True
    return False


def _is_adrp_derived(code, entry_i, idx, reg):
    for k in range(1, 8):
        if idx - k < entry_i:
            break
        w = code[idx - k]
        ad = _add_uimm(w)
        if ad and ad[0] == reg:
            rn = ad[1]
            for m in range(1, 6):
                if idx - k - m < entry_i:
                    break
                w2 = code[idx - k - m]
                if (w2 & 0x9F000000) == 0x90000000 and (w2 & 0x1F) == rn:
                    return True
            return False
        if (w & 0x9F000000) == 0x90000000 and (w & 0x1F) == reg:
            return True
    return False


def _scene_candidates(image, scan, back=16, max_depth=8):
    code = image.code
    base = image.text_va
    out = []
    for i in scan.cmp_scene:
        cmp_va = base + i * 4
        entry = scan.entry_of(cmp_va)
        if entry is None:
            continue
        entry_i = (entry - base) >> 2
        cmp_rn = (code[i] >> 5) & 0x1F

        final = None
        for k in range(1, back + 1):
            if i - k < entry_i:
                break
            d = _ldr_uimm(code[i - k])
            if d and d[0] == "W" and d[1] == cmp_rn:
                final = (i - k, d)
                break
        if not final:
            continue

        idx, (_, _rt, rn, off) = final
        cfg_reg = rn
        hops = [(rn, off)]
        cur_reg, cur_idx, root_reg = rn, idx, rn
        for _ in range(max_depth):
            step = None
            for k in range(1, back + 1):
                if cur_idx - k < entry_i:
                    break
                pos = cur_idx - k
                w = code[pos]
                cs = _csel_x(w)
                if cs and cs[0] == cur_reg:
                    _rd, r_true, r_false, _cond = cs
                    # Follow whichever branch is NOT a static ADRP+ADD default_instance.
                    if _is_adrp_derived(code, entry_i, pos, r_true) and not _is_adrp_derived(code, entry_i, pos, r_false):
                        cur_reg = root_reg = r_false
                        cur_idx = pos
                        step = "csel"
                        break
                    if _is_adrp_derived(code, entry_i, pos, r_false) and not _is_adrp_derived(code, entry_i, pos, r_true):
                        cur_reg = root_reg = r_true
                        cur_idx = pos
                        step = "csel"
                        break
                d = _ldr_uimm(w)
                if d and d[0] == "X" and d[1] == cur_reg:
                    step = (pos, d)
                    break
            if step == "csel":
                continue
            if not step:
                break
            cur_idx, (_, rt2, rn2, off2) = step
            hops.append((rt2, off2))
            cur_reg = root_reg = rn2
        hops.reverse()
        chain = [o for _, o in hops]
        root_ok = root_reg == 0 or _mov_from_x0(code, entry_i, cur_idx, root_reg)
        if root_ok:
            out.append((entry, i, cfg_reg, chain, hops))
    return out


def _extract_mode_offset(image, entry_i, end_i, cmp_idx, cfg_reg, scene_off):
    code = image.code
    lo = max(entry_i, cmp_idx - 16)
    hi = min(end_i, cmp_idx + 16)
    hits = set()
    for j in range(lo, hi):
        d = _ldr_uimm(code[j])
        if not d or d[0] != "W" or d[2] != cfg_reg or d[3] == scene_off:
            continue
        rt, off = d[1], d[3]
        for k in range(1, 5):
            if j + k >= hi:
                break
            w = code[j + k]
            if _is_cmp_w_imm(w, 1) and ((w >> 5) & 0x1F) == rt:
                hits.add(off)
                break
            d2 = _ldr_uimm(w)
            if d2 and d2[1] == rt:
                break
    return next(iter(hits)) if len(hits) == 1 else None


def _extract_libcxx_str_offsets(image, entry_i, end_i, scan_lo, scan_hi, base_reg):
    code = image.code
    base = image.text_va
    found = set()
    for j in range(scan_lo, scan_hi):
        lb = _ldr_byte_uimm(code[j])
        if not lb or lb[1] != base_reg:
            continue
        rt, _rn, sso_off = lb
        if sso_off < 23:
            continue
        str_off = sso_off - 23
        if str_off % 8 != 0:
            continue
        # Reject if base_reg was just overwritten by `and base_reg, x*, #-4` (ArenaStringPtr untag).
        if any((_and_untag_ptr(code[p]) or (None, None))[0] == base_reg for p in range(max(entry_i, j - 4), j)):
            continue
        size_off = str_off + 8

        confirmed = False
        for k in range(max(entry_i, j - 16), min(end_i, j + 16)):
            ad = _add_uimm(code[k])
            if ad and ad[1] == base_reg and ad[0] != 31 and ad[2] == str_off:
                confirmed = True
                break
            ld = _ldr_uimm(code[k])
            if ld and ld[0] == "X" and ld[2] == base_reg and ld[3] == size_off:
                confirmed = True
                break
        if not confirmed:
            for k in range(j + 1, min(end_i, j + 6)):
                tb = _tbz_tbnz_target(code[k], base + k * 4)
                if tb and tb[1] == rt and image.in_text(tb[2]):
                    ti = (tb[2] - base) >> 2
                    if entry_i <= ti < end_i:
                        for m in range(ti, min(end_i, ti + 8)):
                            ld = _ldr_uimm(code[m])
                            if ld and ld[0] == "X" and ld[2] == base_reg and ld[3] == size_off:
                                confirmed = True
                                break
                    if confirmed:
                        break
        if confirmed:
            found.add(str_off)
    return sorted(found)


def _extract_ws_arena_url_chain(image, ws_i0, scan_hi):
    """Detect x0/this -> owner -> ArenaStringPtr URL (`ldr xOwner,[x0/xS,#o1]; ldr xP,[xOwner,#o2]; and xU,xP,#-4; ldrsb [xU,#0x17]`)."""
    code = image.code
    this_regs = {0}
    owner_off_by_reg = {}
    ptr_chain_by_reg = {}
    untagged_chain_by_reg = {}
    hits = set()

    for j in range(ws_i0, scan_hi):
        w = code[j]
        mv = _is_mov_reg(w)
        if mv:
            dst, src = mv
            if src in this_regs:
                this_regs.add(dst)
            elif dst in this_regs:
                this_regs.discard(dst)
            if src in owner_off_by_reg:
                owner_off_by_reg[dst] = owner_off_by_reg[src]
            else:
                owner_off_by_reg.pop(dst, None)
            if src in ptr_chain_by_reg:
                ptr_chain_by_reg[dst] = ptr_chain_by_reg[src]
            else:
                ptr_chain_by_reg.pop(dst, None)
            if src in untagged_chain_by_reg:
                untagged_chain_by_reg[dst] = untagged_chain_by_reg[src]
            else:
                untagged_chain_by_reg.pop(dst, None)
            continue

        if (w & 0xFC000000) == 0x94000000:
            for volatile in range(0, 19):
                this_regs.discard(volatile)
                owner_off_by_reg.pop(volatile, None)
                ptr_chain_by_reg.pop(volatile, None)
                untagged_chain_by_reg.pop(volatile, None)
            continue

        d = _ldr_uimm(w)
        if d:
            kind, rt, rn, off = d
            rn_is_this = kind == "X" and (rn in this_regs)
            rn_owner = owner_off_by_reg.get(rn) if kind == "X" else None
            this_regs.discard(rt)
            owner_off_by_reg.pop(rt, None)
            ptr_chain_by_reg.pop(rt, None)
            untagged_chain_by_reg.pop(rt, None)
            if rn_is_this:
                owner_off_by_reg[rt] = off
            elif rn_owner is not None:
                ptr_chain_by_reg[rt] = (rn_owner, off)
            continue

        ut = _and_untag_ptr(w)
        if ut:
            rd, rn = ut
            if rn in ptr_chain_by_reg:
                untagged_chain_by_reg[rd] = ptr_chain_by_reg[rn]
            continue

        lb = _ldr_byte_uimm(w)
        if lb and lb[2] == 23 and lb[1] in untagged_chain_by_reg:
            hits.add(untagged_chain_by_reg[lb[1]])

    if len(hits) == 1:
        o1, o2 = next(iter(hits))
        return [o1, o2]
    return None


def _has_9421_fallback(image, scan, fn, xr_9421):
    end = scan._next_entry(fn)
    for sites in xr_9421.values():
        for s in sites:
            if fn <= s < end:
                return True
    base = image.text_va
    code = image.code
    i0 = (fn - base) >> 2
    i1 = (end - base) >> 2
    for idx in range(i0, i1):
        if _is_movz_imm16(code[idx], 0x3439):  # "94"
            for k in range(max(i0, idx - 3), min(i1, idx + 4)):
                if _is_movk_imm16(code[k], 0x3132):  # "21"
                    return True
    return False


def _find_ws_owner_reg(image, ws_entry, ws_end, scene_chain, ws_cand):
    if ws_cand is not None:
        _e, _ci, _cfg, ws_chain, ws_hops = ws_cand
        if len(ws_chain) >= 2:
            tail = ws_chain[1:]
            if len(scene_chain) >= len(tail) and scene_chain[-len(tail):] == tail:
                prefix_len = len(scene_chain) - len(tail)
                owner_prefix = scene_chain[:prefix_len] if prefix_len > 0 else [ws_chain[0]]
                return ws_hops[0][0], owner_prefix

    if len(scene_chain) >= 3:
        mgr_off = scene_chain[-3]
        base = image.text_va
        code = image.code
        i0 = (ws_entry - base) >> 2
        i1 = min((ws_end - base) >> 2, i0 + 80)
        this_regs = {0}
        for j in range(i0, i1):
            mv = _is_mov_reg(code[j])
            if mv and mv[1] in this_regs:
                this_regs.add(mv[0])
            d = _ldr_uimm(code[j])
            if d and d[0] == "X" and d[2] in this_regs:
                owner_reg = d[1]
                for k in range(j + 1, min(i1, j + 16)):
                    d2 = _ldr_uimm(code[k])
                    if d2 and d2[0] == "X" and d2[2] == owner_reg and d2[3] == mgr_off:
                        return owner_reg, scene_chain[:-3]
    return None, None


def _find_gate(image, scan, onload):
    cands = _scene_candidates(image, scan)
    dist = scan.bfs_down(onload, max_depth=8)
    reach = [(dist[e], e, ci, cfg_reg, chain, hops)
             for e, ci, cfg_reg, chain, hops in cands if e in dist]
    if not reach:
        raise RuntimeError("no scene gate reachable from OnLoadStart (x0 -> LDR chain -> cmp #1101)")
    reach.sort(key=lambda t: (t[0], t[1]))
    best_depth = reach[0][0]
    top = {}
    for d, e, ci, cfg_reg, chain, hops in reach:
        if d == best_depth:
            top.setdefault(e, (ci, cfg_reg, chain, hops))
    if len(top) != 1:
        raise RuntimeError(
            f"scene gate ambiguous at depth {best_depth}: {', '.join(hex(e) for e in sorted(top))}"
        )
    scene_entry, (cmp_idx, cfg_reg, scene_chain, _hops) = next(iter(top.items()))

    base = image.text_va
    entry_i = (scene_entry - base) >> 2
    end_i = (scan._next_entry(scene_entry) - base) >> 2

    ws_vas = image.cstring_start_va(_ANCHOR_DEVTOOLS_WS)
    vas_9421 = image.cstring_start_va(_ANCHOR_9421)
    xr = scan.xrefs(set(ws_vas) | set(vas_9421))
    ws_funcs = _funcs_referencing(scan, xr, ws_vas)
    ws_reach = sorted((dist[f], f) for f in ws_funcs if f in dist and dist[f] <= 4)
    ws_start = ws_reach[0][1] if ws_reach else (scene_entry if scene_entry in ws_funcs else None)
    xr_9421 = {v: xr.get(v, []) for v in vas_9421}
    has_9421 = ws_start is not None and _has_9421_fallback(image, scan, ws_start, xr_9421)

    # Scheme III: standalone boolean predicate helper called by both OnLoadStart and DevtoolsWebSocketServer::Start.
    is_predicate_gate = (
        scene_entry != onload
        and ws_start is not None
        and scene_entry != ws_start
        and not has_9421
        and scene_entry in scan.callees(ws_start)
    )
    if is_predicate_gate:
        ws_end = scan._next_entry(ws_start)
        ws_i0 = (ws_start - base) >> 2
        ws_i1 = (ws_end - base) >> 2
        first_ws_log = min(ws_funcs[ws_start]) if ws_start in ws_funcs else ws_end
        scan_hi = min(ws_i1, ((first_ws_log - base) >> 2) + 12)
        arena_chain = _extract_ws_arena_url_chain(image, ws_i0, scan_hi)
        if arena_chain is None:
            raise RuntimeError(
                f"predicate gate {hex(scene_entry)} detected, but failed to extract WebSocket URL chain in {hex(ws_start)}"
            )
        return {
            "SceneGateOffset": hex(scene_entry),
            "SceneChain": scene_chain,
            "GateMode": "retval",
            "WSStartOffset": hex(ws_start),
            "WebSocketURLChain": arena_chain,
            "WebSocketURLKind": "protobuf_arena_ptr",
        }

    mode_off = _extract_mode_offset(image, entry_i, end_i, cmp_idx, cfg_reg, scene_chain[-1])
    dbg_strs = _extract_libcxx_str_offsets(
        image, entry_i, end_i, max(entry_i, cmp_idx - 12), min(end_i, cmp_idx + 24), cfg_reg
    )
    dbg_str_off = dbg_strs[0] if len(dbg_strs) == 1 else None

    out = {
        "SceneGateOffset": hex(scene_entry),
        "SceneChain": scene_chain,
    }
    if mode_off is not None:
        out["RemoteDebugModeOffset"] = mode_off
    if dbg_str_off is not None:
        out["DebugStringOffset"] = dbg_str_off

    needs_ws_url = mode_off is not None or (ws_start is not None and not has_9421)
    if needs_ws_url:
        if ws_start is None:
            raise RuntimeError(
                "extended remote-debug gate detected (RemoteDebugModeOffset), "
                "but DevtoolsWebSocketServer::Start was not reachable from OnLoadStart"
            )
        ws_end = scan._next_entry(ws_start)
        ws_i0 = (ws_start - base) >> 2
        ws_i1 = (ws_end - base) >> 2
        first_ws_log = min(ws_funcs[ws_start]) if ws_start in ws_funcs else ws_end
        scan_hi = min(ws_i1, ((first_ws_log - base) >> 2) + 8)

        arena_chain = _extract_ws_arena_url_chain(image, ws_i0, scan_hi)
        if arena_chain is not None:
            out["WSStartOffset"] = hex(ws_start)
            out["WebSocketURLChain"] = arena_chain
            out["WebSocketURLKind"] = "protobuf_arena_ptr"
            return out

        ws_cand = next((c for c in cands if c[0] == ws_start), None)
        ws_owner_reg, owner_prefix = _find_ws_owner_reg(image, ws_start, ws_end, scene_chain, ws_cand)
        if ws_owner_reg is None or not owner_prefix:
            raise RuntimeError(
                f"cannot resolve owner pointer chain for DevtoolsWebSocketServer::Start ({hex(ws_start)})"
            )
        url_offs = _extract_libcxx_str_offsets(image, ws_i0, ws_i1, ws_i0, scan_hi, ws_owner_reg)
        if len(url_offs) != 1:
            raise RuntimeError(
                f"cannot uniquely identify WebSocketURLStringOffset in {hex(ws_start)}: "
                f"{[hex(x) for x in url_offs] or 'none'}"
            )
        out["WebSocketURLChain"] = owner_prefix + [url_offs[0]]

    return out


def _cdp_pattern_at(image, blva, lookahead):
    t = _bl_target(image.at(blva), blva)
    if t is None or not image.in_text(t):
        return None
    saved = {0}
    state_reg = None
    for k in range(1, lookahead + 1):
        va = blva + k * 4
        if not image.in_text(va):
            break
        w = image.at(va)
        mv = _is_mov_reg(w)
        if mv and mv[1] in saved:
            saved.add(mv[0])
        d = _ldr_uimm(w)
        if d and d[0] == "W" and d[2] in saved and d[3] == _FILTER_STATE_OFF:
            state_reg = d[1]
        if state_reg is not None and _is_cmp_w_imm(w, _FILTER_DROP_STATE) and ((w >> 5) & 0x1F) == state_reg:
            return t, va
    return None


def _is_hardened_filter(image, scan, fn, cmp_va, site, drop_funcs):
    if fn in drop_funcs:
        return True
    base = image.text_va
    code = image.code
    i0 = (cmp_va - base) >> 2
    i1 = min((scan._next_entry(fn) - base) >> 2, ((site - base) >> 2) + 40)
    for idx in range(i0, i1):
        if _is_movz_imm16(code[idx], _EMPTY_JSON_OBJ_IMM16):
            return True
    return False


def _saved_arg_regs(image, entry, stop_va):
    saved = {1: {1}, 2: {2}, 8: {8}}
    va = entry
    while va < stop_va:
        mv = _is_mov_reg(image.at(va))
        if mv:
            dst, src = mv
            for arg, regs in saved.items():
                if src in regs:
                    regs.add(dst)
        va += 4
    return saved


def _extract_cbor_from_filter(image, scan, fn, cmp_va, bl_va):
    saved = _saved_arg_regs(image, fn, bl_va)
    ptr_regs, len_regs = saved[1], saved[2]
    end = scan._next_entry(fn)
    base = image.text_va
    code = image.code

    start_va = cmp_va + 4
    bc = _b_cond_target(image.at(cmp_va + 4), cmp_va + 4)
    if bc is not None:
        cond, target = bc
        if cond == 0 and fn <= target < end:
            start_va = target
        elif cond == 1:
            start_va = cmp_va + 8

    i0 = (start_va - base) >> 2
    i1 = min((end - base) >> 2, i0 + 48)
    for idx in range(i0, i1):
        t = _bl_target(code[idx], base + idx * 4)
        if t is None or not image.in_text(t):
            continue
        has_x0 = has_x1 = has_x2 = False
        for k in range(max(i0, idx - 6), idx):
            mv = _is_mov_reg(code[k])
            if mv:
                if mv[0] == 0 and mv[1] in ptr_regs:
                    has_x0 = True
                elif mv[0] == 1 and mv[1] in len_regs:
                    has_x1 = True
            ad = _add_uimm(code[k])
            if ad and ad[0] == 2 and ad[1] in (29, 31):
                has_x2 = True
        if has_x0 and has_x1 and has_x2:
            return t
    return None


def _extract_cbor_from_cast_to_json(image, scan, base_filter_funcs):
    base = image.text_va
    code = image.code
    hits = set()
    for fn in base_filter_funcs:
        end = scan._next_entry(fn)
        i0 = (fn - base) >> 2
        i1 = min((end - base) >> 2, i0 + 32)
        zeroed_x8 = False
        saved_x8 = {8}
        for idx in range(i0, i1):
            w = code[idx]
            mv = _is_mov_reg(w)
            if mv and mv[1] in saved_x8:
                saved_x8.add(mv[0])
            rn_stp = _is_stp_xzr_zero(w)
            if rn_stp is not None and rn_stp in saved_x8:
                if idx + 1 < i1 and _is_str_xzr_off16(code[idx + 1]) == rn_stp:
                    zeroed_x8 = True
            t = _bl_target(w, base + idx * 4)
            if t is not None and zeroed_x8 and image.in_text(t):
                passes_x2 = any(
                    (_is_mov_reg(code[k]) or (None, None))[0] == 2
                    and (_is_mov_reg(code[k]) or (None, None))[1] in saved_x8
                    for k in range(max(i0, idx - 4), idx)
                )
                loads_x1 = any(
                    (_ldr_uimm(code[k]) or (None,))[0] == "X" and _ldr_uimm(code[k])[1] == 1
                    for k in range(i0, idx)
                )
                if passes_x2 and not loads_x1:
                    hits.add(t)
                break
    return next(iter(hits)) if len(hits) == 1 else None


def _find_cdp_filter(image, scan, lookahead=8):
    names = image.cstring_start_va(_ANCHOR_FILTER)
    if not names:
        raise RuntimeError("anchor string not found: SendToClientFilter")
    drop_vas = image.cstring_start_va(_ANCHOR_DROP_NON_DICT)
    applet_vas = image.cstring_start_va(_ANCHOR_FILTER_APPLET)
    base_vas = image.cstring_start_va(_ANCHOR_FILTER_BASE)

    xr = scan.xrefs(set(names) | set(drop_vas) | set(applet_vas) | set(base_vas))
    drop_funcs = set(_funcs_referencing(scan, xr, drop_vas))
    applet_funcs = set(_funcs_referencing(scan, xr, applet_vas))
    base_funcs = set(_funcs_referencing(scan, xr, base_vas))

    sites = sorted({s for n in names for s in xr.get(n, [])})
    matched = {}
    for site in sites:
        entry = scan.entry_of(site)
        if entry is None or entry in matched:
            continue
        va = entry
        while va < site:
            hit = _cdp_pattern_at(image, va, lookahead)
            if hit is not None:
                matched[entry] = (hit[0], hit[1], va, site)
                break
            va += 4

    if not matched:
        raise RuntimeError(
            "cannot identify SendToClientFilter: expected `BL; ldr w,[x0,#8]; cmp #6`"
        )

    hardened = any(
        _is_hardened_filter(image, scan, fn, cmp_va, site, drop_funcs)
        for fn, (_t, cmp_va, _bl, site) in matched.items()
    )

    if not hardened:
        callees = {t for t, _cmp, _bl, _site in matched.values()}
        if len(callees) != 1:
            raise RuntimeError(
                "cannot uniquely identify the SendToClientFilter callee "
                f"({len(callees)} candidates): expected `BL; ldr w,[x0,#8]; cmp #6`"
            )
        return {"CDPFilterHookOffset": hex(next(iter(callees)))}

    ordered_fns = sorted(matched.keys(), key=lambda f: (0 if f in applet_funcs else 1, f))
    cbor_from_filter = set()
    for fn in ordered_fns:
        _t, cmp_va, bl_va, _site = matched[fn]
        c = _extract_cbor_from_filter(image, scan, fn, cmp_va, bl_va)
        if c is not None:
            cbor_from_filter.add(c)
    cbor_from_cast = _extract_cbor_from_cast_to_json(image, scan, base_funcs)

    if len(cbor_from_filter) == 1 and cbor_from_cast is not None:
        cbor_va = next(iter(cbor_from_filter))
        if cbor_va != cbor_from_cast:
            raise RuntimeError(
                f"CBORToJSONOffset mismatch: filter body={hex(cbor_va)} vs CastToJson={hex(cbor_from_cast)}"
            )
    elif len(cbor_from_filter) == 1:
        cbor_va = next(iter(cbor_from_filter))
    elif cbor_from_cast is not None:
        cbor_va = cbor_from_cast
    else:
        raise RuntimeError("hardened SendToClientFilter detected, but failed to locate ConvertCBORToJSON")

    out = {
        "CDPFilterHookOffset": hex(ordered_fns[0]),
        "CBORToJSONOffset": hex(cbor_va),
    }
    if len(ordered_fns) > 1:
        out["CDPFilterExtraOffsets"] = [hex(f) for f in ordered_fns[1:]]
    return out


def extract_arm64_image(image):
    anchor_needles = (
        _ANCHOR_INDEX_CC,
        _ANCHOR_LOADSTART_NAME,
        _ANCHOR_FILTER,
        _ANCHOR_DROP_NON_DICT,
        _ANCHOR_FILTER_APPLET,
        _ANCHOR_FILTER_BASE,
        _ANCHOR_DEVTOOLS_WS,
        _ANCHOR_9421,
    ) + _LOADSTART_FALLBACK_ANCHORS

    anchor_vas = []
    for needle in anchor_needles:
        anchor_vas.extend(image.cstring_start_va(needle))
    scan = _Scan(image, _pages_of(anchor_vas))

    onload = _find_onloadstart(image, scan)
    gate = _find_gate(image, scan, onload)
    cdp = _find_cdp_filter(image, scan)

    result = {"LoadStartHookOffset": hex(onload)}
    result.update(gate)
    result.update(cdp)
    return result


def extract_arm64(binary):
    return extract_arm64_image(_Image(binary.read_bytes()))
