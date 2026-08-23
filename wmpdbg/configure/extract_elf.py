import struct

import capstone
from capstone import x86 as _x86

_LOADSTART_ANCHORS = (
    b"virtual void applet::AppletIndexContainer::OnLoadStart",
    b"[Perf] AppletIndexContainer::OnLoadStart",
    b"[perf] AppletIndexContainer::OnLoadStart",
)
_ANCHOR_FILTER = b"SendToClientFilter"
_ANCHOR_DEVTOOLS_CC = b"devtools_web_socket_server.cc"
_ANCHOR_INDEX_CC = b"applet_index_container.cc"
_SCENE_CONST = 0x44D
_ASCII_9421 = b"9421"


def _find_offsets(data, needle):
    hits, i = [], 0
    while True:
        i = data.find(needle, i)
        if i < 0:
            return hits
        hits.append(i)
        i += 1


def _u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def _u64(data, off):
    return struct.unpack_from("<Q", data, off)[0]


def _parse_elf(data):
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise ValueError("only ELF64 little-endian is supported")
    e_shoff = _u64(data, 0x28)
    e_shentsize = _u16(data, 0x3A)
    e_shnum = _u16(data, 0x3C)
    e_shstrndx = _u16(data, 0x3E)

    def shdr(i):
        s = e_shoff + i * e_shentsize
        name = _u32(data, s)
        sh_type = _u32(data, s + 4)
        flags = _u64(data, s + 8)
        addr = _u64(data, s + 16)
        offset = _u64(data, s + 24)
        size = _u64(data, s + 32)
        return name, sh_type, flags, addr, offset, size

    strtab_off = shdr(e_shstrndx)[4] if e_shstrndx < e_shnum else 0

    def sh_name(name_off):
        end = data.find(b"\x00", strtab_off + name_off)
        return data[strtab_off + name_off:end]

    text = None
    sections = []
    for i in range(e_shnum):
        name_off, sh_type, flags, addr, offset, size = shdr(i)
        if sh_type == 8:  # SHT_NOBITS
            continue
        if addr:
            sections.append((addr, size, offset))
            nm = sh_name(name_off)
            if nm == b".text":
                text = (addr, size, offset)
    if text is None:
        raise ValueError("no .text section")
    return sections, text[0], text[1]


def _va_to_off(sections, va):
    for addr, size, offset in sections:
        if addr <= va < addr + max(size, 1):
            return offset + (va - addr)
    return None


def _off_to_va(sections, foff):
    for addr, size, offset in sections:
        if offset <= foff < offset + max(size, 1):
            return addr + (foff - offset)
    return None


_CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
_CS.detail = True

_GPR_NAMES = (
    ("rax", "eax", "ax", "al", "ah"),
    ("rcx", "ecx", "cx", "cl", "ch"),
    ("rdx", "edx", "dx", "dl", "dh"),
    ("rbx", "ebx", "bx", "bl", "bh"),
    ("rsp", "esp", "sp", "spl"),
    ("rbp", "ebp", "bp", "bpl"),
    ("rsi", "esi", "si", "sil"),
    ("rdi", "edi", "di", "dil"),
    ("r8", "r8d", "r8w", "r8b"),
    ("r9", "r9d", "r9w", "r9b"),
    ("r10", "r10d", "r10w", "r10b"),
    ("r11", "r11d", "r11w", "r11b"),
    ("r12", "r12d", "r12w", "r12b"),
    ("r13", "r13d", "r13w", "r13b"),
    ("r14", "r14d", "r14w", "r14b"),
    ("r15", "r15d", "r15w", "r15b"),
)
_GPR_INDEX = {name: i for i, names in enumerate(_GPR_NAMES) for name in names}


def _reg_idx(insn, reg):
    if reg == 0:
        return None
    return _GPR_INDEX.get(insn.reg_name(reg))


def _mem_base_idx(insn, mem):
    if mem.index != 0 and mem.scale != 0:
        return None
    if mem.base == 0:
        return None
    return _GPR_INDEX.get(insn.reg_name(mem.base))


def _disasm(data, sections, begin, end, limit=0x800):
    if end <= begin:
        return []
    off = _va_to_off(sections, begin)
    if off is None:
        return []
    return list(_CS.disasm(bytes(data[off:off + min(end - begin, limit)]), begin))


def _scan_rel32_calls(raw, base_va):
    """Scan raw code bytes for direct `call rel32` (E8) and `jmp rel32` targets."""
    out = []
    i = 0
    n = len(raw)
    while True:
        i = raw.find(b"\xe8", i)
        if i < 0 or i + 5 > n:
            return out
        disp = struct.unpack_from("<i", raw, i + 1)[0]
        out.append(base_va + i + 5 + disp)
        i += 5


def _rel32_calls_in_span(raw, base_va):
    return _scan_rel32_calls(raw, base_va)


def _function_entries(data, sections, text_va, text_size):
    """Approximate function entries: direct call targets + prologues after int3 padding."""
    off = _va_to_off(sections, text_va)
    raw = bytes(data[off:off + text_size])
    entries = set(t for t in _scan_rel32_calls(raw, text_va)
                  if text_va <= t < text_va + text_size)
    # functions delimited by int3/ud2 padding runs followed by real code
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == 0xCC:
            j = i
            while j < n and raw[j] in (0xCC,):
                j += 1
        elif raw[i:i + 2] == b"\x0f\x0b":  # ud2
            j = i + 2
        else:
            i += 1
            continue
        # skip a mixed run of padding bytes (cc / ud2 / nop)
        while j < n and (raw[j] == 0xCC or raw[j:j + 2] == b"\x0f\x0b" or raw[j] == 0x90):
            j += 2 if raw[j:j + 2] == b"\x0f\x0b" else 1
        if j < n and raw[j] != 0xCC:
            va = text_va + j
            if text_va <= va < text_va + text_size:
                entries.add(va)
        i = j if j > i else i + 1
    return sorted(entries)


def _rel32_calls(insns):
    out = []
    for insn in insns:
        if insn.id == _x86.X86_INS_CALL and insn.operands and insn.operands[0].type == _x86.X86_OP_IMM:
            out.append(insn.operands[0].imm)
    return out


def _first_call(insns):
    for insn in insns:
        if insn.id == _x86.X86_INS_CALL and insn.operands and insn.operands[0].type == _x86.X86_OP_IMM:
            return insn.operands[0].imm
    return None


def _entry_span(entries, va):
    import bisect

    i = bisect.bisect_right(entries, va) - 1
    begin = entries[i] if i >= 0 else va
    j = bisect.bisect_right(entries, va)
    end = entries[j] if j < len(entries) else va + 0x400
    return begin, min(end, begin + 0x4000)


def _callees(data, sections, entries, va, cache={}):
    key = va
    if key in cache:
        return cache[key]
    begin, end = _entry_span(entries, va)
    off = _va_to_off(sections, begin)
    calls = []
    if off is not None:
        calls = _scan_rel32_calls(bytes(data[off:off + (end - begin)]), begin)
    cache[key] = calls
    return calls


def _reachable(entries, data, sections, start, max_depth):
    seen = {start}
    layer = [start]
    for _ in range(max_depth):
        nxt = []
        for e in layer:
            for t in _callees(data, sections, entries, e):
                if t not in seen:
                    seen.add(t)
                    nxt.append(t)
        layer = nxt
        if not layer:
            break
    return seen


def _lea_xrefs(data, sections, text_va, text_size, targets):
    off = _va_to_off(sections, text_va)
    raw = bytes(data[off:off + text_size])
    xrefs = {t: [] for t in targets}
    n = len(raw)
    i = 0
    while i < n - 6:
        j = raw.find(b"\x8d", i + 1)
        if j < 0 or j + 5 >= n:
            break
        if raw[j - 1] in (0x48, 0x4C) and (raw[j + 1] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", raw, j + 2)[0]
            dest = (text_va + (j - 1) + 7 + disp) & 0xFFFFFFFFFFFFFFFF
            if dest in targets:
                xrefs[dest].append(text_va + (j - 1))
            i = j + 6
            continue
        i = j + 1
    return xrefs


def _cstring_start_vas(data, sections, needle):
    vas = []
    for off in _find_offsets(data, needle):
        start = off
        while start > 0 and data[start - 1] != 0:
            start -= 1
        v = _off_to_va(sections, start)
        if v is not None:
            vas.append(v)
        v2 = _off_to_va(sections, off)
        if v2 is not None:
            vas.append(v2)
    return sorted(set(vas))


def _scene_step(insn, slots, found):
    iid = insn.id
    ops = insn.operands
    if iid == _x86.X86_INS_MOV and len(ops) == 2:
        dst, src = ops[0], ops[1]
        if dst.type == _x86.X86_OP_REG and src.type == _x86.X86_OP_REG:
            s, d = _reg_idx(insn, src.reg), _reg_idx(insn, dst.reg)
            if d is not None:
                if s is not None and s in slots:
                    slots[d] = list(slots[s])
                elif d in slots:
                    del slots[d]
        elif dst.type == _x86.X86_OP_REG and src.type == _x86.X86_OP_MEM:
            d, b = _reg_idx(insn, dst.reg), _mem_base_idx(insn, src.mem)
            if d is not None and b is not None:
                if b in slots:
                    slots[d] = list(slots[b]) + [src.mem.disp]
                elif d in slots:
                    del slots[d]
    elif iid == _x86.X86_INS_LEA and len(ops) == 2:
        dst, mem = ops[0], ops[1].mem
        d, b = _reg_idx(insn, dst.reg), _mem_base_idx(insn, mem)
        if d is not None and b is not None and mem.disp == 0:
            if b in slots:
                slots[d] = list(slots[b])
            elif d in slots:
                del slots[d]
    elif (iid == _x86.X86_INS_CMP and len(ops) == 2
          and ops[1].type == _x86.X86_OP_IMM and ops[1].imm == _SCENE_CONST):
        op0 = ops[0]
        if op0.type == _x86.X86_OP_REG:
            r = _reg_idx(insn, op0.reg)
            if r is not None and slots.get(r):
                found.append(list(slots[r]))
        elif op0.type == _x86.X86_OP_MEM:
            b = _mem_base_idx(insn, op0.mem)
            if b is not None and b in slots:
                found.append(list(slots[b]) + [op0.mem.disp])


def _scene_chain_from(data, sections, entry):
    begin, end = _entry_span(_ENTRIES, entry)
    slots = {7: []}  # SysV arg0 lives in rdi (GPR index 7)
    found = []
    for n, insn in enumerate(_disasm(data, sections, begin, end)):
        if n >= 256:
            break
        _scene_step(insn, slots, found)
    uniq = {tuple(c) for c in found if c}
    if len(uniq) != 1:
        return None
    chain = [int(x) for x in next(iter(uniq))]
    if any(x < 0 or x > 0x10000 for x in chain):
        return None
    return chain


def _find_cdp_filter_callee(data, sections, entries, site):
    """Find `call X; ... cmp dword ptr [reg + 8], 6` after the site's function entry
    (ELF equivalent of the mac `BL; ldr w, [x0,#8]; cmp #6` pattern)."""
    import bisect

    i = bisect.bisect_right(entries, site) - 1
    begin = entries[i] if i >= 0 else site
    insns = _disasm(data, sections, begin, begin + 0x200)
    found = set()
    for idx, insn in enumerate(insns):
        if insn.id != _x86.X86_INS_CALL or not insn.operands or insn.operands[0].type != _x86.X86_OP_IMM:
            continue
        for nxt in insns[idx + 1:idx + 8]:
            if nxt.id == _x86.X86_INS_CMP and len(nxt.operands) == 2:
                op0, op1 = nxt.operands
                if (op0.type == _x86.X86_OP_MEM and op0.mem.disp == 8
                        and op1.type == _x86.X86_OP_IMM and op1.imm == 6):
                    found.add(insn.operands[0].imm)
                break
    if len(found) == 1:
        return next(iter(found))
    return None


def _entry_reads_esi(data, sections, entry, lookahead=12):
    """True if the function's first instructions consume arg1 (esi/rsi), e.g.
    `mov r14d, esi` — the OnLoadStart debug flag."""
    for insn in _disasm(data, sections, entry, entry + 0x60):
        lookahead -= 1
        if lookahead < 0:
            break
        if insn.id == _x86.X86_INS_CALL:
            break
        if insn.id == _x86.X86_INS_MOV and len(insn.operands) == 2:
            dst, src = insn.operands
            if dst.type == _x86.X86_OP_REG and src.type == _x86.X86_OP_REG:
                src_name = insn.reg_name(src.reg)
                if src_name in ("esi", "si", "rsi") and insn.reg_name(dst.reg) not in ("rsi", "esi"):
                    return True
    return False


def extract_elf(binary):
    data = binary.read_bytes()
    sections, text_va, text_size = _parse_elf(data)

    load_offs = {n: _find_offsets(data, n) for n in _LOADSTART_ANCHORS}
    filt_offs = _find_offsets(data, _ANCHOR_FILTER)
    all_offs = [o for offs in load_offs.values() for o in offs] + filt_offs
    targets = {v for o in all_offs if (v := _off_to_va(sections, o)) is not None}
    targets.update(_cstring_start_vas(data, sections, _ANCHOR_DEVTOOLS_CC))
    if not targets:
        raise RuntimeError(
            "no anchor strings in binary (OnLoadStart signature / SendToClientFilter); "
            "the build may have renamed them"
        )
    xrefs = _lea_xrefs(data, sections, text_va, text_size, targets)

    global _ENTRIES
    _ENTRIES = _function_entries(data, sections, text_va, text_size)

    def sites_for(offs):
        vas = [v for o in offs if (v := _off_to_va(sections, o)) is not None]
        return sorted({site for v in vas for site in xrefs.get(v, [])})

    def func_of(site):
        import bisect

        i = bisect.bisect_right(_ENTRIES, site) - 1
        return _ENTRIES[i] if i >= 0 else site

    out = {}

    def anchor_funcs(needle):
        offs = _find_offsets(data, needle)
        vas = sorted(set(v for o in offs for v in (_off_to_va(sections, o),) if v is not None))
        vas += _cstring_start_vas(data, sections, needle)
        x = _lea_xrefs(data, sections, text_va, text_size, set(vas))
        return sorted({func_of(s) for sites in x.values() for s in sites})

    onload = None
    for needle in _LOADSTART_ANCHORS:
        load_fns = anchor_funcs(needle)
        if not load_fns:
            continue
        # disambiguate like extract_macho: prefer the function that also references
        # applet_index_container.cc
        index_fns = set(anchor_funcs(_ANCHOR_INDEX_CC))
        both = [e for e in load_fns if e in index_fns]
        cands = both or load_fns
        # prefer a candidate that reads arg1 (esi) at entry — the real OnLoadStart
        # takes the debug flag as arg1 (SysV: rsi)
        reads_arg1 = [e for e in cands if _entry_reads_esi(data, sections, e)]
        if len(reads_arg1) == 1:
            onload = reads_arg1[0]
        elif reads_arg1:
            counts = {}
            for e in reads_arg1:
                counts[e] = counts.get(e, 0) + 1
            onload = max(counts, key=lambda e: (counts[e], -e))
        elif len(cands) == 1:
            onload = cands[0]
        else:
            counts = {}
            for e in cands:
                counts[e] = counts.get(e, 0) + 1
            onload = max(counts, key=lambda e: (counts[e], -e))
        out["LoadStartHookOffset"] = hex(onload)
        break

    filt_sites = sites_for(filt_offs)
    if filt_sites:
        counts = {}
        for s in filt_sites:
            counts[func_of(s)] = counts.get(func_of(s), 0) + 1
        fn = max(counts, key=lambda e: (counts[e], -e))
        cdp = _find_cdp_filter_callee(data, sections, _ENTRIES, filt_sites[0])
        if cdp:
            out["CDPFilterHookOffset"] = hex(cdp)

    onload = int(out["LoadStartHookOffset"], 16) if "LoadStartHookOffset" in out else None
    if onload is not None:
        cc_vas = _cstring_start_vas(data, sections, _ANCHOR_DEVTOOLS_CC)
        cc_sites = sorted({s for v in cc_vas for s in xrefs.get(v, [])})
        lea_fns = {func_of(s) for s in cc_sites}

        def fn_has_9421(entry):
            begin, end = _entry_span(_ENTRIES, entry)
            off = _va_to_off(sections, begin)
            return off is not None and _ASCII_9421 in data[off:off + (end - begin)]

        reconnect = None
        for depth in (1, 3):
            reach = _reachable(_ENTRIES, data, sections, onload, depth)
            hit = sorted(reach & lea_fns)
            if len(hit) == 1:
                reconnect = hit[0]
                break
            if len(hit) > 1:
                tagged = [e for e in hit if fn_has_9421(e)]
                if len(tagged) == 1:
                    reconnect = tagged[0]
                    break
        if reconnect is None:
            reach = _reachable(_ENTRIES, data, sections, onload, 3)
            hit = [e for e in sorted(reach) if e != onload and fn_has_9421(e)]
            if len(hit) == 1:
                reconnect = hit[0]
        if reconnect is not None:
            # scene gate: a callee of reconnect whose cmp #1101 chain roots at arg0 (rdi)
            cands = []
            for t in _callees(data, sections, _ENTRIES, reconnect):
                chain = _scene_chain_from(data, sections, t)
                if chain:
                    cands.append((t, chain))
            if not cands:
                chain = _scene_chain_from(data, sections, reconnect)
                if chain:
                    cands = [(reconnect, chain)]
            if len(cands) == 1:
                out["SceneGateOffset"] = hex(cands[0][0])
                out["SceneChain"] = cands[0][1]

    if not out:
        raise RuntimeError(
            "anchor strings found but no LEA xref resolved to a function; "
            "locate LoadStartHookOffset / CDPFilterHookOffset by hand"
        )
    return out
