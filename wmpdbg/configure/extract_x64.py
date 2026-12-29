import struct

import capstone
from capstone import x86 as _x86

_LOADSTART_ANCHORS = (
    b"virtual void applet::AppletIndexContainer::OnLoadStart",
    b"[Perf] AppletIndexContainer::OnLoadStart",
    b"[perf] AppletIndexContainer::OnLoadStart",
    b"AppletIndexContainer::OnLoadStart",
)
_ANCHOR_INDEX_CC = b"applet_index_container.cc"
_ANCHOR_LOADSTART_NAME = b"OnLoadStart"
_ANCHOR_OSR_CC = b"_osr.cc"
_ANCHOR_FILTER = b"SendToClientFilter"
_ANCHOR_DROP_NON_DICT = b"drop non-dictionary DevTools message"
_ANCHOR_FILTER_APPLET = b"devtools_message_filter_applet_webview.cc"
_ANCHOR_FILTER_BASE = b"devtools_message_filter.cc"
_ANCHOR_CAST_TO_JSON = b"CastToJson"
_ANCHOR_DEVTOOLS_CC = b"devtools_web_socket_server.cc"
_ASCII_9421 = b"9421"
_SCENE_CONST = 0x44D
_EMPTY_JSON_IMM16 = 0x7D7B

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

# ABI descriptors: (this_reg_idx, free_sret_reg_idx, volatile_reg_indices)
_ABI_SPEC = {
    "win64": (1, 1, (0, 1, 2, 8, 9, 10, 11)),          # this=rcx(1), CastToJson sret=rcx(1)
    "sysv":  (7, 7, (0, 1, 2, 6, 7, 8, 9, 10, 11)),    # this=rdi(7), CastToJson sret=rdi(7)
}


def find_offsets(data, needle):
    hits, i = [], 0
    while True:
        i = data.find(needle, i)
        if i < 0:
            return hits
        hits.append(i)
        i += 1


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


def disasm(image, begin, end):
    if end <= begin:
        return []
    off = image.va_to_off(begin)
    if off is None:
        return []
    return list(_CS.disasm(bytes(image.data[off:off + (end - begin)]), begin))


def leaf_end_to_int3(image, va, limit=0x100):
    last_ret_end = None
    for insn in disasm(image, va, va + limit):
        if insn.id == _x86.X86_INS_INT3 and insn.address > va:
            return insn.address
        if insn.id == _x86.X86_INS_RET:
            last_ret_end = insn.address + insn.size
    return last_ret_end or (va + limit)


def cstring_vas(image, needle, path_prefix=False):
    data = image.data
    vas = set()
    for off in find_offsets(data, needle):
        start = off
        while start > 0 and data[start - 1] != 0:
            start -= 1
        v = image.off_to_va(start)
        if v is not None:
            vas.add(v)
        v2 = image.off_to_va(off)
        if v2 is not None:
            vas.add(v2)
        if path_prefix:
            w0 = max(0, off - 160)
            chunk = data[w0:off]
            for pref in (b"..\\..\\", b"../../"):
                p = chunk.rfind(pref)
                if p >= 0:
                    vp = image.off_to_va(w0 + p)
                    if vp is not None:
                        vas.add(vp)
    return sorted(vas)


def lea_xrefs(image, targets):
    if not targets:
        return {}
    text_off = image.va_to_off(image.text_va)
    if text_off is None:
        return {}
    raw = image.data[text_off:text_off + image.text_size]
    base_va = image.text_va
    mask = image.addr_mask
    xrefs = {t: [] for t in targets}
    n = len(raw)
    i = 0
    while i < n - 6:
        j = raw.find(b"\x8d", i + 1)
        if j < 0 or j + 5 >= n:
            break
        if raw[j - 1] in (0x48, 0x4C) and (raw[j + 1] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", raw, j + 2)[0]
            site = base_va + (j - 1)
            dest = (site + 7 + disp) & mask
            if dest in xrefs:
                xrefs[dest].append(site)
            i = j + 6
            continue
        i = j + 1
    return xrefs


def _rel32_calls(image, begin, end):
    mask = image.addr_mask
    out = []
    for insn in disasm(image, begin, end):
        if insn.id == _x86.X86_INS_CALL and insn.operands and insn.operands[0].type == _x86.X86_OP_IMM:
            out.append(insn.operands[0].imm & mask)
    return out


def _reachable_entries(image, start, max_depth):
    seen = {start}
    layer = [start]
    for _ in range(max_depth):
        nxt = []
        for e in layer:
            b, end = image.span(e)
            for t in _rel32_calls(image, b, end):
                if t not in seen and image.in_text(t):
                    seen.add(t)
                    nxt.append(t)
        layer = nxt
        if not layer:
            break
    return seen


def _fn_has_bytes(image, entry, needle):
    b, e = image.span(entry)
    off = image.va_to_off(b)
    if off is None:
        return False
    return needle in image.data[off:off + (e - b)]


def _load_thunk_disp(image, va, this_idx):
    insns = disasm(image, va, va + 16)
    if len(insns) < 2:
        return None
    mov, ret = insns[0], insns[1]
    if mov.id != _x86.X86_INS_MOV or ret.id != _x86.X86_INS_RET or ret.size != 1:
        return None
    ops = mov.operands
    if len(ops) != 2 or ops[0].type != _x86.X86_OP_REG or ops[1].type != _x86.X86_OP_MEM:
        return None
    m = ops[1].mem
    if _reg_idx(mov, ops[0].reg) != 0 or m.index != 0 or _mem_base_idx(mov, m) != this_idx:
        return None
    return m.disp


def _trace_x64(image, begin, end, abi, follow_thunks=False, keep_volatile=False, max_insns=512):
    this_idx, _sret_idx, volatiles = _ABI_SPEC[abi]
    mask = image.addr_mask
    slots = {this_idx: []}
    addr_slots = {}   # reg -> chain + [inline_struct_offset] from `lea reg, [base + disp]`
    untagged = {}     # reg -> chain of ArenaStringPtr slot after `and reg, -4`
    branch_states = {}
    dead_end = False
    cmp_44d = []
    cmp_1 = []
    str_checks = []
    calls = []

    def _snapshot():
        return (
            {k: list(v) for k, v in slots.items()},
            {k: list(v) for k, v in addr_slots.items()},
            {k: list(v) for k, v in untagged.items()},
        )

    def _record_str(kind, chain):
        if chain and all(0 <= x <= 0x10000 for x in chain):
            item = (kind, tuple(chain))
            if item not in str_checks:
                str_checks.append(item)

    for n, insn in enumerate(disasm(image, begin, end)):
        if n >= max_insns:
            break
        saved = branch_states.pop(insn.address, None)
        if saved is not None:
            s_slots, s_addr, s_untag = saved
            if dead_end:
                slots, addr_slots, untagged = s_slots, s_addr, s_untag
            else:
                for k, v in s_slots.items():
                    slots.setdefault(k, v)
                for k, v in s_addr.items():
                    addr_slots.setdefault(k, v)
                for k, v in s_untag.items():
                    untagged.setdefault(k, v)
        dead_end = False

        iid = insn.id
        ops = insn.operands

        if iid == _x86.X86_INS_RET:
            dead_end = True
            continue
        if capstone.CS_GRP_JUMP in insn.groups:
            if ops and ops[0].type == _x86.X86_OP_IMM:
                target = ops[0].imm & mask
                if insn.address < target < end and target not in branch_states:
                    branch_states[target] = _snapshot()
            if iid == _x86.X86_INS_JMP:
                dead_end = True
            continue

        if iid == _x86.X86_INS_MOV and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == _x86.X86_OP_REG and src.type == _x86.X86_OP_REG:
                d, s = _reg_idx(insn, dst.reg), _reg_idx(insn, src.reg)
                if d is not None:
                    if s in slots:
                        slots[d] = list(slots[s])
                    else:
                        slots.pop(d, None)
                    if s in addr_slots:
                        addr_slots[d] = list(addr_slots[s])
                    else:
                        addr_slots.pop(d, None)
                    if s in untagged:
                        untagged[d] = list(untagged[s])
                    else:
                        untagged.pop(d, None)
            elif dst.type == _x86.X86_OP_REG and src.type == _x86.X86_OP_MEM:
                d, b = _reg_idx(insn, dst.reg), _mem_base_idx(insn, src.mem)
                if d is not None:
                    if b is not None and b in slots:
                        slots[d] = list(slots[b]) + [src.mem.disp]
                    else:
                        slots.pop(d, None)
                    addr_slots.pop(d, None)
                    untagged.pop(d, None)

        elif iid in (_x86.X86_INS_MOVSX, _x86.X86_INS_MOVZX) and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == _x86.X86_OP_REG and src.type == _x86.X86_OP_MEM and src.size == 1:
                b = _mem_base_idx(insn, src.mem)
                disp = src.mem.disp
                if b is not None:
                    if b in untagged and disp == 23:
                        _record_str("protobuf_arena_ptr", untagged[b])
                    elif b in addr_slots and disp == 23:
                        _record_str("inline_libcxx", addr_slots[b])
                    elif b in slots and disp >= 23 and (disp - 23) % 8 == 0:
                        _record_str("inline_libcxx", list(slots[b]) + [disp - 23])
                d = _reg_idx(insn, dst.reg)
                if d is not None:
                    slots.pop(d, None)
                    addr_slots.pop(d, None)
                    untagged.pop(d, None)

        elif iid == _x86.X86_INS_LEA and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == _x86.X86_OP_REG and src.type == _x86.X86_OP_MEM:
                d = _reg_idx(insn, dst.reg)
                m = src.mem
                if d is not None:
                    b = _mem_base_idx(insn, m)
                    untagged.pop(d, None)
                    if b is not None and b in slots:
                        if m.disp == 0:
                            slots[d] = list(slots[b])
                            addr_slots.pop(d, None)
                        elif m.disp > 0 and m.disp % 8 == 0:
                            addr_slots[d] = list(slots[b]) + [m.disp]
                            slots.pop(d, None)
                        else:
                            slots.pop(d, None)
                            addr_slots.pop(d, None)
                    else:
                        slots.pop(d, None)
                        addr_slots.pop(d, None)

        elif iid == _x86.X86_INS_ADD and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == _x86.X86_OP_REG and src.type == _x86.X86_OP_IMM:
                d = _reg_idx(insn, dst.reg)
                if d is not None and d in slots and src.imm > 0 and src.imm % 8 == 0:
                    addr_slots[d] = list(slots[d]) + [int(src.imm)]
                    slots.pop(d, None)
                    untagged.pop(d, None)

        elif iid == _x86.X86_INS_CMOVNE and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == _x86.X86_OP_REG and src.type == _x86.X86_OP_REG:
                d, s = _reg_idx(insn, dst.reg), _reg_idx(insn, src.reg)
                if d is not None and s is not None and s in slots:
                    slots[d] = list(slots[s])
                    addr_slots.pop(d, None)
                    untagged.pop(d, None)

        elif iid == _x86.X86_INS_AND and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if (dst.type == _x86.X86_OP_REG and src.type == _x86.X86_OP_IMM
                    and (src.imm & 0xFFFFFFFFFFFFFFFF) == 0xFFFFFFFFFFFFFFFC):
                d = _reg_idx(insn, dst.reg)
                if d is not None and d in slots and slots[d]:
                    untagged[d] = list(slots[d])
                    slots.pop(d, None)
                    addr_slots.pop(d, None)

        elif iid in (_x86.X86_INS_CMP, _x86.X86_INS_TEST) and len(ops) == 2 and ops[1].type == _x86.X86_OP_IMM:
            imm = ops[1].imm
            op0 = ops[0]
            if iid == _x86.X86_INS_CMP and imm == _SCENE_CONST:
                ch = None
                if op0.type == _x86.X86_OP_REG:
                    r = _reg_idx(insn, op0.reg)
                    if r is not None and slots.get(r):
                        ch = list(slots[r])
                elif op0.type == _x86.X86_OP_MEM:
                    b = _mem_base_idx(insn, op0.mem)
                    if b is not None and b in slots:
                        ch = list(slots[b]) + [op0.mem.disp]
                if ch and all(0 <= x <= 0x10000 for x in ch) and ch not in cmp_44d:
                    cmp_44d.append(ch)
            elif iid == _x86.X86_INS_CMP and imm == 1 and op0.size == 4:
                ch = None
                if op0.type == _x86.X86_OP_REG:
                    r = _reg_idx(insn, op0.reg)
                    if r is not None and slots.get(r):
                        ch = list(slots[r])
                elif op0.type == _x86.X86_OP_MEM:
                    b = _mem_base_idx(insn, op0.mem)
                    if b is not None and b in slots:
                        ch = list(slots[b]) + [op0.mem.disp]
                if ch and all(0 <= x <= 0x10000 for x in ch) and ch not in cmp_1:
                    cmp_1.append(ch)
            elif op0.type == _x86.X86_OP_MEM and op0.size == 1 and (
                (iid == _x86.X86_INS_CMP and imm == 0)
                or (iid == _x86.X86_INS_TEST and (imm & 0xFF) == 0x80)
            ):
                b = _mem_base_idx(insn, op0.mem)
                disp = op0.mem.disp
                if b is not None:
                    if b in untagged and disp == 23:
                        _record_str("protobuf_arena_ptr", untagged[b])
                    elif b in addr_slots and disp == 23:
                        _record_str("inline_libcxx", addr_slots[b])
                    elif b in slots and disp >= 23 and (disp - 23) % 8 == 0:
                        _record_str("inline_libcxx", list(slots[b]) + [disp - 23])

        elif iid == _x86.X86_INS_CALL and ops and ops[0].type == _x86.X86_OP_IMM:
            target = ops[0].imm & mask
            calls.append((target, list(slots[this_idx]) if this_idx in slots else None))
            if follow_thunks and this_idx in slots:
                td = _load_thunk_disp(image, target, this_idx)
                if td is not None:
                    slots[0] = list(slots[this_idx]) + [td]
                    continue
            if not keep_volatile:
                for v in volatiles:
                    slots.pop(v, None)
                    addr_slots.pop(v, None)
                    untagged.pop(v, None)

    return {
        "cmp_44d": cmp_44d,
        "cmp_1": cmp_1,
        "str_checks": str_checks,
        "calls": calls,
    }


def _find_onloadstart(image, xrefs, va_map):
    osr_vas = [v for v in va_map["index_cc"] if _ANCHOR_OSR_CC in image.cstring_at(v)]
    idx_vas = [v for v in va_map["index_cc"] if _ANCHOR_OSR_CC not in image.cstring_at(v)]
    osr_fns = {fn[0] for v in osr_vas for s in xrefs.get(v, []) if (fn := image.containing_fn(s))}

    for key in ("load_0", "load_1", "load_2", "load_3"):
        sites = [s for v in va_map[key] for s in xrefs.get(v, [])]
        counts = {}
        for s in sites:
            fn = image.containing_fn(s)
            if fn and fn[0] not in osr_fns:
                counts[fn] = counts.get(fn, 0) + 1
        if counts:
            best = max(counts, key=lambda fn: (counts[fn], -fn[0]))
            return best[0]

    idx_fns = {fn[0] for v in idx_vas for s in xrefs.get(v, []) if (fn := image.containing_fn(s))}
    nm_fns = {fn[0] for v in va_map["onload_name"] for s in xrefs.get(v, []) if (fn := image.containing_fn(s))}
    both = sorted((idx_fns & nm_fns) - osr_fns)
    if len(both) == 1:
        return both[0]
    raise RuntimeError("cannot identify AppletIndexContainer::OnLoadStart")


def _find_ws_start(image, onload, ws_cc_sites):
    ws_fns = {}
    for s in ws_cc_sites:
        fn = image.containing_fn(s)
        if fn:
            ws_fns.setdefault(fn[0], []).append(s)

    for depth in (1, 3):
        reach = _reachable_entries(image, onload, depth)
        hit = sorted(reach & set(ws_fns))
        if len(hit) == 1:
            return hit[0], ws_fns[hit[0]]
        if len(hit) > 1:
            tagged = [e for e in hit if _fn_has_bytes(image, e, _ASCII_9421)]
            if len(tagged) == 1:
                return tagged[0], ws_fns[tagged[0]]
            # Prefer direct callee at depth 1 if present
            direct = sorted(_reachable_entries(image, onload, 1) & set(hit))
            if len(direct) == 1:
                return direct[0], ws_fns[direct[0]]

    reach = _reachable_entries(image, onload, 3)
    hit = [e for e in sorted(reach) if e != onload and _fn_has_bytes(image, e, _ASCII_9421)]
    if len(hit) == 1:
        return hit[0], []
    return None, []


def _extract_ws_url(image, abi, ws_start, ws_sites, onload_trace, scene_chain):
    wb, we = image.span(ws_start)
    first_log = min(ws_sites) if ws_sites else min(we, wb + 0x200)
    scan_end = min(we, max(first_log + 0x30, wb + 0x120))
    tr = _trace_x64(image, wb, scan_end, abi, keep_volatile=True)

    # Filter out any deep chains (e.g. 4-hop debug_str check inside inline gate); keep 2-hop [owner_off, url_off].
    arena = [list(ch) for kind, ch in tr["str_checks"] if kind == "protobuf_arena_ptr" and len(ch) == 2]
    if len(arena) == 1:
        return {
            "WSStartOffset": hex(ws_start),
            "WebSocketURLChain": arena[0],
            "WebSocketURLKind": "protobuf_arena_ptr",
        }

    inline = [list(ch) for kind, ch in tr["str_checks"] if kind == "inline_libcxx" and len(ch) == 2]
    if len(inline) != 1:
        raise RuntimeError(
            f"cannot uniquely identify WebSocketURLChain in {hex(ws_start)}: "
            f"arena={arena}, inline={inline}"
        )
    _owner_off, url_off = inline[0]

    # Resolve owner_prefix relative to OnLoadStart's this pointer.
    owner_prefix = None
    if tr["cmp_44d"] and len(tr["cmp_44d"][0]) >= 2 and scene_chain:
        tail = tr["cmp_44d"][0][1:]
        if len(scene_chain) > len(tail) and scene_chain[-len(tail):] == tail:
            owner_prefix = scene_chain[:-len(tail)]
    if not owner_prefix:
        for target, arg_chain in onload_trace["calls"]:
            if target == ws_start and arg_chain and len(arg_chain) >= 2:
                owner_prefix = arg_chain[:-1]
                break
    if not owner_prefix:
        raise RuntimeError(f"cannot resolve owner pointer chain for DevtoolsWebSocketServer::Start ({hex(ws_start)})")
    return {"WebSocketURLChain": owner_prefix + [url_off]}


def _find_gate(image, abi, onload, xrefs, va_map):
    ws_sites = [s for v in va_map["devtools_cc"] for s in xrefs.get(v, [])]
    ws_start, ws_fn_sites = _find_ws_start(image, onload, ws_sites)

    has_9421 = False
    if ws_start is not None:
        wb, we = image.span(ws_start)
        sites_9421 = [s for v in va_map["ascii_9421"] for s in xrefs.get(v, []) if wb <= s < we]
        has_9421 = bool(sites_9421) or _fn_has_bytes(image, ws_start, _ASCII_9421)

    ob, oe = image.span(onload)
    onload_tr = _trace_x64(image, ob, oe, abi, max_insns=600)

    # Case 1 (Scheme II): Gate is inlined directly inside OnLoadStart.
    if len(onload_tr["cmp_44d"]) == 1:
        scene_chain = onload_tr["cmp_44d"][0]
        cfg_prefix = scene_chain[:-1]
        out = {
            "SceneGateOffset": hex(onload),
            "SceneChain": scene_chain,
        }
        modes = [c[-1] for c in onload_tr["cmp_1"] if c[:-1] == cfg_prefix and c[-1] != scene_chain[-1]]
        if len(modes) == 1:
            out["RemoteDebugModeOffset"] = modes[0]
        dbg_strs = [ch[-1] for kind, ch in onload_tr["str_checks"]
                    if kind == "inline_libcxx" and list(ch[:-1]) == cfg_prefix]
        if len(dbg_strs) == 1:
            out["DebugStringOffset"] = dbg_strs[0]

        if "RemoteDebugModeOffset" in out or (ws_start is not None and not has_9421):
            if ws_start is None:
                raise RuntimeError("extended remote-debug gate detected, but DevtoolsWebSocketServer::Start not found")
            out.update(_extract_ws_url(image, abi, ws_start, ws_fn_sites, onload_tr, scene_chain))
        return out

    # Case 2 (Scheme III): Gate is a standalone boolean predicate helper called by both OnLoadStart and WS::Start.
    if ws_start is not None and not has_9421:
        wb, we = image.span(ws_start)
        ws_callees = set(_rel32_calls(image, wb, min(we, wb + 0x100)))
        seen_helpers = set()
        pred_hits = []
        for target, _arg_chain in onload_tr["calls"]:
            if target == ws_start or target in seen_helpers or target not in ws_callees or not image.in_text(target):
                continue
            seen_helpers.add(target)
            hb, he = image.span_full(target)
            if he - hb > 0x200:
                continue
            htr = _trace_x64(image, hb, he, abi)
            if len(htr["cmp_44d"]) == 1:
                pred_hits.append((target, htr["cmp_44d"][0]))
        if len(pred_hits) == 1:
            helper_va, helper_chain = pred_hits[0]
            out = {
                "SceneGateOffset": hex(helper_va),
                "SceneChain": helper_chain,
                "GateMode": "retval",
            }
            out.update(_extract_ws_url(image, abi, ws_start, ws_fn_sites, onload_tr, None))
            return out

    # Case 3 (Scheme I / Legacy): Gate is in a callee of WS::Start or inside WS::Start itself.
    if ws_start is None:
        raise RuntimeError("no reconnect function: OnLoadStart does not reach devtools_web_socket_server.cc / '9421'")

    wb, we = image.span(ws_start)
    cands = []
    for t in set(_rel32_calls(image, wb, we)):
        if not image.in_text(t):
            continue
        tb, te = image.span(t)
        tr = _trace_x64(image, tb, te, abi, max_insns=256)
        if len(tr["cmp_44d"]) == 1:
            cands.append((te - tb, t, tr["cmp_44d"][0]))
    if cands:
        cands.sort(key=lambda x: (x[0], x[1]))
        best_sz = cands[0][0]
        top = [(t, ch) for sz, t, ch in cands if sz == best_sz]
        if len({tuple(ch) for _t, ch in top}) != 1:
            raise RuntimeError("scene gate ambiguous at reconnect callees")
        return {"SceneGateOffset": hex(top[0][0]), "SceneChain": top[0][1]}

    for follow in (True, False):
        tr = _trace_x64(image, wb, we, abi, follow_thunks=follow, max_insns=256)
        if len(tr["cmp_44d"]) == 1:
            return {"SceneGateOffset": hex(ws_start), "SceneChain": tr["cmp_44d"][0]}

    raise RuntimeError("no arg0-rooted cmp #1101 reachable from OnLoadStart / reconnect")


def _match_filter_fn(image, abi, fn_begin, fn_end):
    """Verify SendToClientFilter entry (`call JsonParse; ... cmp dword [reg+8], 6`) and return JsonParse callee."""
    insns = disasm(image, fn_begin, min(fn_end, fn_begin + 0x120))
    mask = image.addr_mask
    for idx, insn in enumerate(insns):
        if insn.id != _x86.X86_INS_CALL or not insn.operands or insn.operands[0].type != _x86.X86_OP_IMM:
            continue
        callee = insn.operands[0].imm & mask
        if not image.in_text(callee):
            continue
        for nxt in insns[idx + 1:idx + 12]:
            if nxt.id == _x86.X86_INS_CMP and len(nxt.operands) == 2:
                op0, op1 = nxt.operands
                if (op0.type == _x86.X86_OP_MEM and op0.mem.disp == 8
                        and op1.type == _x86.X86_OP_IMM and op1.imm == 6):
                    return callee
    return None


def _is_cast_to_json(image, abi, fn_begin, fn_end):
    """Verify CastToJson prologue zeroes 24-byte sret std::string (*sret_reg = 0)."""
    _this_idx, sret_idx, _vol = _ABI_SPEC[abi]
    insns = disasm(image, fn_begin, min(fn_end, fn_begin + 0x60))
    saved_sret = {sret_idx}
    for insn in insns[:16]:
        ops = insn.operands
        if insn.id == _x86.X86_INS_MOV and len(ops) == 2:
            if ops[0].type == _x86.X86_OP_REG and ops[1].type == _x86.X86_OP_REG:
                s, d = _reg_idx(insn, ops[1].reg), _reg_idx(insn, ops[0].reg)
                if s in saved_sret and d is not None:
                    saved_sret.add(d)
            elif (ops[0].type == _x86.X86_OP_MEM and ops[1].type == _x86.X86_OP_IMM
                  and ops[1].imm == 0 and _mem_base_idx(insn, ops[0].mem) in saved_sret
                  and ops[0].mem.disp in (0, 16)):
                return True
        elif insn.id in (_x86.X86_INS_MOVUPS, _x86.X86_INS_MOVAPS, _x86.X86_INS_MOVDQU) and len(ops) == 2:
            if ops[0].type == _x86.X86_OP_MEM and _mem_base_idx(insn, ops[0].mem) in saved_sret and ops[0].mem.disp == 0:
                return True
    return False


def _find_cdp_filter(image, abi, xrefs, va_map):
    filt_fns = {}
    for v in va_map["filter"]:
        for s in xrefs.get(v, []):
            fn = image.containing_fn(s)
            if fn:
                filt_fns.setdefault(fn[0], fn[1])

    matched = {}
    for fb, fe in sorted(filt_fns.items()):
        callee = _match_filter_fn(image, abi, fb, fe)
        if callee is not None:
            matched[fb] = (fe, callee)

    if not matched:
        raise RuntimeError("cannot identify SendToClientFilter (`call JsonParse; ... cmp [reg+8], 6`)")

    drop_fns = {fn[0] for v in va_map["drop_non_dict"] for s in xrefs.get(v, []) if (fn := image.containing_fn(s))}
    applet_fns = {fn[0] for v in va_map["filter_applet"] for s in xrefs.get(v, []) if (fn := image.containing_fn(s))}
    base_fns = {fn[0] for v in va_map["filter_base"] for s in xrefs.get(v, []) if (fn := image.containing_fn(s))}
    cast_fns = {fn[0] for v in va_map["cast_to_json"] for s in xrefs.get(v, []) if (fn := image.containing_fn(s))}

    hardened = bool(set(matched) & drop_fns)
    if not hardened:
        for fb, (fe, _callee) in matched.items():
            for insn in disasm(image, fb, min(fe, fb + 0x200)):
                if any(op.type == _x86.X86_OP_IMM and op.imm == _EMPTY_JSON_IMM16 for op in insn.operands):
                    hardened = True
                    break

    if not hardened:
        callees = {callee for _fe, callee in matched.values()}
        if len(callees) != 1:
            raise RuntimeError(f"cannot uniquely identify SendToClientFilter callee ({len(callees)} candidates)")
        return {"CDPFilterHookOffset": hex(next(iter(callees)))}

    ordered = sorted(matched, key=lambda f: (0 if f in applet_fns else 1, f))
    cand_cast = sorted((cast_fns & base_fns) - set(matched)) or sorted(cast_fns - set(matched)) or sorted(base_fns - set(matched))
    valid_cast = [f for f in cand_cast if _is_cast_to_json(image, abi, *image.span(f))]
    if len(valid_cast) != 1:
        raise RuntimeError(
            f"hardened SendToClientFilter detected, but CastToJson did not uniquely resolve ({[hex(x) for x in valid_cast]})"
        )

    out = {
        "CDPFilterHookOffset": hex(ordered[0]),
        "CastToJsonOffset": hex(valid_cast[0]),
    }
    if len(ordered) > 1:
        out["CDPFilterExtraOffsets"] = [hex(f) for f in ordered[1:]]
    return out


def extract_x64(image, abi):
    va_map = {
        "load_0": cstring_vas(image, _LOADSTART_ANCHORS[0]),
        "load_1": cstring_vas(image, _LOADSTART_ANCHORS[1]),
        "load_2": cstring_vas(image, _LOADSTART_ANCHORS[2]),
        "load_3": cstring_vas(image, _LOADSTART_ANCHORS[3]),
        "index_cc": cstring_vas(image, _ANCHOR_INDEX_CC, path_prefix=True),
        "onload_name": cstring_vas(image, _ANCHOR_LOADSTART_NAME),
        "filter": cstring_vas(image, _ANCHOR_FILTER),
        "drop_non_dict": cstring_vas(image, _ANCHOR_DROP_NON_DICT),
        "filter_applet": cstring_vas(image, _ANCHOR_FILTER_APPLET, path_prefix=True),
        "filter_base": cstring_vas(image, _ANCHOR_FILTER_BASE, path_prefix=True),
        "cast_to_json": cstring_vas(image, _ANCHOR_CAST_TO_JSON),
        "devtools_cc": cstring_vas(image, _ANCHOR_DEVTOOLS_CC, path_prefix=True),
        "ascii_9421": cstring_vas(image, _ASCII_9421),
    }
    all_targets = {v for vas in va_map.values() for v in vas}
    if not all_targets:
        raise RuntimeError("no anchor strings found in binary (OnLoadStart / SendToClientFilter)")

    xrefs = lea_xrefs(image, all_targets)
    onload = _find_onloadstart(image, xrefs, va_map)
    gate = _find_gate(image, abi, onload, xrefs, va_map)
    cdp = _find_cdp_filter(image, abi, xrefs, va_map)

    result = {"LoadStartHookOffset": hex(onload)}
    result.update(gate)
    result.update(cdp)
    return result
