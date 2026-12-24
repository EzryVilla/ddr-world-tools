#!/usr/bin/env python3
"""
mdx-patch-tool.py — Inspect, verify, enrich, and port Spice2x hex patch JSONs
for DDR WORLD (MDX) gamemdx.dll / arkmdxp4.dll builds.

Zero external dependencies (Python 3.10+ standard library only).

Usage:
  python mdx-patch-tool.py inspect <dll_or_dir>
  python mdx-patch-tool.py verify <patch.json> <target_dir>
  python mdx-patch-tool.py enrich <target_dir> <patch.json> [output.json] [--with-spice-offsets] [--with-timing-windows] [--extra-splits <file.json>]
  python mdx-patch-tool.py bake <target_dir> [--patch-json <patch.json>] [--extra-splits <file.json>]
  python mdx-patch-tool.py port <old_dir> <old.json> <new_dir> [output.json] [--version "YYYY-MM-DD (003)"]
  python mdx-patch-tool.py setup-service-menu <target_dir>
"""

from __future__ import annotations

import copy
import json
import re
import shutil
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# PE64 helpers
# ---------------------------------------------------------------------------

class PEImage:
    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        pe = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[pe:pe + 4] != b"PE\x00\x00":
            raise ValueError(f"{path} is not a valid PE binary")
        self.num_sections = struct.unpack_from("<H", self.data, pe + 6)[0]
        self.timestamp = struct.unpack_from("<I", self.data, pe + 8)[0]
        opt_size = struct.unpack_from("<H", self.data, pe + 20)[0]
        self.entry_point = struct.unpack_from("<I", self.data, pe + 40)[0]
        self.image_size = struct.unpack_from("<I", self.data, pe + 80)[0]

        self.sections: dict[str, dict[str, int]] = {}
        self.section_list: list[dict[str, Any]] = []
        sec_off = pe + 24 + opt_size
        for i in range(self.num_sections):
            s = sec_off + i * 40
            name = self.data[s:s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
            vsize, vaddr, rsize, rptr, _, _, _, _, chars = struct.unpack_from("<IIIIIIHHI", self.data, s + 8)
            info = {
                "name": name, "vsize": vsize, "vaddr": vaddr,
                "rsize": rsize, "rptr": rptr, "chars": chars,
            }
            self.sections[name] = info
            self.section_list.append(info)

        self._pdata_funcs: list[tuple[int, int]] | None = None
        self._reloc_rvas: set[int] | None = None
        self._direct_targets: set[int] | None = None

    @property
    def patch_filename(self) -> str:
        return f"MDX-{self.timestamp:08x}_{self.entry_point:x}.json"

    def raw_to_rva(self, raw: int) -> tuple[int | None, str | None]:
        for s in self.section_list:
            if s["rptr"] <= raw < s["rptr"] + s["rsize"]:
                return raw - s["rptr"] + s["vaddr"], s["name"]
        return None, None

    def rva_to_raw(self, rva: int) -> tuple[int | None, str | None]:
        for s in self.section_list:
            if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rsize"]):
                raw = rva - s["vaddr"] + s["rptr"]
                if raw < s["rptr"] + s["rsize"]:
                    return raw, s["name"]
        return None, None

    def scan_aob(self, pattern: str, section: str = ".text") -> list[int]:
        s = self.sections[section]
        start = s["rptr"]
        end = s["rptr"] + (s["vsize"] if section == ".text" else s["rsize"])
        rx = b"".join(
            b"." if tok in ("?", "??") else re.escape(bytes([int(tok, 16)]))
            for tok in pattern.split()
        )
        return [start + m.start() for m in re.finditer(rx, self.data[start:end], re.DOTALL)]

    def find_rdata_string_xrefs(self, text_bytes: bytes) -> tuple[int | None, list[int]]:
        rdata = self.sections[".rdata"]
        s_raw = self.data.find(text_bytes, rdata["rptr"], rdata["rptr"] + rdata["rsize"])
        if s_raw == -1:
            return None, []
        s_rva, _ = self.raw_to_rva(s_raw)
        assert s_rva is not None
        t = self.sections[".text"]
        t_rp, t_vs, t_va = t["rptr"], t["vsize"], t["vaddr"]
        b = self.data
        hits: list[int] = []
        for raw in range(t_rp, t_rp + t_vs - 7):
            if b[raw] in (0x48, 0x4C) and b[raw + 1] == 0x8D and (b[raw + 2] & 0xC7) == 0x05:
                if (raw - t_rp + t_va) + 7 + struct.unpack_from("<i", b, raw + 3)[0] == s_rva:
                    hits.append(raw)
        return s_raw, hits

    def pdata_funcs(self) -> list[tuple[int, int]]:
        if self._pdata_funcs is not None:
            return self._pdata_funcs
        funcs: list[tuple[int, int]] = []
        if ".pdata" in self.sections:
            p = self.sections[".pdata"]
            for off in range(p["rptr"], p["rptr"] + p["vsize"], 12):
                beg, end, _ = struct.unpack_from("<III", self.data, off)
                if beg == 0 and end == 0:
                    break
                funcs.append((beg, end))
            funcs.sort()
        self._pdata_funcs = funcs
        return funcs

    def reloc_rvas(self) -> set[int]:
        if self._reloc_rvas is not None:
            return self._reloc_rvas
        rvas: set[int] = set()
        if ".reloc" in self.sections:
            r = self.sections[".reloc"]
            pos = r["rptr"]
            end = r["rptr"] + r["vsize"]
            while pos < end:
                page_rva, blk_sz = struct.unpack_from("<II", self.data, pos)
                if blk_sz == 0:
                    break
                for off in range(pos + 8, pos + blk_sz, 2):
                    entry = struct.unpack_from("<H", self.data, off)[0]
                    if (entry >> 12) != 0:
                        rvas.add(page_rva + (entry & 0xFFF))
                pos += blk_sz
        self._reloc_rvas = rvas
        return rvas

    def direct_branch_targets(self) -> set[int]:
        if self._direct_targets is not None:
            return self._direct_targets
        targets: set[int] = set()
        t = self.sections[".text"]
        rp, vs, rs = t["rptr"], t["vsize"], t["rsize"]
        b = self.data
        for raw in range(rp, rp + vs - 5):
            if b[raw] in (0xE8, 0xE9):
                disp = struct.unpack_from("<i", b, raw + 1)[0]
                tgt = raw + 5 + disp
                if rp <= tgt < rp + rs:
                    targets.add(tgt)
        self._direct_targets = targets
        return targets

    def text_tail_zero_cave(self) -> tuple[int, int]:
        """Return (raw_start, length) of zero-padding at the end of .text."""
        t = self.sections[".text"]
        start = t["rptr"] + t["vsize"]
        end = t["rptr"] + t["rsize"]
        while start < end and self.data[start] != 0:
            start += 1
        if start < end and all(x == 0 for x in self.data[start:end]):
            return start, end - start
        return end, 0

    def rdata_tail_zero_cave(self) -> tuple[int, int]:
        """Return (raw_start, length) of zero-padding at the end of .rdata."""
        r = self.sections[".rdata"]
        start = r["rptr"] + r["vsize"]
        end = r["rptr"] + r["rsize"]
        while start < end and self.data[start] != 0:
            start += 1
        if start < end and all(x == 0 for x in self.data[start:end]):
            return start, end - start
        return end, 0

    def is_rdata_cave_safe(self, raw_start: int, length: int) -> bool:
        r = self.sections[".rdata"]
        if not (r["rptr"] <= raw_start and raw_start + length <= r["rptr"] + r["rsize"]):
            return False
        if not all(x == 0x00 for x in self.data[raw_start:raw_start + length]):
            return False
        rva_start = raw_start - r["rptr"] + r["vaddr"]
        rva_end = rva_start + length
        relocs = self.reloc_rvas()
        if any(rv in relocs for rv in range(rva_start, rva_end)):
            return False
        return True

    def is_cave_safe(self, raw_start: int, length: int, expected_byte: int) -> bool:
        t = self.sections[".text"]
        if not (t["rptr"] <= raw_start and raw_start + length <= t["rptr"] + t["rsize"]):
            return False
        if not all(x == expected_byte for x in self.data[raw_start:raw_start + length]):
            return False
        rva_start = raw_start - t["rptr"] + t["vaddr"]
        rva_end = rva_start + length
        relocs = self.reloc_rvas()
        if any(r in relocs for r in range(rva_start, rva_end)):
            return False
        targets = self.direct_branch_targets()
        if any(raw in targets for raw in range(raw_start, raw_start + length)):
            return False
        for beg, end in self.pdata_funcs():
            if beg < rva_end and end > rva_start:
                return False
        return True

    def pdata_cc_caves(self, min_len: int = 10) -> list[tuple[int, int]]:
        """Return [(raw_start, length), ...] of .pdata-strict inter-function all-0xCC gaps."""
        t = self.sections[".text"]
        t_va, t_vs, t_rp = t["vaddr"], t["vsize"], t["rptr"]
        funcs = self.pdata_funcs()
        relocs = self.reloc_rvas()
        targets = self.direct_branch_targets()
        gaps: list[tuple[int, int]] = []
        for i in range(len(funcs) - 1):
            end1 = funcs[i][1]
            beg2 = funcs[i + 1][0]
            gap = beg2 - end1
            if gap < min_len or end1 < t_va or beg2 > t_va + t_vs:
                continue
            raw1 = end1 - t_va + t_rp
            if not all(x == 0xCC for x in self.data[raw1:raw1 + gap]):
                continue
            if any(r in relocs for r in range(end1, beg2)):
                continue
            if any(raw in targets for raw in range(raw1, raw1 + gap)):
                continue
            gaps.append((raw1, gap))
        return gaps

    def rel32(self, src_raw: int, ins_len: int, dst_raw: int) -> bytes:
        src_rva, _ = self.raw_to_rva(src_raw)
        dst_rva, _ = self.raw_to_rva(dst_raw)
        assert src_rva is not None and dst_rva is not None
        return struct.pack("<i", dst_rva - (src_rva + ins_len))

    def rip_rel32(self, src_raw: int, ins_len: int, dst_rva: int) -> bytes:
        src_rva, _ = self.raw_to_rva(src_raw)
        assert src_rva is not None
        return struct.pack("<i", dst_rva - (src_rva + ins_len))


class CaveAllocator:
    """Manages non-overlapping cave allocations in .text tail zero-padding and .pdata CC gaps."""

    def __init__(self, pe: PEImage, existing_used: list[tuple[int, int]] | None = None):
        self.pe = pe
        tail_start, tail_len = pe.text_tail_zero_cave()
        self.tail_start = tail_start
        self.tail_end = tail_start + tail_len
        self.tail_cursor = (tail_start + 15) & ~15
        if self.tail_cursor > self.tail_end:
            self.tail_cursor = self.tail_start
        self.used: list[tuple[int, int]] = list(existing_used or [])
        for u0, u1 in self.used:
            if self.tail_start <= u0 < self.tail_end:
                self.tail_cursor = max(self.tail_cursor, u1)
        self._cc_gaps = pe.pdata_cc_caves(min_len=10)

    def tail_remaining(self, align: int = 16) -> int:
        cur = (self.tail_cursor + align - 1) & ~(align - 1)
        return max(0, self.tail_end - cur)

    def _overlaps_used(self, start: int, length: int) -> bool:
        end = start + length
        return any(u0 < end and u1 > start for u0, u1 in self.used)

    def alloc_tail_zero(self, length: int, align: int = 16) -> int | None:
        for a in (align, 4, 1):
            cur = (self.tail_cursor + a - 1) & ~(a - 1)
            while cur + length <= self.tail_end:
                if not self._overlaps_used(cur, length) and self.pe.is_cave_safe(cur, length, 0x00):
                    self.tail_cursor = max(self.tail_cursor, cur + length)
                    self.used.append((cur, cur + length))
                    return cur
                cur += a
        return None

    def alloc_cc(self, length: int, prefer_near: int | None = None, preferred_exact: int | None = None) -> int | None:
        if preferred_exact is not None:
            if not self._overlaps_used(preferred_exact, length) and self.pe.is_cave_safe(preferred_exact, length, 0xCC):
                self.used.append((preferred_exact, preferred_exact + length))
                return preferred_exact
        candidates = [(r, g) for r, g in self._cc_gaps if g >= length and not self._overlaps_used(r, length)]
        if not candidates:
            return None
        if prefer_near is not None:
            candidates.sort(key=lambda rg: abs(rg[0] - prefer_near))
        else:
            candidates.sort(key=lambda rg: (rg[1], rg[0]))
        chosen = candidates[0][0]
        self.used.append((chosen, chosen + length))
        return chosen


def resolve_dll(directory: Path, dll_name: str) -> Path | None:
    if directory.is_file() and directory.name.lower() == dll_name.lower():
        return directory
    for cand in (directory / dll_name, directory / "modules" / dll_name):
        if cand.is_file():
            return cand
    return None


def resolve_stock_dll(directory: Path, dll_name: str) -> Path | None:
    """Return `<dll>.orig.bak` if present (pristine unbaked reference), else `<dll>`."""
    live = resolve_dll(directory, dll_name)
    if not live:
        return None
    bak = live.with_name(live.name + ".orig.bak")
    return bak if bak.is_file() else live


def find_all(hay: bytes, needle: bytes) -> list[int]:
    res: list[int] = []
    pos = 0
    while True:
        idx = hay.find(needle, pos)
        if idx == -1:
            break
        res.append(idx)
        pos = idx + 1
    return res


def locate_site(
    old_pe: PEImage,
    new_pe: PEImage,
    old_off: int,
    patch_len: int,
    expected_delta: int | None = None,
) -> tuple[int | None, str]:
    """Locate the matching raw offset in new_pe for a patch site in old_pe."""
    _, sec_name = old_pe.raw_to_rva(old_off)
    assert sec_name is not None and sec_name in new_pe.sections
    nsec = new_pe.sections[sec_name]
    s_start, s_end = nsec["rptr"], nsec["rptr"] + nsec["rsize"]
    hay = new_pe.data[s_start:s_end]
    ob = old_pe.data

    def pick(cands: list[int]) -> int:
        if len(cands) == 1 or expected_delta is None:
            return cands[0]
        target = old_off + expected_delta
        return min(cands, key=lambda c: abs(c - target))

    windows = [
        (24, 24), (16, 16), (12, 12), (8, 8), (6, 6),
        (24, 0), (0, 24), (16, 0), (0, 16), (10, 0), (0, 10),
    ]
    for pre, post in windows:
        if old_off - pre < 0:
            continue
        ctx = ob[old_off - pre:old_off + patch_len + post]
        hits = [h + s_start + pre for h in find_all(hay, ctx)]
        if hits:
            if len(hits) == 1 or expected_delta is not None:
                return pick(hits), f"exact(-{pre},+{post},n={len(hits)})"
            break

    votes: dict[int, int] = {}
    for delta in range(-64, 65, 2):
        a0 = old_off + delta
        if a0 < 0 or a0 + 10 > len(ob):
            continue
        anchor = ob[a0:a0 + 10]
        if len(set(anchor)) < 3:
            continue
        hits = find_all(hay, anchor)
        if 1 <= len(hits) <= 8:
            for h in hits:
                cand = h + s_start - delta
                votes[cand] = votes.get(cand, 0) + 1
    if votes:
        max_v = max(votes.values())
        if max_v < 2:
            return None, "not_found"
        top = [c for c, v in votes.items() if v >= max(2, max_v - 2)]
        if expected_delta is not None:
            best = pick(top)
        else:
            best = max(votes.items(), key=lambda kv: kv[1])[0]
        return best, f"anchor(votes={votes[best]})"

    return None, "not_found"


# ---------------------------------------------------------------------------
# AOB-native builders for universal-modpack derived patches
# ---------------------------------------------------------------------------

def build_anytime_speedmod(pe: PEImage) -> dict[str, Any]:
    hits = pe.scan_aob("41 81 78 08 10 27 00 00 0F 8C", ".text")
    if len(hits) != 1:
        raise RuntimeError(f"Anytime Speedmod: expected 1 hit, found {len(hits)}")
    off = hits[0] + 4
    assert pe.data[off:off + 4] == bytes.fromhex("10270000")
    print(f"  [BUILD] Anytime Speedmod Adjustment: 0x{off:X} (10000ms -> INT_MAX)")
    return {
        "name": "Anytime Speedmod Adjustment",
        "description": "Removes the 10-second cutoff on changing speed mod with cabinet buttons during a song.",
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {
                "offset": off,
                "dllName": "gamemdx.dll",
                "dataDisabled": "10270000",
                "dataEnabled": "FFFFFF7F",
            }
        ],
    }


def build_skip_boot_intros(pe: PEImage) -> dict[str, Any]:
    _, xrefs = pe.find_rdata_string_xrefs(b"EntryFlow(%2d,%2d)\x00")
    if len(xrefs) != 1:
        raise RuntimeError(f"Skip Boot Intros: expected 1 EntryFlow xref, found {len(xrefs)}")
    ef = xrefs[0]
    idx_tbl = pe.data.find(b"\x8B\x8C\x82", ef, ef + 0x100)
    if idx_tbl == -1:
        raise RuntimeError("Skip Boot Intros: could not locate createNextSequence jump table")
    tbl_rva = struct.unpack_from("<I", pe.data, idx_tbl + 3)[0]
    tbl_raw, _ = pe.rva_to_raw(tbl_rva)
    assert tbl_raw is not None

    # Sanity-check case[8] references "logo_konami" so we know 0-indexed table numbering matches
    case8_rva = struct.unpack_from("<I", pe.data, tbl_raw + 8 * 4)[0]
    case8_raw, _ = pe.rva_to_raw(case8_rva)
    assert case8_raw is not None
    has_konami = False
    for o in range(case8_raw, case8_raw + 0x90):
        if pe.data[o] in (0x48, 0x4C) and pe.data[o + 1] == 0x8D and (pe.data[o + 2] & 0xC7) == 0x05:
            rva_o, _ = pe.raw_to_rva(o)
            assert rva_o is not None
            tgt_raw, _ = pe.rva_to_raw(rva_o + 7 + struct.unpack_from("<i", pe.data, o + 3)[0])
            if tgt_raw is not None and pe.data[tgt_raw:tgt_raw + 11] == b"logo_konami":
                has_konami = True
                break
    if not has_konami:
        raise RuntimeError("Skip Boot Intros: case[8] did not reference 'logo_konami' — aborting for safety")

    off_warn = tbl_raw + 7 * 4   # 0-indexed scene 7 = WARNING_SPLASH
    off_title = tbl_raw + 14 * 4  # 0-indexed scene 14 = TITLE_SCREEN
    dis = pe.data[off_warn:off_warn + 4].hex().upper()
    ena = pe.data[off_title:off_title + 4].hex().upper()
    print(f"  [BUILD] Skip Boot Intro Splashes: table[7] @0x{off_warn:X} ({dis} -> {ena} = TITLE_SCREEN)")
    return {
        "name": "Skip Boot Intro Splashes",
        "description": "Skips boot warning and KONAMI/BEMANI/e-amusement/RSA/license splash screens straight to the Title Screen.",
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {
                "offset": off_warn,
                "dllName": "gamemdx.dll",
                "dataDisabled": dis,
                "dataEnabled": ena,
            }
        ],
    }


def build_hide_timer_display(pe: PEImage) -> dict[str, Any]:
    pat_v2 = (
        "80 BD BC 00 00 00 00 0F 84 ?? ?? ?? ?? 8B 85 B0 00 00 00 "
        "48 8D 0D ?? ?? ?? ?? 48 8D 15 ?? ?? ?? ?? 3B 85 B4 00 00 00 "
        "48 0F 4F D1 41 B1 01 45 0F B6 C1 48 8B 8D A8 00 00 00 "
        "E8 ?? ?? ?? ?? 0F B6 95 BC 00 00 00"
    )
    pat_v1 = (
        "80 BD BC 00 00 00 00 0F 84 ?? ?? ?? ?? 8B 85 B0 00 00 00 "
        "48 8D 0D ?? ?? ?? ?? 48 8D 15 ?? ?? ?? ?? 3B 85 B4 00 00 00 "
        "48 0F 4F D1 41 B0 01 48 8B 8D A8 00 00 00 "
        "E8 ?? ?? ?? ?? 0F B6 95 BC 00 00 00"
    )
    hits_v2 = pe.scan_aob(pat_v2, ".text")
    hits_v1 = pe.scan_aob(pat_v1, ".text")
    if len(hits_v2) == 1:
        off = hits_v2[0] + 62
    elif len(hits_v1) == 1:
        off = hits_v1[0] + 58
    else:
        raise RuntimeError(f"Hide Timer Display: expected 1 hit (v2={len(hits_v2)}, v1={len(hits_v1)})")
    expected = bytes.fromhex("0FB695BC000000")
    assert pe.data[off:off + 7] == expected
    print(f"  [BUILD] Hide Timer Display: 0x{off:X} (MOVZX EDX,[RBP+0xBC] -> XOR EDX,EDX)")
    return {
        "name": "Hide Timer Display",
        "description": "Hides the selection countdown timer art and digits completely (pairs well with Timer Freeze).",
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {
                "offset": off,
                "dllName": "gamemdx.dll",
                "dataDisabled": "0FB695BC000000",
                "dataEnabled": "33D29090909090",
            }
        ],
    }


def build_hide_bottom_text(pe: PEImage) -> dict[str, Any]:
    rdata = pe.sections[".rdata"]
    r0, r1 = rdata["rptr"], rdata["rptr"] + rdata["rsize"]
    em = pe.data.find(b"EVENT MODE\x00", r0, r1)
    if em == -1:
        raise RuntimeError("Hide Bottom Status Text: 'EVENT MODE' not found in .rdata")
    sw = pe.data.find(b"SOFTWARE ID:", em, em + 512)
    if sw == -1:
        raise RuntimeError("Hide Bottom Status Text: 'SOFTWARE ID:' boundary not found")
    na = pe.data.rfind(b"NOT AVAILABLE\x00", em, sw)
    if na == -1:
        raise RuntimeError("Hide Bottom Status Text: 'NOT AVAILABLE' end marker not found")
    blk_end = na + len(b"NOT AVAILABLE\x00")
    blk = pe.data[em:blk_end]
    print(f"  [BUILD] Hide Bottom Status Text: 0x{em:X}..0x{blk_end:X} ({len(blk)} bytes -> 00)")
    return {
        "name": "Hide Bottom Status Text",
        "description": "Hides bottom-of-screen EVENT MODE / FREE PLAY / CREDIT / COIN / TOKEN / PASELI / ONLINE status text (keeps attract SOFTWARE/SYSTEM/HARDWARE ID lines intact).",
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {
                "offset": em,
                "dllName": "gamemdx.dll",
                "dataDisabled": blk.hex().upper(),
                "dataEnabled": "00" * len(blk),
            }
        ],
    }


def build_increase_song_limit(pe: PEImage) -> dict[str, Any]:
    """Lifts all 5 fixed song-library limits (XML arenas, property node cap, record pool, arc chunk, texture table)."""
    patches: list[dict[str, Any]] = []

    def add_u32(off: int, stock: int, expanded: int, label: str) -> None:
        got = struct.unpack_from("<I", pe.data, off)[0]
        if got != stock:
            raise RuntimeError(f"Increase Song Limit ({label} @0x{off:X}): got 0x{got:X}, expected 0x{stock:X}")
        patches.append({
            "offset": off,
            "dllName": "gamemdx.dll",
            "dataDisabled": struct.pack("<I", stock).hex().upper(),
            "dataEnabled": struct.pack("<I", expanded).hex().upper(),
        })

    # 1. All 3 XML property arenas (license, musicdb, coursedb): 1 MiB -> 64 MiB
    alloc_hits = pe.scan_aob("45 33 C0 BA 00 00 10 00 E8", ".text")
    read_hits = pe.scan_aob("C7 44 24 20 00 00 10 00", ".text")
    if len(alloc_hits) != 3 or len(read_hits) != 3:
        raise RuntimeError(f"Increase Song Limit: expected 3 alloc & 3 read hits, got {len(alloc_hits)} & {len(read_hits)}")
    for i, h in enumerate(alloc_hits):
        add_u32(h + 4, 0x0010_0000, 0x0400_0000, f"arena_alloc_{i}")
    for i, h in enumerate(read_hits):
        add_u32(h + 4, 0x0010_0000, 0x0400_0000, f"arena_read_{i}")
        # 2. AVS property_mem_read mode (MOV R8D, 0x11 -> 0x1011 = PROPERTY_MODE_EXTEND, lifts 65,535-node cap)
        win = pe.data[h - 32:h]
        m = win.find(b"\x41\xB8\x11\x00\x00\x00")
        if m == -1 or win.find(b"\x41\xB8\x11\x00\x00\x00", m + 1) != -1:
            raise RuntimeError(f"Increase Song Limit: unique MOV R8D,0x11 not found before read_{i} @0x{h:X}")
        add_u32(h - 32 + m + 2, 0x0000_0011, 0x0000_1011, f"property_mode_{i}")

    # 3. Step-data record pool: 4,096 -> 131,072
    rec_hits = pe.scan_aob("C7 45 38 7E 00 00 00 C7 45 3C FF FF FF FF C7 45 30 00 10 00 00", ".text")
    if len(rec_hits) != 1:
        raise RuntimeError(f"Increase Song Limit: expected 1 record_pool hit, got {len(rec_hits)}")
    add_u32(rec_hits[0] + 17, 0x0000_1000, 0x0002_0000, "record_pool")

    # 4. Arc loader chunk (512 KiB -> 4 MiB) and 4-slot pool (2 MiB -> 16 MiB)
    arc_hits = pe.scan_aob(
        "C7 05 ?? ?? ?? ?? 00 00 08 00 C7 05 ?? ?? ?? ?? 04 00 00 00 BA 00 00 20 00 41 B8 20 00 00 00",
        ".text",
    )
    if len(arc_hits) != 1:
        raise RuntimeError(f"Increase Song Limit: expected 1 arc_chunk hit, got {len(arc_hits)}")
    add_u32(arc_hits[0] + 6, 0x0008_0000, 0x0040_0000, "arc_chunk")
    add_u32(arc_hits[0] + 21, 0x0020_0000, 0x0100_0000, "arc_pool")

    # 5. GS texture table: 4,096 -> 32,768
    tex_hits = pe.scan_aob(
        "C7 45 ?? 00 08 00 00 C7 45 ?? 00 01 00 00 C7 45 ?? 00 01 00 00 C7 45 ?? 00 10 00 00 C7 45 ?? 40 00 00 00",
        ".text",
    )
    if len(tex_hits) != 1:
        raise RuntimeError(f"Increase Song Limit: expected 1 texture_slots hit, got {len(tex_hits)}")
    add_u32(tex_hits[0] + 24, 0x0000_1000, 0x0000_8000, "texture_slots")

    print(
        f"  [BUILD] Increase Song Limit (Full 5-Cap Expansion): {len(patches)} imm32 sites "
        f"(arenas 1->64MiB, prop_mode 0x11->0x1011, records 4k->128k, arc 512K->4M, textures 4k->32k)"
    )
    return {
        "name": "Increase Song Limit",
        "description": "Lifts all 5 fixed song limits: all 3 XML arenas (1->64 MiB), 65,535-node property cap (PROPERTY_MODE_EXTEND), step-data record pool (4,096->131,072), arc chunk (512 KiB->4 MiB), and GS texture table (4,096->32,768).",
        "gameCode": "MDX",
        "type": "memory",
        "patches": patches,
    }


# Complete Split SSQ suffix table: (basename, (d0, d1, d2, d3, d4))
# 0 = unsplit (<base>.ssq), 1..5 = split (<base>_<N>.ssq).
# Preserves all stock DDR WORLD split mappings (20250805..20260721+) and adds
# all 12 DDR GRAND FREE (gf) split-SSQ songs as Pattern A (1..5).
SPLIT_SSQ_TABLE_ENTRIES: list[tuple[str, tuple[int, int, int, int, int]]] = [
    # Stock Pattern A (fully split)
    ("acef",  (1, 2, 3, 4, 5)),
    # Stock Pattern B (Challenge only -> _5)
    ("chao2", (0, 0, 0, 0, 5)),
    ("kanb",  (0, 0, 0, 0, 5)),
    ("leda",  (0, 0, 0, 0, 5)),
    ("file",  (0, 0, 0, 0, 5)),
    ("shuk",  (0, 0, 0, 0, 5)),
    ("lien",  (0, 0, 0, 0, 5)),
    ("konr",  (0, 0, 0, 0, 5)),
    # Stock Pattern C (Expert+ split -> _4 / _5)
    ("rabb",  (0, 0, 0, 4, 5)),
    # Stock Pattern D (Difficult/Expert -> _3, Challenge -> _5)
    ("stvi",  (0, 0, 3, 3, 5)),
    ("dopa2", (0, 0, 3, 3, 5)),
    # Stock Pattern E (Difficult/Expert/Challenge -> _3)
    ("sabm",  (0, 0, 3, 3, 3)),
    ("mons",  (0, 0, 3, 3, 3)),
    ("flor",  (0, 0, 3, 3, 3)),
    ("mega",  (0, 0, 3, 3, 3)),
    ("yush",  (0, 0, 3, 3, 3)),
    ("sipp",  (1, 2, 3, 4, 5)),  # GF upgraded Challenge chart in _1.._5.ssq
    ("zend",  (1, 2, 3, 4, 5)),  # GF upgraded Challenge chart in _1.._5.ssq
    ("eoth",  (0, 0, 3, 3, 3)),
    ("buco",  (0, 0, 3, 3, 3)),
    ("mero",  (0, 0, 3, 3, 3)),
    ("kjnf2", (0, 0, 3, 3, 3)),
    ("houu2", (0, 0, 3, 3, 3)),
    ("scre",  (0, 0, 3, 3, 3)),
    ("suma",  (0, 0, 3, 3, 3)),
    ("gogg",  (0, 0, 3, 3, 3)),
    ("fizz",  (0, 0, 3, 3, 3)),
    ("casr",  (0, 0, 3, 3, 3)),
    ("hkhk",  (0, 0, 3, 3, 3)),
    ("danz",  (0, 0, 3, 3, 3)),
    # Existing WORLD song that gained split Challenge chart (_5.ssq) in GF
    ("dflo",  (0, 0, 0, 0, 5)),
    # DDR GRAND FREE (gf) split-SSQ songs (Pattern A: _1.._5.ssq)
    ("meik",  (1, 2, 3, 4, 5)),
    ("dami",  (1, 2, 3, 4, 5)),
    ("smin",  (1, 2, 3, 4, 5)),
    ("mlwt",  (1, 2, 3, 4, 5)),
    ("yuwo",  (1, 2, 3, 4, 5)),
    ("gien",  (1, 2, 3, 4, 5)),
    ("eaps",  (1, 2, 3, 4, 5)),
    ("foot",  (1, 2, 3, 4, 5)),
    ("nobl",  (1, 2, 3, 4, 5)),
    ("stvi2", (1, 2, 3, 4, 5)),
    ("dede",  (1, 2, 3, 4, 5)),
    ("list",  (1, 2, 3, 4, 5)),
]


def parse_split_ssq_table_from_blob(blob: bytes) -> dict[str, tuple[int, int, int, int, int]]:
    """Decode the active (basename -> (d0..d4)) inline table from assembled build_ssq_path body bytes."""
    pos = blob.find(b"\x4C\x8D\x1D")
    if pos == -1 or pos + 7 > len(blob):
        return {}
    disp = struct.unpack_from("<i", blob, pos + 3)[0]
    tbl_off = pos + 7 + disp
    out: dict[str, tuple[int, int, int, int, int]] = {}
    while 0 <= tbl_off < len(blob) and blob[tbl_off] != 0:
        if tbl_off + 12 > len(blob):
            break
        raw_code = blob[tbl_off:tbl_off + 7].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        diffs = tuple(0 if b == 0 else (b - 0x30) for b in blob[tbl_off + 7:tbl_off + 12])
        if raw_code and len(diffs) == 5:
            out[raw_code] = diffs  # type: ignore[assignment]
        tbl_off += 12
    return out


def parse_split_ssq_table_from_entry(entry: dict[str, Any]) -> dict[str, tuple[int, int, int, int, int]]:
    """Decode the active (basename -> (d0..d4)) table from a Split SSQ Table JSON entry."""
    patches = entry.get("patches") or []
    if not patches:
        return {}
    return parse_split_ssq_table_from_blob(bytes.fromhex(patches[0]["dataEnabled"]))


def parse_split_ssq_table_from_dll(pe: PEImage) -> tuple[bool, dict[str, tuple[int, int, int, int, int]]]:
    """
    Detect whether `Split SSQ Table (GF + Stock)` is baked directly into `pe` (gamemdx.dll).
    Returns (is_baked, decoded_table_dict).
    """
    # Signature: stock 10B prologue + mov r10,rcx + cmp r8d,5 + jae rel8 + lea r11,[rip+disp32]
    sig = "48 89 74 24 08 57 48 83 EC 30 4C 8B D1 41 83 F8 05 73 ?? 4C 8D 1D"
    hits = pe.scan_aob(sig, ".text")
    if len(hits) != 1:
        return False, {}
    fn_raw = hits[0]
    fn_rva, _ = pe.raw_to_rva(fn_raw)
    if fn_rva is None:
        return False, {}
    pdata_match = [rf for rf in pe.pdata_funcs() if rf[0] == fn_rva]
    if len(pdata_match) != 1:
        return False, {}
    fn_end_raw, _ = pe.rva_to_raw(pdata_match[0][1])
    if fn_end_raw is None:
        return False, {}
    body = pe.data[fn_raw + 10:fn_end_raw]
    tbl = parse_split_ssq_table_from_blob(body)
    return (len(tbl) > 0), tbl


BAKED_PATCH_NAMES: set[str] = {
    "Increase Song Limit",
    "Split SSQ Table (GF + Stock)",
    "Service Menu Offset Adjustments",
    "Service Menu BPL Loop & Skip Song",
    '"NOW LOADING" Screen Optimization',
    '"Real Speed" Calculations Fix',
    "Anytime Speedmod Adjustment",
    "0.05x Speed Toggle Increments",
    "Enable BPL Battle Mode P4IO JFA White Cab",
}


def build_real_speed_fix(pe: PEImage) -> dict[str, Any]:
    """Fixes Real Speed calculation by reading [rbx+0x88] instead of [rbx+0x90] (1 byte)."""
    aob = "F2 44 0F 2C DE 44 89 5B 14 F2 0F 10 8B 90 00 00 00 66 0F 2F 0D ?? ?? ?? ?? F2 0F 11 4C"
    hits = pe.scan_aob(aob, ".text")
    if len(hits) != 1:
        raise RuntimeError(f"Real Speed Fix: expected 1 hit, found {len(hits)}")
    off = hits[0] + 13
    assert pe.data[off] == 0x90
    print(f'  [BUILD] "Real Speed" Calculations Fix: 0x{off:X} (90 -> 88)')
    return {
        "name": '"Real Speed" Calculations Fix',
        "description": "Fixes Real Speed calculation offset ([rbx+0x90] -> [rbx+0x88]).",
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {"offset": off, "dllName": "gamemdx.dll", "dataDisabled": "90", "dataEnabled": "88"}
        ],
    }


def build_now_loading_opt(pe: PEImage, alloc: CaveAllocator) -> dict[str, Any]:
    """Standalone cross-version AOB builder for `"NOW LOADING" Screen Optimization`."""
    # 1. Locate #0: `48 8D 05 <rel32>` right after `03 F1 48 63 CE 89 BC 88 B4 01 00 00`
    aob0 = "03 F1 48 63 CE 89 BC 88 B4 01 00 00 48 8D 05 ?? ?? ?? ?? 48 89 45 D0 48 8B 4D A8"
    hits0 = pe.scan_aob(aob0, ".text")
    if len(hits0) != 1:
        raise RuntimeError(f"NOW LOADING: expected 1 #0 hit, found {len(hits0)}")
    p0_off = hits0[0] + 12
    p0_bytes = pe.data[p0_off:p0_off + 7]
    p0_rva, _ = pe.raw_to_rva(p0_off)
    assert p0_rva is not None
    lea_target_rva = p0_rva + 7 + struct.unpack_from("<i", p0_bytes, 3)[0]

    # 2. Find enclosing function bounds via .pdata -> fn_raw & tail `C3 CC CC CC CC` (#1)
    pdatas = [rf for rf in pe.pdata_funcs() if rf[0] <= p0_rva < rf[1]]
    if len(pdatas) != 1:
        raise RuntimeError(f"NOW LOADING: expected 1 enclosing .pdata function for 0x{p0_rva:X}")
    fn_raw, _ = pe.rva_to_raw(pdatas[0][0])
    fn_end_raw, _ = pe.rva_to_raw(pdatas[0][1])
    assert fn_raw is not None and fn_end_raw is not None
    p1_off = fn_end_raw - 1
    if pe.data[p1_off:p1_off + 5] != bytes.fromhex("C3CCCCCCCC"):
        raise RuntimeError(f"NOW LOADING: expected C3CCCCCCCC at 0x{p1_off:X}, got {pe.data[p1_off:p1_off + 5].hex().upper()}")

    # 3. Resolve global song-table pointer RVA inside [fn_raw, p1_off)
    fn_slice = pe.data[fn_raw:p1_off]
    rx_glob = re.compile(
        b"\x48\xC1\xE2\x06\x48\x8B\x3D(....)\x48\x8B\x47\x08\x8B\x4C\x10\x20\x85\xC9\x74",
        re.DOTALL,
    )
    gm = list(rx_glob.finditer(fn_slice))
    if len(gm) != 1:
        raise RuntimeError(f"NOW LOADING: expected 1 global xref in function, found {len(gm)}")
    g_raw = fn_raw + gm[0].start() + 4
    g_rva, _ = pe.raw_to_rva(g_raw)
    assert g_rva is not None
    global_rva = g_rva + 7 + struct.unpack_from("<i", pe.data, g_raw + 3)[0]

    # 4. Allocate 64B cave #2 and 80B cave #3 in .text tail zero-padding
    c2_tpl = bytearray.fromhex(
        "978B4DA83B4DB0742F803900790583C160EBF68B51088B4DB083E96080390078"
        "F88B410829D099B9E8030000F7F9FFC03B47147E03894714488D0500000000C3"
    )
    c3_tpl = bytearray.fromhex(
        "56574889D98B4158488D3440488BB988000000488D04B7483B8190000000732D"
        "48633848C1E706488B0500000000488B40088B4438203C08740C84C074083C06"
        "770B3C0572075F5EE9000000005F5EC3"
    )
    c2_off = alloc.alloc_tail_zero(len(c2_tpl), align=16)
    c3_off = alloc.alloc_tail_zero(len(c3_tpl), align=16)
    if c2_off is None or c3_off is None:
        raise RuntimeError("NOW LOADING: insufficient .text tail zero-padding for caves #2/#3")

    idx_c2_lea = c2_tpl.rindex(b"\x48\x8D\x05")
    idx_c3_mov = c3_tpl.index(b"\x48\x8B\x05")
    idx_c3_jmp = c3_tpl.rindex(b"\xE9")

    c2_tpl[idx_c2_lea + 3:idx_c2_lea + 7] = pe.rip_rel32(c2_off + idx_c2_lea, 7, lea_target_rva)
    c3_tpl[idx_c3_mov + 3:idx_c3_mov + 7] = pe.rip_rel32(c3_off + idx_c3_mov, 7, global_rva)
    c3_tpl[idx_c3_jmp + 1:idx_c3_jmp + 5] = pe.rel32(c3_off + idx_c3_jmp, 5, fn_raw)

    p0_ena = b"\xE8" + pe.rel32(p0_off, 5, c2_off) + b"\x66\x90"
    p1_ena = b"\xE9" + pe.rel32(p1_off, 5, c3_off)

    print(
        f'  [BUILD] "NOW LOADING" Screen Optimization: #0=0x{p0_off:X}, #1=0x{p1_off:X}, '
        f"fn=0x{fn_raw:X}, glob=0x{global_rva:X}, caves=0x{c2_off:X}/0x{c3_off:X}"
    )
    return {
        "name": '"NOW LOADING" Screen Optimization',
        "description": "Dramatically speeds up the NOW LOADING screen by optimizing song-table scanning.",
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {"offset": p0_off, "dllName": "gamemdx.dll", "dataDisabled": p0_bytes.hex().upper(), "dataEnabled": p0_ena.hex().upper()},
            {"offset": p1_off, "dllName": "gamemdx.dll", "dataDisabled": "C3CCCCCCCC", "dataEnabled": p1_ena.hex().upper()},
            {"offset": c2_off, "dllName": "gamemdx.dll", "dataDisabled": "00" * len(c2_tpl), "dataEnabled": bytes(c2_tpl).hex().upper()},
            {"offset": c3_off, "dllName": "gamemdx.dll", "dataDisabled": "00" * len(c3_tpl), "dataEnabled": bytes(c3_tpl).hex().upper()},
        ],
    }


def build_bpl_battle_mode(game_pe: PEImage, ark_pe: PEImage | None) -> dict[str, Any]:
    """Standalone cross-version AOB builder for `Enable BPL Battle Mode P4IO JFA White Cab` (gamemdx + arkmdxp4)."""
    patches: list[dict[str, Any]] = []

    def add_nop(pe: PEImage, dll: str, aob: str, delta: int, nlen: int, expect_count: int, label: str) -> None:
        hits = pe.scan_aob(aob, ".text")
        if len(hits) != expect_count:
            raise RuntimeError(f"BPL Battle Mode ({label}): expected {expect_count} hit(s), found {len(hits)}")
        for h in hits:
            off = h + delta
            dis = pe.data[off:off + nlen].hex().upper()
            patches.append({
                "offset": off,
                "dllName": dll,
                "dataDisabled": dis,
                "dataEnabled": "90" * nlen,
            })

    add_nop(game_pe, "gamemdx.dll", "83 F8 07 74 0A E8 ?? ?? ?? ?? 83 F8 08 75 07 B8 01 00 00 00 EB 03 41 8B C7 88 47", 13, 2, 2, "game_#0_#1")
    add_nop(game_pe, "gamemdx.dll", "83 F8 07 74 0A E8 ?? ?? ?? ?? 83 F8 08 75 05 BB 01 00 00 00 0F B6 CB", 13, 2, 1, "game_#2")
    add_nop(game_pe, "gamemdx.dll", "83 F8 07 74 0E E8 ?? ?? ?? ?? 83 F8 08 0F 85 ?? ?? 00 00 8B 4D B8 E8", 13, 6, 1, "game_#3")
    add_nop(game_pe, "gamemdx.dll", "E8 ?? ?? ?? ?? 83 C0 FA 83 F8 02 0F 87 ?? ?? 00 00 44 8D 43 20 48 8D 54 24 40 33 C9", 11, 6, 1, "game_#4")

    if ark_pe is None:
        raise RuntimeError("BPL Battle Mode: arkmdxp4.dll not found")
    add_nop(ark_pe, "arkmdxp4.dll", "BD 08 00 00 00 80 3D ?? ?? ?? 00 04 0F 85 ?? ?? 00 00 44 89 74 24 30 44 89 74 24 40", 12, 6, 1, "ark_#5")
    add_nop(ark_pe, "arkmdxp4.dll", "80 3D ?? ?? ?? 00 04 4C 89 A4 24 A0 02 00 00 0F 85 ?? ?? 00 00 4C 8D 05 ?? ?? ?? 00 48 8B D0 33 C9", 15, 6, 1, "ark_#6")

    print(f"  [BUILD] Enable BPL Battle Mode P4IO JFA White Cab: 5 sites in gamemdx.dll + 2 sites in arkmdxp4.dll")
    return {
        "name": "Enable BPL Battle Mode P4IO JFA White Cab",
        "description": "Enables BPL Battle Mode on P4IO / JFA White Cab hardware.",
        "gameCode": "MDX",
        "type": "memory",
        "patches": patches,
    }


def build_all_baked_entries(
    stock_game_pe: PEImage,
    stock_ark_pe: PEImage | None,
    existing_json_used: list[tuple[int, int]],
    merged_splits: dict[str, tuple[int, int, int, int, int]] | None,
) -> list[dict[str, Any]]:
    """Build all 8 always-on baked patches cleanly against pristine stock DLLs."""
    alloc = CaveAllocator(stock_game_pe, existing_used=existing_json_used)
    now_loading = build_now_loading_opt(stock_game_pe, alloc)
    real_speed = build_real_speed_fix(stock_game_pe)
    anytime_speed = build_anytime_speedmod(stock_game_pe)
    speed_005 = build_speed_toggle_005(stock_game_pe)
    song_limit = build_increase_song_limit(stock_game_pe)
    split_ssq = build_split_ssq_table(stock_game_pe, extra_splits=merged_splits or None)
    used_with_baked = list(existing_json_used)
    for e in (now_loading, real_speed, anytime_speed, speed_005, song_limit, split_ssq):
        for p in e["patches"]:
            if p["dllName"] == "gamemdx.dll":
                used_with_baked.append((p["offset"], p["offset"] + len(bytes.fromhex(p["dataDisabled"]))))
    service_offsets = build_service_menu_offsets(stock_game_pe, used_with_baked)
    bpl_battle = build_bpl_battle_mode(stock_game_pe, stock_ark_pe)
    return [
        now_loading,
        real_speed,
        anytime_speed,
        speed_005,
        song_limit,
        split_ssq,
        service_offsets,
        bpl_battle,
    ]


def cmd_bake(
    target_dir: Path,
    patch_json: Path | None = None,
    extra_splits: dict[str, tuple[int, int, int, int, int]] | None = None,
) -> int:
    """
    Permanently bake all 8 always-on patches directly into modules/gamemdx.dll
    and modules/arkmdxp4.dll (always building from pristine *.orig.bak backups):
      1. Increase Song Limit (13 sites)
      2. Split SSQ Table (GF + Stock) (dynamic table)
      3. Service Menu Offset Adjustments
      4. "NOW LOADING" Screen Optimization
      5. "Real Speed" Calculations Fix
      6. Anytime Speedmod Adjustment
      7. 0.05x Speed Toggle Increments
      8. Enable BPL Battle Mode P4IO JFA White Cab (gamemdx.dll + arkmdxp4.dll)
    Verifies live x64 execution, removes all 8 baked entries from the Spice2x
    patch JSON (so Spice2x never shows broken toggles), and runs verify.
    """
    live_game = resolve_dll(target_dir, "gamemdx.dll")
    if not live_game:
        print(f"Error: gamemdx.dll not found in {target_dir}", file=sys.stderr)
        return 1
    live_ark = resolve_dll(target_dir, "arkmdxp4.dll")
    if not live_ark:
        print(f"Error: arkmdxp4.dll not found in {target_dir} (required for BPL Battle Mode)", file=sys.stderr)
        return 1

    bak_game = live_game.with_name(live_game.name + ".orig.bak")
    if not bak_game.exists():
        shutil.copy2(live_game, bak_game)
        print(f"  [BACKUP] Created pristine stock backup: {bak_game}")
    bak_ark = live_ark.with_name(live_ark.name + ".orig.bak")
    if not bak_ark.exists():
        shutil.copy2(live_ark, bak_ark)
        print(f"  [BACKUP] Created pristine stock backup: {bak_ark}")

    stock_game_pe = PEImage(bak_game)
    stock_ark_pe = PEImage(bak_ark)
    live_game_pe = PEImage(live_game)

    if patch_json is None:
        for cand in (target_dir / "patches" / stock_game_pe.patch_filename, target_dir / stock_game_pe.patch_filename):
            if cand.is_file():
                patch_json = cand
                break

    existing_json_entries: list[dict[str, Any]] = []
    if patch_json and patch_json.is_file():
        existing_json_entries = json.loads(patch_json.read_text(encoding="utf-8"))

    # Preserve all existing dynamic split entries from live DLL and/or patch JSON
    merged_splits: dict[str, tuple[int, int, int, int, int]] = {}
    is_baked, dll_splits = parse_split_ssq_table_from_dll(live_game_pe)
    if is_baked:
        merged_splits.update(dll_splits)
    for e in existing_json_entries:
        if e.get("name") == "Split SSQ Table (GF + Stock)":
            merged_splits.update(parse_split_ssq_table_from_entry(e))
    if extra_splits:
        merged_splits.update(extra_splits)

    # Reserve non-baked JSON patch byte ranges so baked caves never overlap remaining JSON patches
    existing_json_used = collect_existing_game_ranges(existing_json_entries, BAKED_PATCH_NAMES)

    print(f"=== Baking {len(BAKED_PATCH_NAMES)} always-on patches into {live_game.name} & {live_ark.name} ===")
    baked_entries = build_all_baked_entries(stock_game_pe, stock_ark_pe, existing_json_used, merged_splits)

    # Apply onto fresh copies of stock DLL bytes with overlap & stock-byte assertions
    buffers = {
        "gamemdx.dll": bytearray(stock_game_pe.data),
        "arkmdxp4.dll": bytearray(stock_ark_pe.data),
    }
    written_ranges: dict[str, list[tuple[int, int, str]]] = {"gamemdx.dll": [], "arkmdxp4.dll": []}
    for entry in baked_entries:
        for idx, p in enumerate(entry["patches"]):
            dname = p["dllName"]
            off = p["offset"]
            dis = bytes.fromhex(p["dataDisabled"])
            ena = bytes.fromhex(p["dataEnabled"])
            if len(dis) != len(ena):
                raise RuntimeError(f"Bake {entry['name']} #{idx}: length mismatch at 0x{off:X}")
            buf = buffers[dname]
            if bytes(buf[off:off + len(dis)]) != dis:
                raise RuntimeError(f"Bake {entry['name']} #{idx} ({dname}): stock byte mismatch at 0x{off:X}")
            for s, e_end, prev_lbl in written_ranges[dname]:
                if s < off + len(ena) and e_end > off:
                    raise RuntimeError(f"Bake overlap in {dname}: {entry['name']} #{idx} vs {prev_lbl}")
            buf[off:off + len(ena)] = ena
            written_ranges[dname].append((off, off + len(ena), f"{entry['name']} #{idx}"))

    # Atomic writes
    bpl_sec_va, bpl_sec_raw = ensure_bpl_exec_section(buffers["gamemdx.dll"])
    bpl_entry, bpl_meta = build_service_menu_bpl_loop(stock_game_pe, bpl_sec_va, bpl_sec_raw)
    for idx, p in enumerate(bpl_entry["patches"]):
        off = p["offset"]
        dis = bytes.fromhex(p["dataDisabled"])
        ena = bytes.fromhex(p["dataEnabled"])
        if len(dis) != len(ena):
            raise RuntimeError(f"Bake {bpl_entry['name']} #{idx}: length mismatch at 0x{off:X}")
        buf = buffers["gamemdx.dll"]
        if bytes(buf[off:off + len(dis)]) != dis:
            raise RuntimeError(f"Bake {bpl_entry['name']} #{idx}: stock byte mismatch at 0x{off:X}")
        for s, e_end, prev_lbl in written_ranges["gamemdx.dll"]:
            if s < off + len(ena) and e_end > off:
                raise RuntimeError(f"Bake overlap in gamemdx.dll: {bpl_entry['name']} #{idx} vs {prev_lbl}")
        buf[off:off + len(ena)] = ena
        written_ranges["gamemdx.dll"].append((off, off + len(ena), f"{bpl_entry['name']} #{idx}"))

    for live_path, dname in ((live_game, "gamemdx.dll"), (live_ark, "arkmdxp4.dll")):
        tmp_path = live_path.with_name(live_path.name + ".bake.tmp")
        tmp_path.write_bytes(buffers[dname])
        tmp_path.replace(live_path)
        print(f"  [BAKED] Wrote {live_path} ({len(buffers[dname]):,} B, {len(written_ranges[dname])} site(s))")
    print(f"  [INFO]  PE ID unchanged: {stock_game_pe.patch_filename}")

    # Verify baked Split SSQ Table decodes back and passes live x64 execution
    baked_game_pe = PEImage(live_game)
    ok_baked, decoded = parse_split_ssq_table_from_dll(baked_game_pe)
    if not ok_baked:
        raise RuntimeError("Bake verification failed: could not decode Split SSQ Table from baked gamemdx.dll")
    split_entry = [e for e in baked_entries if e["name"] == "Split SSQ Table (GF + Stock)"][0]
    tests = verify_split_ssq_live_x64(stock_game_pe, split_entry)
    print(f"  [LIVE x64] Baked Split SSQ Table passed {tests}/{tests} CPU executions ({len(decoded)} entries)")
    bpl_tests = verify_bpl_loop_live_x64(stock_game_pe, buffers["gamemdx.dll"], bpl_meta)
    print(f"  [LIVE x64] Baked Service Menu BPL Loop & Skip Song passed {bpl_tests}/{bpl_tests} CPU executions")

    # Remove all baked entries from Spice2x JSON
    if patch_json and patch_json.is_file():
        _backup_once(patch_json)
        removed = [e.get("name") for e in existing_json_entries if e.get("name") in BAKED_PATCH_NAMES]
        if removed:
            cleaned = [e for e in existing_json_entries if e.get("name") not in BAKED_PATCH_NAMES]
            patch_json.write_text(json.dumps(cleaned, indent=4) + "\n", encoding="utf-8")
            print(f"  [JSON] Removed {len(removed)} baked entries from {patch_json.name}:")
            for r in removed:
                print(f"         - {r}")
        print()
        return cmd_verify(patch_json, target_dir)
    return 0


def merge_split_ssq_entries(
    extra_splits: dict[str, tuple[int, int, int, int, int]] | None = None,
) -> list[tuple[str, tuple[int, int, int, int, int]]]:
    """Merge default SPLIT_SSQ_TABLE_ENTRIES with optional extra/override entries."""
    merged: dict[str, tuple[int, int, int, int, int]] = dict(SPLIT_SSQ_TABLE_ENTRIES)
    if extra_splits:
        for code, diffs in extra_splits.items():
            if len(diffs) != 5 or any(not (0 <= d <= 5) for d in diffs):
                raise RuntimeError(f"Split SSQ Table: invalid diffs {diffs!r} for {code!r}")
            merged[code] = tuple(int(d) for d in diffs)  # type: ignore[assignment]
    return list(merged.items())


def verify_split_ssq_live_x64(pe: PEImage, split_entry: dict[str, Any]) -> int:
    """Execute the assembled build_ssq_path shellcode live on x64 CPU via VirtualAlloc."""
    import ctypes

    expected_map = parse_split_ssq_table_from_entry(split_entry)
    if not expected_map:
        raise RuntimeError("Split SSQ live test: failed to decode inline table")
    p = split_entry["patches"][0]
    body_raw = p["offset"]
    fn_raw = body_raw - 10
    fn_rva, _ = pe.raw_to_rva(fn_raw)
    assert fn_rva is not None
    pdata_match = [rf for rf in pe.pdata_funcs() if rf[0] == fn_rva][0]
    fn_end_raw, _ = pe.rva_to_raw(pdata_match[1])
    assert fn_end_raw is not None

    # Compute virtual image span covering .text and .rdata
    img_size = max(pe.sections[s]["vaddr"] + pe.sections[s]["rsize"] for s in (".text", ".rdata")) + 0x10000
    kernel32 = ctypes.windll.kernel32
    kernel32.VirtualAlloc.restype = ctypes.c_void_p
    kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
    kernel32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]

    base = kernel32.VirtualAlloc(None, img_size, 0x3000, 0x40)
    if not base:
        raise RuntimeError("Split SSQ live test: VirtualAlloc failed")
    try:
        for sname in (".text", ".rdata"):
            sec = pe.sections[sname]
            blob = bytearray(pe.data[sec["rptr"]:sec["rptr"] + sec["rsize"]])
            if sname == ".text":
                rel = body_raw - sec["rptr"]
                dis = bytes.fromhex(p["dataDisabled"])
                ena = bytes.fromhex(p["dataEnabled"])
                if bytes(blob[rel:rel + len(dis)]) != dis:
                    raise RuntimeError("Split SSQ live test: dataDisabled mismatch")
                blob[rel:rel + len(ena)] = ena
            ctypes.memmove(base + sec["vaddr"], (ctypes.c_char * len(blob)).from_buffer(blob), len(blob))

        call_raw = fn_end_raw - 16
        call_rva, _ = pe.raw_to_rva(call_raw)
        assert call_rva is not None
        snprintf_rva = call_rva + 5 + struct.unpack_from("<i", pe.data, call_raw + 1)[0]
        msvcrt = ctypes.CDLL("msvcrt")
        sn_addr = ctypes.cast(msvcrt._snprintf, ctypes.c_void_p).value
        tramp = b"\x48\xB8" + struct.pack("<Q", sn_addr) + b"\xFF\xE0"
        ctypes.memmove(base + snprintf_rva, tramp, len(tramp))

        fn_t = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32)
        fn = fn_t(base + fn_rva)
        out_buf = ctypes.create_string_buffer(256)
        tests = 0
        for code, diffs in expected_map.items():
            for d in range(6):
                fn(out_buf, code.encode("ascii"), d)
                got = out_buf.value.decode("ascii")
                suf = diffs[d] if d < 5 else 0
                want = f"data/mdb_apx/ssq/{code}_{suf}.ssq" if suf else f"data/mdb_apx/ssq/{code}.ssq"
                if got != want:
                    raise RuntimeError(f"Split SSQ live test mismatch for {code} d={d}: got={got!r} want={want!r}")
                tests += 1
        for non_split in ("bi83", "boss", "stvi3", "ace", ""):
            for d in range(5):
                fn(out_buf, non_split.encode("ascii"), d)
                got = out_buf.value.decode("ascii")
                want = f"data/mdb_apx/ssq/{non_split}.ssq"
                if got != want:
                    raise RuntimeError(f"Split SSQ live test mismatch for non-split {non_split!r}: got={got!r}")
                tests += 1
        return tests
    finally:
        kernel32.VirtualFree(base, 0, 0x8000)


def update_split_ssq_in_json(
    target_dir: Path,
    json_path: Path,
    extra_splits: dict[str, tuple[int, int, int, int, int]],
    out_path: Path | None = None,
) -> tuple[int, int]:
    """
    Surgically update only the `Split SSQ Table (GF + Stock)` entry inside `json_path`
    (preserving all existing dynamic entries + all other patches byte-for-byte),
    run verify, and run live x64 CPU execution tests. Returns (entry_count, x64_tests).
    """
    game_path = resolve_dll(target_dir, "gamemdx.dll")
    if not game_path:
        raise RuntimeError(f"gamemdx.dll not found in {target_dir}")
    pe = PEImage(game_path)
    entries = json.loads(json_path.read_text(encoding="utf-8"))
    if out_path is None:
        out_path = json_path

    merged_extra: dict[str, tuple[int, int, int, int, int]] = {}
    idx_found: int | None = None
    for idx, e in enumerate(entries):
        if e.get("name") == "Split SSQ Table (GF + Stock)":
            merged_extra.update(parse_split_ssq_table_from_entry(e))
            idx_found = idx
    merged_extra.update(extra_splits)

    new_split = build_split_ssq_table(pe, extra_splits=merged_extra)
    if idx_found is not None:
        entries[idx_found] = new_split
    else:
        entries.append(new_split)

    out_path.write_text(json.dumps(entries, indent=4) + "\n", encoding="utf-8")
    rc = cmd_verify(out_path, target_dir)
    if rc != 0:
        raise RuntimeError(f"Patch verification failed after updating Split SSQ Table in {out_path}")
    tests = verify_split_ssq_live_x64(pe, new_split)
    entry_count = len(parse_split_ssq_table_from_entry(new_split))
    print(f"  [LIVE x64] Split SSQ Table passed {tests}/{tests} CPU executions ({entry_count} entries)")
    return entry_count, tests


def build_split_ssq_table(
    pe: PEImage,
    extra_splits: dict[str, tuple[int, int, int, int, int]] | None = None,
) -> dict[str, Any]:
    """
    Replaces build_ssq_path's hardcoded repe-cmpsb chain in-place with a
    compact x64 table-walk loop + inline 12-byte-per-entry suffix table
    (preserving stock prologue/epilogue for .pdata unwind validity).
    Supports all stock split songs plus GF split-SSQ songs (and any dynamic extra_splits).
    """
    table_entries = merge_split_ssq_entries(extra_splits)
    # Anchor: stock build_ssq_path entry prologue + first acef compare
    aob = (
        "48 89 74 24 08 57 48 83 EC 30 4C 8B D1 48 8D 3D ?? ?? ?? ?? "
        "48 8B F2 B9 05 00 00 00 F3 A6 0F 84"
    )
    hits = pe.scan_aob(aob, ".text")
    if len(hits) != 1:
        raise RuntimeError(f"Split SSQ Table: expected 1 build_ssq_path hit, found {len(hits)}")
    fn_raw = hits[0]
    fn_rva, _ = pe.raw_to_rva(fn_raw)
    assert fn_rva is not None

    # Confirm .pdata RUNTIME_FUNCTION bounds
    pdata_match = [rf for rf in pe.pdata_funcs() if rf[0] == fn_rva]
    if len(pdata_match) != 1:
        raise RuntimeError(f"Split SSQ Table: no exact .pdata RUNTIME_FUNCTION at RVA 0x{fn_rva:X}")
    fn_end_rva = pdata_match[0][1]
    fn_end_raw, _ = pe.rva_to_raw(fn_end_rva)
    assert fn_end_raw is not None
    fn_size = fn_end_raw - fn_raw

    # Verify stock 10-byte prologue and 11-byte final epilogue + preceding CALL _snprintf
    stock_prologue = bytes.fromhex("4889742408574883EC30")
    stock_epilogue = bytes.fromhex("488B7424404883C4305FC3")
    if pe.data[fn_raw:fn_raw + 10] != stock_prologue:
        raise RuntimeError(f"Split SSQ Table: unexpected prologue at 0x{fn_raw:X}")
    if pe.data[fn_end_raw - 11:fn_end_raw] != stock_epilogue:
        raise RuntimeError(f"Split SSQ Table: unexpected epilogue at 0x{fn_end_raw - 11:X}")
    call_raw = fn_end_raw - 16
    if pe.data[call_raw] != 0xE8:
        raise RuntimeError(f"Split SSQ Table: expected CALL rel32 at 0x{call_raw:X}")
    call_rva, _ = pe.raw_to_rva(call_raw)
    assert call_rva is not None
    snprintf_rva = call_rva + 5 + struct.unpack_from("<i", pe.data, call_raw + 1)[0]
    snprintf_raw, _ = pe.rva_to_raw(snprintf_rva)
    assert snprintf_raw is not None

    # Locate the 3 .rdata format/prefix strings
    rdata = pe.sections[".rdata"]
    rdata_blob = pe.data[rdata["rptr"]:rdata["rptr"] + rdata["rsize"]]

    def find_rdata_rva(lit: bytes) -> int:
        idx = rdata_blob.find(lit)
        if idx == -1:
            raise RuntimeError(f"Split SSQ Table: string {lit!r} not found in .rdata")
        return rdata["vaddr"] + idx

    prefix_rva = find_rdata_rva(b"data/mdb_apx/ssq/\x00")
    fmt_split_rva = find_rdata_rva(b"%s%s_%c.ssq\x00")
    fmt_base_rva = find_rdata_rva(b"%s%s.ssq\x00")

    # Verify no .reloc entries inside build_ssq_path
    reloc_hits = [r for r in pe.reloc_rvas() if fn_rva <= r < fn_end_rva]
    if reloc_hits:
        raise RuntimeError(f"Split SSQ Table: unexpected .reloc inside build_ssq_path: {[hex(r) for r in reloc_hits]}")

    # Assemble replacement body starting right after the 10-byte stock prologue
    body_raw = fn_raw + 10
    body_rva, _ = pe.raw_to_rva(body_raw)
    assert body_rva is not None
    max_body = fn_size - 10  # keep prologue untouched; our body ends with its own stock epilogue

    buf = bytearray()
    labels: dict[str, int] = {}
    fixups_rel8: list[tuple[int, str]] = []
    fixups_rip32_local: list[tuple[int, int, str]] = []  # (disp_pos, next_instr_pos, label)
    fixups_rip32_rva: list[tuple[int, int, int]] = []    # (disp_pos, next_instr_pos, target_rva)

    def mark(name: str) -> None:
        labels[name] = len(buf)

    def emit(b: bytes) -> None:
        buf.extend(b)

    def jcc8(op: int, target: str) -> None:
        buf.append(op)
        fixups_rel8.append((len(buf), target))
        buf.append(0)

    def lea_rip_label(prefix3: bytes, target: str) -> None:
        buf.extend(prefix3)
        disp_pos = len(buf)
        buf.extend(b"\x00\x00\x00\x00")
        fixups_rip32_local.append((disp_pos, len(buf), target))

    def lea_rip_rva(prefix3: bytes, target_rva: int) -> None:
        buf.extend(prefix3)
        disp_pos = len(buf)
        buf.extend(b"\x00\x00\x00\x00")
        fixups_rip32_rva.append((disp_pos, len(buf), target_rva))

    # mov r10, rcx
    emit(b"\x4C\x8B\xD1")
    # cmp r8d, 5 ; jae use_unsplit
    emit(b"\x41\x83\xF8\x05")
    jcc8(0x73, "use_unsplit")
    # lea r11, [rip + table]
    lea_rip_label(b"\x4C\x8D\x1D", "table")

    mark("loop_entry")
    # cmp byte ptr [r11], 0 ; je use_unsplit
    emit(b"\x41\x80\x3B\x00")
    jcc8(0x74, "use_unsplit")
    # mov rsi, rdx ; mov rdi, r11
    emit(b"\x48\x8B\xF2")
    emit(b"\x49\x8B\xFB")

    mark("cmp_char")
    # mov al, [rsi] ; cmp al, [rdi] ; jne next_entry
    emit(b"\x8A\x06\x3A\x07")
    jcc8(0x75, "next_entry")
    # test al, al ; je matched
    emit(b"\x84\xC0")
    jcc8(0x74, "matched")
    # inc rsi ; inc rdi ; jmp cmp_char
    emit(b"\x48\xFF\xC6\x48\xFF\xC7")
    jcc8(0xEB, "cmp_char")

    mark("next_entry")
    # add r11, 12 ; jmp loop_entry
    emit(b"\x49\x83\xC3\x0C")
    jcc8(0xEB, "loop_entry")

    mark("matched")
    # mov eax, r8d (zero-extends R8D into RAX)
    emit(b"\x44\x89\xC0")
    # movzx eax, byte ptr [r11 + rax + 7]
    emit(b"\x41\x0F\xB6\x44\x03\x07")
    # test eax, eax ; je use_unsplit
    emit(b"\x85\xC0")
    jcc8(0x74, "use_unsplit")
    # mov [rsp+0x28], eax ; lea r8, [rip + "%s%s_%c.ssq"] ; jmp do_call
    emit(b"\x89\x44\x24\x28")
    lea_rip_rva(b"\x4C\x8D\x05", fmt_split_rva)
    jcc8(0xEB, "do_call")

    mark("use_unsplit")
    # lea r8, [rip + "%s%s.ssq"]
    lea_rip_rva(b"\x4C\x8D\x05", fmt_base_rva)

    mark("do_call")
    # mov [rsp+0x20], rdx ; lea r9, [rip + "data/mdb_apx/ssq/"] ; mov edx, 0x100 ; mov rcx, r10
    emit(b"\x48\x89\x54\x24\x20")
    lea_rip_rva(b"\x4C\x8D\x0D", prefix_rva)
    emit(b"\xBA\x00\x01\x00\x00")
    emit(b"\x49\x8B\xCA")
    # call _snprintf
    emit(b"\xE8")
    call_disp_pos = len(buf)
    emit(b"\x00\x00\x00\x00")
    call_next_pos = len(buf)
    # Epilogue (exact match of stock 11-byte epilogue)
    emit(stock_epilogue)

    # Align inline table to 4-byte boundary with 0xCC
    while len(buf) % 4 != 0:
        buf.append(0xCC)

    mark("table")
    seen_codes: set[str] = set()
    for code, diffs in table_entries:
        raw_code = code.encode("ascii")
        if len(raw_code) > 6 or code in seen_codes:
            raise RuntimeError(f"Split SSQ Table: invalid or duplicate code {code!r}")
        seen_codes.add(code)
        # 7 bytes NUL-padded ASCII code + 5 suffix bytes (0 or '1'..'5') = 12 bytes
        entry_bytes = raw_code.ljust(7, b"\x00") + bytes(0 if d == 0 else (0x30 + d) for d in diffs)
        assert len(entry_bytes) == 12
        emit(entry_bytes)
    emit(b"\x00")  # table terminator

    # Resolve all fixups
    for pos, target in fixups_rel8:
        delta = labels[target] - (pos + 1)
        if not (-128 <= delta <= 127):
            raise RuntimeError(f"Split SSQ Table: rel8 overflow ({delta}) to {target}")
        buf[pos] = delta & 0xFF
    for disp_pos, next_pos, target in fixups_rip32_local:
        delta = labels[target] - next_pos
        struct.pack_into("<i", buf, disp_pos, delta)
    for disp_pos, next_pos, target_rva in fixups_rip32_rva:
        delta = target_rva - (body_rva + next_pos)
        struct.pack_into("<i", buf, disp_pos, delta)
    struct.pack_into("<i", buf, call_disp_pos, snprintf_rva - (body_rva + call_next_pos))

    if len(buf) > max_body:
        raise RuntimeError(f"Split SSQ Table: payload ({len(buf)} B) exceeds build_ssq_path body ({max_body} B)")

    stock_bytes = pe.data[body_raw:body_raw + len(buf)]
    print(
        f"  [BUILD] Split SSQ Table (GF + Stock): raw=0x{body_raw:X} ({len(buf)}/{max_body} B, "
        f"{len(table_entries)} entries, snprintf=0x{snprintf_raw:X})"
    )
    return {
        "name": "Split SSQ Table (GF + Stock)",
        "description": (
            f"Replaces build_ssq_path in-place with a compact table-walk supporting all stock split-SSQ songs "
            f"plus all 12 DDR GRAND FREE split-SSQ songs (meik, dami, smin, mlwt, yuwo, gien, eaps, foot, nobl, stvi2, dede, list) standalone."
        ),
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {
                "offset": body_raw,
                "dllName": "gamemdx.dll",
                "dataDisabled": stock_bytes.hex().upper(),
                "dataEnabled": bytes(buf).hex().upper(),
            }
        ],
    }


def build_cabinet_timing_preset(pe: PEImage) -> dict[str, Any]:
    """Union patch on the hardware timing-preset selector (0..9)."""
    hits = pe.scan_aob("40 53 48 83 EC 20 48 8D 4C 24 38 BB 02 00 00 00 FF 15", ".text")
    if len(hits) != 1:
        raise RuntimeError(f"Choose Cabinet Timing Preset: expected 1 selector hit, found {len(hits)}")
    off = hits[0]
    stock6 = pe.data[off:off + 6].hex().upper()
    assert stock6 == "40534883EC20"
    presets = [
        ("Default (Auto-detect hardware)", stock6),
        ("Preset 0 — Gen 0/1 p3io (Sound 87, Input 28, Render 17, Bomb 0)", "B800000000C3"),
        ("Preset 1 — Type 2 old PC (Sound 87, Input 28, Render 36, Bomb 1)", "B801000000C3"),
        ("Preset 2 — Fallback (Sound 124, Input 28, Render 36, Bomb 2)", "B802000000C3"),
        ("Preset 3 — Gen 0/1 ADE-6291 (Sound 105, Input 28, Render 17, Bomb 0)", "B803000000C3"),
        ("Preset 4 — Type 2 ADE-6291 (Sound 105, Input 28, Render 36, Bomb 1)", "B804000000C3"),
        ("Preset 5 — Type 3 White Cab p4io (Sound 105, Input 28, Render 36, Bomb 2)", "B805000000C3"),
        ("Preset 6 — Type 4 Gold/White PC=2 (Sound 105, Input 28, Render 15, Bomb 1)", "B806000000C3"),
        ("Preset 7 — Type 4 Gold PC=3 (Sound 105, Input 28, Render 15, Bomb 1)", "B807000000C3"),
        ("Preset 8 — Type 4 Gold PC=4 (Sound 105, Input 28, Render 18, Bomb 2)", "B808000000C3"),
        ("Preset 9 — Alternate (Sound 105, Input 28, Render 30, Bomb 2)", "B809000000C3"),
    ]
    print(f"  [BUILD] Choose Cabinet Timing Preset (union): 0x{off:X} ({len(presets)} choices)")
    return {
        "name": "Choose Cabinet Timing Preset",
        "description": "Overrides the boot-time hardware timing preset selector (Sound/Input/Render/Bomb defaults). Requires reboot; superseded per-field by any live offset mod enabled below.",
        "gameCode": "MDX",
        "type": "union",
        "patches": [
            {
                "name": label,
                "type": "union",
                "patch": {"dllName": "gamemdx.dll", "data": data_hex, "offset": off},
            }
            for label, data_hex in presets
        ],
    }


TIMING_OFFSET_SPECS = [
    (
        "SOUND_OFFSET",
        "Use Offset Mods Below",
        "Global Sound Offset",
        "Enable Global Sound Offset below too (0 ms if unchecked). Applies live before every song on all cabinet types.",
        (
            "Global machine audio offset in milliseconds (Default: 87 or 105 depending on cabinet). "
            "Larger values play audio later.\n\n"
            "- If you get a lot of FASTs, decrease this value.\n"
            "- If you get a lot of SLOWs, increase this value.\n\n"
            "Requires 'Use Offset Mods Below' enabled. Applies live before starting a song."
        ),
        0,
        2000,
    ),
    (
        "INPUT_OFFSET",
        "Use Input Offset Mod Below",
        "Global Input Offset",
        "Enable Global Input Offset below too (0 ms if unchecked). Independent of Sound Offset.",
        "Global input/judgment timing offset in milliseconds (Default: 28). Requires 'Use Input Offset Mod Below' enabled. Applies live before starting a song.",
        0,
        2000,
    ),
    (
        "RENDER_OFFSET",
        "Use Render Offset Mod Below",
        "Global Render Offset",
        "Enable Global Render Offset below too (0 ms if unchecked). Independent of Sound Offset.",
        "Global display/render latency offset in milliseconds (Default: 15, 17, 18, or 36 depending on cabinet). Larger values draw arrows later. Requires 'Use Render Offset Mod Below' enabled. Applies live before starting a song.",
        0,
        2000,
    ),
    (
        "BOMB_FRAME_OFFSET",
        "Use Bomb Frame Offset Mod Below",
        "Global Bomb Frame Offset",
        "Enable Global Bomb Frame Offset below too (0 frames if unchecked). Independent of Sound Offset.",
        "Shock-arrow effect timing offset in 60fps frames (Default: 0, 1, or 2 depending on cabinet). Requires 'Use Bomb Frame Offset Mod Below' enabled. Applies live before starting a song.",
        0,
        10,
    ),
]


def find_timing_offset_read_sites(pe: PEImage) -> dict[str, int]:
    """Locate all 4 consecutive 19-byte pre-song timing offset read sites."""
    _, xrefs = pe.find_rdata_string_xrefs(b"SOUND_OFFSET\x00")
    sound_sites = [x - 7 for x in xrefs if pe.data[x - 7:x - 4] == b"\x48\x8D\x97" and pe.data[x + 7] == 0xE8]
    if len(sound_sites) != 1:
        raise RuntimeError(f"Expected 1 SOUND_OFFSET read site, found {[hex(h) for h in sound_sites]}")
    base = sound_sites[0]
    rdata = pe.sections[".rdata"]
    sites: dict[str, int] = {}
    for idx in range(4):
        off = base + idx * 19
        seg = pe.data[off:off + 19]
        if seg[:3] != b"\x48\x8D\x97" or seg[7:10] != b"\x48\x8D\x0D" or seg[14] != 0xE8:
            raise RuntimeError(f"Timing offset read [{idx}] @0x{off:X} has unexpected bytes: {seg.hex()}")
        rva_lea, _ = pe.raw_to_rva(off + 7)
        assert rva_lea is not None
        str_rva = rva_lea + 7 + struct.unpack_from("<i", seg, 10)[0]
        str_raw, _ = pe.rva_to_raw(str_rva)
        assert str_raw is not None and rdata["rptr"] <= str_raw < rdata["rptr"] + rdata["rsize"]
        key = pe.data[str_raw:pe.data.find(b"\x00", str_raw, str_raw + 32)].decode("ascii")
        sites[key] = off
    return sites


def build_timing_offset_pair(
    pe: PEImage,
    alloc: CaveAllocator,
    sites: dict[str, int],
    key: str,
    toggle_name: str,
    num_name: str,
    caution: str,
    desc: str,
    vmin: int,
    vmax: int,
) -> tuple[dict[str, Any], dict[str, Any]]:
    site_off = sites[key]
    site_dis = pe.data[site_off:site_off + 19]
    field_disp = site_dis[3:7]
    slot = alloc.alloc_tail_zero(4, align=4)
    if slot is None:
        raise RuntimeError(f"{num_name}: no 4-byte .text tail zero-padding left")
    slot_rva, _ = pe.raw_to_rva(slot)
    assert slot_rva is not None
    site_ena = b"\x8B\x05" + pe.rip_rel32(site_off, 6, slot_rva) + b"\x89\x87" + field_disp + (b"\x90" * 7)
    assert len(site_ena) == 19
    print(
        f"  [BUILD] {toggle_name} / {num_name}: hook @0x{site_off:X} "
        f"([rdi+0x{struct.unpack('<I', field_disp)[0]:X}]), 4B slot=0x{slot:X}"
    )
    mem_entry = {
        "name": toggle_name,
        "description": f"Overrides {key} using the {num_name} value below.",
        "caution": caution,
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {
                "offset": site_off,
                "dllName": "gamemdx.dll",
                "dataDisabled": site_dis.hex().upper(),
                "dataEnabled": site_ena.hex().upper(),
            }
        ],
    }
    num_entry = {
        "name": num_name,
        "description": desc,
        "gameCode": "MDX",
        "type": "number",
        "patch": {
            "dllName": "gamemdx.dll",
            "offset": slot,
            "min": vmin,
            "max": vmax,
            "size": 4,
        },
    }
    return mem_entry, num_entry


# ---------------------------------------------------------------------------
# Hybrid CHRS4LFE-inspired builders (zero .text code cave, toggleable in Spice2x)
# ---------------------------------------------------------------------------

def build_timing_windows(pe: PEImage) -> dict[str, Any]:
    """Union patch on the .rdata Marvelous/Perfect/Great timing window table (24 bytes)."""
    default_hex = "EFFFFFFF11000000DEFFFFFF22000000ACFFFFFF54000000"
    hits = pe.scan_aob("EF FF FF FF 11 00 00 00 DE FF FF FF 22 00 00 00 AC FF FF FF 54 00 00 00", ".rdata")
    if len(hits) != 1:
        raise RuntimeError(f"Timing Windows: expected 1 hit in .rdata, found {len(hits)}")
    off = hits[0]
    presets = [
        ("Default (17ms / 34ms / 84ms)", default_hex),
        ("12ms (12ms / 17ms / 34ms)", "F4FFFFFF0C000000EFFFFFFF11000000DEFFFFFF22000000"),
        ("8ms/12ms (8ms / 12ms / 17ms)", "F8FFFFFF08000000F4FFFFFF0C000000EFFFFFFF11000000"),
        ("9ms/12ms (9ms / 12ms / 17ms)", "F7FFFFFF09000000F4FFFFFF0C000000EFFFFFFF11000000"),
        ("10ms (10ms / 17ms / 34ms)", "F6FFFFFF0A000000EFFFFFFF11000000DEFFFFFF22000000"),
        ("15ms/23ms ITG (15ms / 23ms / 34ms)", "F1FFFFFF0F000000E9FFFFFF17000000DEFFFFFF22000000"),
    ]
    print(f"  [BUILD] Timing Windows (union): 0x{off:X} ({len(presets)} presets)")
    return {
        "name": "Timing Windows",
        "description": "Overrides the Marvelous / Perfect / Great judgment windows (in milliseconds) in .rdata.",
        "gameCode": "MDX",
        "type": "union",
        "patches": [
            {
                "name": label,
                "type": "union",
                "patch": {"dllName": "gamemdx.dll", "data": data_hex, "offset": off},
            }
            for label, data_hex in presets
        ],
    }


def build_force_platinum_pass(pe: PEImage) -> dict[str, Any]:
    """Forces Platinum Pass features ON and suppresses the Platinum Member disabled popup."""
    specs = [
        (b"ddr::player::Work::SetPlatinumMember\x00", "BF0100000090909090", "SetPlatinumMember -> 1"),
        (b"ddr::player::Work::SetDispPopupPlatinumMemberDisable\x00", "BF0000000090909090", "SetDispPopupDisable -> 0"),
    ]
    patches: list[dict[str, Any]] = []
    for s_bytes, ena_hex, label in specs:
        _, xrefs = pe.find_rdata_string_xrefs(s_bytes)
        if len(xrefs) != 1:
            raise RuntimeError(f"Force Platinum Pass ({label}): expected 1 xref, found {len(xrefs)}")
        xr = xrefs[0]
        win = pe.data[xr - 48:xr]
        matches = [xr - 48 + m.start() for m in re.finditer(b"\x42\x0F\xB6\xBC\x36....", win, re.S)]
        if len(matches) != 1:
            raise RuntimeError(f"Force Platinum Pass ({label}): expected 1 movzx edi hit before 0x{xr:X}, found {len(matches)}")
        off = matches[0]
        dis_hex = pe.data[off:off + 9].hex().upper()
        patches.append({
            "offset": off,
            "dllName": "gamemdx.dll",
            "dataDisabled": dis_hex,
            "dataEnabled": ena_hex,
        })
    print(
        f"  [BUILD] Force Platinum Pass Features: 0x{patches[0]['offset']:X} (enable), "
        f"0x{patches[1]['offset']:X} (suppress popup)"
    )
    return {
        "name": "Force Platinum Pass Features",
        "description": "Forces Platinum Pass features (such as detailed timing graphs on the results screen) ON for all players regardless of server profile.",
        "gameCode": "MDX",
        "type": "memory",
        "patches": patches,
    }


def build_speed_toggle_005(pe: PEImage) -> dict[str, Any]:
    """Changes the pre-song speed toggle increments from +/-0.25x (25) to +/-0.05x (5)."""
    up_hits = pe.scan_aob("81 FA 20 03 00 00 7D 28 83 C2 19", ".text")
    dn_hits = pe.scan_aob("83 FA 19 7E 25 83 C2 E7", ".text")
    if len(up_hits) != 1 or len(dn_hits) != 1:
        raise RuntimeError(f"0.05x Speed Toggle: expected 1 up & 1 down hit, got {len(up_hits)} & {len(dn_hits)}")
    up_off = up_hits[0] + 8
    dn_off = dn_hits[0] + 5
    assert pe.data[up_off:up_off + 3] == bytes.fromhex("83C219")
    assert pe.data[dn_off:dn_off + 3] == bytes.fromhex("83C2E7")
    print(f"  [BUILD] 0.05x Speed Toggle Increments: up @0x{up_off:X} (+5), down @0x{dn_off:X} (-5)")
    return {
        "name": "0.05x Speed Toggle Increments",
        "description": "Changes the in-game speed toggle increments from 0.25x to 0.05x for finer scroll speed control.",
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {
                "offset": up_off,
                "dllName": "gamemdx.dll",
                "dataDisabled": "83C219",
                "dataEnabled": "83C205",
            },
            {
                "offset": dn_off,
                "dllName": "gamemdx.dll",
                "dataDisabled": "83C2E7",
                "dataEnabled": "83C2FB",
            },
        ],
    }


def build_service_menu_offsets(pe: PEImage, used_ranges: list[tuple[int, int]]) -> dict[str, Any]:
    """
    Live Service Menu (TEST -> GAME OPTIONS) SOUND/INPUT/RENDER/BOMB offset overrides.
    Hooks SelectMusicSequence (case 25) in-place (92/122 B, zero .text code cave) and
    places the 4 NVRAM path strings in 128 B of .rdata tail zero-padding.
    Works on all cabinet types (Gold, White, P3IO) with automatic fallback to stock defaults.
    """
    # 1. Locate case 25 offset-setter block (122 bytes: 4 consecutive SetOffset calls)
    blk_aob = (
        "8B 54 24 58 03 94 DD 00 02 00 00 "
        "4C 8B 1D ?? ?? ?? ?? 4D 85 DB 74 0C "
        "48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ??"
    )
    blk_hits = pe.scan_aob(blk_aob, ".text")
    if len(blk_hits) != 1:
        raise RuntimeError(f"Service Menu Offsets: expected 1 setter block hit, found {len(blk_hits)}")
    blk_raw = blk_hits[0]
    blk_rva, _ = pe.raw_to_rva(blk_raw)
    assert blk_rva is not None

    # Extract MapRoot RVA, SOUND_OFFSET string RVA, and SetOffset RVA
    map_root_rva = (blk_rva + 11) + 7 + struct.unpack_from("<i", pe.data, blk_raw + 14)[0]
    sound_key_rva = (blk_rva + 23) + 7 + struct.unpack_from("<i", pe.data, blk_raw + 26)[0]
    set_offset_rva = (blk_rva + 30) + 5 + struct.unpack_from("<i", pe.data, blk_raw + 31)[0]

    # Verify the 4 key strings sit at exact 16-byte stride in .rdata
    expected_keys = [b"SOUND_OFFSET\x00", b"INPUT_OFFSET\x00", b"RENDER_OFFSET\x00", b"BOMB_FRAME_OFFSET\x00"]
    for i, want_key in enumerate(expected_keys):
        k_raw, _ = pe.rva_to_raw(sound_key_rva + i * 16)
        if k_raw is None or pe.data[k_raw:k_raw + len(want_key)] != want_key:
            raise RuntimeError(
                f"Service Menu Offsets: key[{i}] at RVA 0x{sound_key_rva + i * 16:X} != {want_key!r}"
            )

    # Verify full 122-byte block ends cleanly after the 4th SetOffset call (BOMB_FRAME_OFFSET)
    blk_len = 122
    blk_end_raw = blk_raw + blk_len
    blk_end_rva = blk_rva + blk_len
    fourth_call_raw = blk_end_raw - 5
    if pe.data[fourth_call_raw] != 0xE8:
        raise RuntimeError(f"Service Menu Offsets: expected 4th CALL at 0x{fourth_call_raw:X}")
    fourth_tgt_rva = (blk_end_rva - 5) + 5 + struct.unpack_from("<i", pe.data, fourth_call_raw + 1)[0]
    if fourth_tgt_rva != set_offset_rva:
        raise RuntimeError(
            f"Service Menu Offsets: 4th CALL target 0x{fourth_tgt_rva:X} != SetOffset 0x{set_offset_rva:X}"
        )
    reloc_hits = [r for r in pe.reloc_rvas() if blk_rva <= r < blk_end_rva]
    if reloc_hits:
        raise RuntimeError(f"Service Menu Offsets: unexpected .reloc inside block: {[hex(r) for r in reloc_hits]}")

    # 2. Locate the preceding is_gold_cab `je blk_end_rva` guard (6 bytes)
    guard_hits: list[int] = []
    search_start = max(pe.sections[".text"]["rptr"], blk_raw - 0x100)
    for pos in range(search_start, blk_raw - 10):
        if pe.data[pos:pos + 6] == b"\x33\xFF\x84\xC0\x0F\x84":
            je_raw = pos + 4
            je_rva, _ = pe.raw_to_rva(je_raw)
            assert je_rva is not None
            tgt = je_rva + 6 + struct.unpack_from("<i", pe.data, je_raw + 2)[0]
            if tgt == blk_end_rva:
                guard_hits.append(je_raw)
    if len(guard_hits) != 1:
        raise RuntimeError(f"Service Menu Offsets: expected 1 is_gold_cab JE guard, found {len(guard_hits)}")
    guard_raw = guard_hits[0]
    guard_dis = pe.data[guard_raw:guard_raw + 6]

    # 3. Locate arkGetTestModeSettingsS32 IAT slot via "/gameOptions/max_stage/current" xref
    _, ms_xrefs = pe.find_rdata_string_xrefs(b"/gameOptions/max_stage/current\x00")
    get_int_rvas: set[int] = set()
    for xr in ms_xrefs:
        if pe.data[xr + 7:xr + 9] == b"\xFF\x15":
            call_rva, _ = pe.raw_to_rva(xr + 7)
            assert call_rva is not None
            get_int_rvas.add(call_rva + 6 + struct.unpack_from("<i", pe.data, xr + 9)[0])
    if len(get_int_rvas) != 1:
        raise RuntimeError(f"Service Menu Offsets: expected 1 GetInt IAT RVA, found {[hex(x) for x in get_int_rvas]}")
    get_int_rva = next(iter(get_int_rvas))

    # 4. Allocate 128 bytes in .rdata tail zero-padding for the 4 NVRAM path strings (32B stride)
    paths = [
        b"/gameOptions/sound/current",
        b"/gameOptions/input/current",
        b"/gameOptions/render/current",
        b"/gameOptions/bomb/current",
    ]
    rdata_payload = b"".join(p.ljust(32, b"\x00") for p in paths)
    assert len(rdata_payload) == 128

    rt_start, rt_len = pe.rdata_tail_zero_cave()
    rt_end = rt_start + rt_len
    rdata_raw: int | None = None
    cur = (rt_start + 15) & ~15
    while cur + len(rdata_payload) <= rt_end:
        overlaps = any(u0 < cur + len(rdata_payload) and u1 > cur for u0, u1 in used_ranges)
        if not overlaps and pe.is_rdata_cave_safe(cur, len(rdata_payload)):
            rdata_raw = cur
            break
        cur += 16
    if rdata_raw is None:
        raise RuntimeError("Service Menu Offsets: no 128-byte .rdata tail zero-padding available")
    rdata_rva, _ = pe.raw_to_rva(rdata_raw)
    assert rdata_rva is not None

    # 5. Assemble the 92-byte in-place replacement + 30 NOPs (= 122 bytes exact)
    # Preserves rdi (=0), rsi, rbp, rsp. Uses dead rbx and r12 (restored in epilogue).
    buf = bytearray()
    labels: dict[str, int] = {}
    fixups_rel8: list[tuple[int, str]] = []
    fixups_rip32: list[tuple[int, int, int]] = []  # (disp_pos, next_pos, target_rva)

    def mark(lbl: str) -> None:
        labels[lbl] = len(buf)

    def emit(b: bytes) -> None:
        buf.extend(b)

    def jcc8(op: int, lbl: str) -> None:
        buf.append(op)
        fixups_rel8.append((len(buf), lbl))
        buf.append(0)

    def emit_rip32(prefix: bytes, target_rva: int, suffix: bytes = b"") -> None:
        buf.extend(prefix)
        disp_pos = len(buf)
        buf.extend(b"\x00\x00\x00\x00")
        buf.extend(suffix)
        fixups_rip32.append((disp_pos, len(buf), target_rva))

    # Early-out if MapRoot == NULL (matches stock behavior)
    # cmp qword ptr [rip + MapRoot], 0 ; je done
    emit_rip32(b"\x48\x83\x3D", map_root_rva, b"\x00")
    jcc8(0x74, "done")

    # Fold extra render delta r12d into [rsp+0x60], point r12 at display_type deltas [rbp+rbx*8+0x200]
    # add [rsp+0x60], r12d
    emit(b"\x44\x01\x64\x24\x60")
    # lea r12, [rbp + rbx*8 + 0x200]
    emit(b"\x4C\x8D\xA4\xDD\x00\x02\x00\x00")

    # Loop rbx = 0..3: compute stock default, overlay NVRAM TestMode value if present, call SetOffset
    # xor ebx, ebx
    emit(b"\x31\xDB")
    mark("loop_top")
    # mov eax, [r12 + rbx*4] ; add [rsp + rbx*4 + 0x58], eax
    emit(b"\x41\x8B\x04\x9C")
    emit(b"\x01\x44\x9C\x58")
    # lea rcx, [rip + rdata_rva] ; mov eax, ebx ; shl eax, 5 ; add rcx, rax
    emit_rip32(b"\x48\x8D\x0D", rdata_rva)
    emit(b"\x89\xD8\xC1\xE0\x05\x48\x01\xC1")
    # lea rdx, [rsp + rbx*4 + 0x58] ; call qword ptr [rip + GetInt]
    emit(b"\x48\x8D\x54\x9C\x58")
    emit_rip32(b"\xFF\x15", get_int_rva)
    # lea rcx, [rip + sound_key_rva] ; mov eax, ebx ; shl eax, 4 ; add rcx, rax
    emit_rip32(b"\x48\x8D\x0D", sound_key_rva)
    emit(b"\x89\xD8\xC1\xE0\x04\x48\x01\xC1")
    # mov edx, [rsp + rbx*4 + 0x58] ; call SetOffset
    emit(b"\x8B\x54\x9C\x58")
    emit_rip32(b"\xE8", set_offset_rva)
    # inc rbx ; cmp rbx, 4 ; jb loop_top
    emit(b"\x48\xFF\xC3\x48\x83\xFB\x04")
    jcc8(0x72, "loop_top")
    mark("done")

    assert len(buf) <= blk_len, f"Service Menu Offsets code ({len(buf)}B) exceeds {blk_len}B"
    code_len = len(buf)
    buf.extend(b"\x90" * (blk_len - len(buf)))

    for pos, lbl in fixups_rel8:
        delta = labels[lbl] - (pos + 1)
        if not (-128 <= delta <= 127):
            raise RuntimeError(f"Service Menu Offsets: rel8 overflow ({delta}) to {lbl}")
        buf[pos] = delta & 0xFF
    for disp_pos, next_pos, target_rva in fixups_rip32:
        struct.pack_into("<i", buf, disp_pos, target_rva - (blk_rva + next_pos))

    stock_blk = pe.data[blk_raw:blk_raw + blk_len]
    print(
        f"  [BUILD] Service Menu Offset Adjustments: guard @0x{guard_raw:X}, "
        f"loop @0x{blk_raw:X} ({code_len}/{blk_len} B, SetOffset=0x{set_offset_rva:X}, GetInt=0x{get_int_rva:X}), "
        f"paths @0x{rdata_raw:X} (128 B .rdata)"
    )
    return {
        "name": "Service Menu Offset Adjustments",
        "description": (
            "Reads SOUND OFFSET, INPUT OFFSET, RENDER OFFSET, and BOMB FRAME OFFSET live from the in-game "
            "Service Menu (TEST -> GAME OPTIONS) whenever entering Song Select — adjust offsets without restarting the game. "
            "Works on all cabinet types (Gold, White, P3IO) and falls back to stock defaults if NVRAM keys are absent."
        ),
        "caution": (
            "Requires Service Menu XML setup ('mdx-patch-tool.py setup-service-menu <MDX-dir>' + one-time ALL FACTORY SETTINGS in Test Menu). "
            "Turn OFF Spice2x's 'Use Offset Mods Below' / 'Use Input/Render/Bomb Offset Mod Below' toggles when using this patch."
        ),
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {
                "offset": guard_raw,
                "dllName": "gamemdx.dll",
                "dataDisabled": guard_dis.hex().upper(),
                "dataEnabled": "90" * 6,
            },
            {
                "offset": blk_raw,
                "dllName": "gamemdx.dll",
                "dataDisabled": stock_blk.hex().upper(),
                "dataEnabled": bytes(buf).hex().upper(),
            },
            {
                "offset": rdata_raw,
                "dllName": "gamemdx.dll",
                "dataDisabled": "00" * len(rdata_payload),
                "dataEnabled": rdata_payload.hex().upper(),
            },
        ],
    }


def _find_g_input_info(pe: PEImage) -> tuple[int, int, int]:
    """Locate (g_input_rva, p1_held_off, p2_held_off) via isButtonTriggeredAnyPlayer."""
    inp_aob = (
        "48 8B 15 ?? ?? ?? ?? B8 01 00 00 00 D3 E0 "
        "85 82 ?? ?? 00 00 75 0B 85 82 ?? ?? 00 00 75 03 32 C0 C3 B0 01 C3"
    )
    inp_hits = pe.scan_aob(inp_aob, ".text")
    if len(inp_hits) != 1:
        raise RuntimeError(f"g_input helper: expected 1 hit, found {len(inp_hits)}")
    inp_raw = inp_hits[0]
    inp_rva, _ = pe.raw_to_rva(inp_raw)
    assert inp_rva is not None
    g_input_rva = inp_rva + 7 + struct.unpack_from("<i", pe.data, inp_raw + 3)[0]
    p1_trig_off = struct.unpack_from("<I", pe.data, inp_raw + 16)[0]
    p2_trig_off = struct.unpack_from("<I", pe.data, inp_raw + 24)[0]
    if p2_trig_off - p1_trig_off != 0x498:
        raise RuntimeError(f"g_input helper: unexpected P1/P2 input stride 0x{p2_trig_off - p1_trig_off:X}")
    return g_input_rva, p1_trig_off - 4, p2_trig_off - 4


def build_force_logout_hold_start(pe: PEImage) -> dict[str, Any]:
    """
    Hold Start (P1 or P2) while exiting the Stage Results screen to bypass
    infinite 2nd Stage (Fake PFREE) and transition straight to Total Results /
    Card Save / Logout. Pure 46-byte in-place patch (zero code caves, zero stack use).
    """
    g_input_rva, p1_held_off, p2_held_off = _find_g_input_info(pe)

    # 2. Locate ResultSequence Branch 2 (Continue -> 0x20 / alt)
    b2_aob = (
        "83 F8 01 74 09 83 F8 02 74 04 32 C9 EB 02 B1 01 "
        "B8 20 00 00 00 BA ?? 00 00 00 84 C9 0F 45 C2 8B D0 "
        "48 8B CF E8 ?? ?? ?? ?? E9"
    )
    b2_hits = pe.scan_aob(b2_aob, ".text")
    if len(b2_hits) != 1:
        raise RuntimeError(f"Force Logout (Hold Start): expected 1 ResultSequence continue branch, found {len(b2_hits)}")
    b2_raw = b2_hits[0]
    b2_rva, _ = pe.raw_to_rva(b2_raw)
    assert b2_rva is not None
    b2_len = 46  # through the 5-byte E9 epilogue jump
    cont_alt_id = pe.data[b2_raw + 22]
    b2_callee_rva = (b2_rva + 36) + 5 + struct.unpack_from("<i", pe.data, b2_raw + 37)[0]
    b2_epi_rva = (b2_rva + 41) + 5 + struct.unpack_from("<i", pe.data, b2_raw + 42)[0]

    # 3. Locate preceding ResultSequence Branch 1 (Total Results / Logout -> 0x21 / alt+1)
    b1_needle = (
        bytes.fromhex("B921000000BA")
        + bytes([cont_alt_id + 1])
        + bytes.fromhex("00000084C00F45CA8BD1488BCFE8")
    )
    win_start = max(pe.sections[".text"]["rptr"], b2_raw - 0x80)
    b1_pos = pe.data.find(b1_needle, win_start, b2_raw)
    if b1_pos == -1 or pe.data.find(b1_needle, b1_pos + 1, b2_raw) != -1:
        raise RuntimeError(f"Force Logout (Hold Start): could not uniquely locate Logout branch before 0x{b2_raw:X}")
    b1_rva, _ = pe.raw_to_rva(b1_pos)
    assert b1_rva is not None
    call_shared_rva = b1_rva + 17  # `48 8B CF E8 ... E9 ...`
    b1_callee_rva = (b1_rva + 20) + 5 + struct.unpack_from("<i", pe.data, b1_pos + 21)[0]
    b1_epi_rva = (b1_rva + 25) + 5 + struct.unpack_from("<i", pe.data, b1_pos + 26)[0]
    if b1_callee_rva != b2_callee_rva or b1_epi_rva != b2_epi_rva:
        raise RuntimeError("Force Logout (Hold Start): Branch 1 and Branch 2 callees/epilogues do not match")

    reloc_hits = [r for r in pe.reloc_rvas() if b2_rva <= r < b2_rva + b2_len]
    if reloc_hits:
        raise RuntimeError(f"Force Logout (Hold Start): unexpected .reloc inside site: {[hex(r) for r in reloc_hits]}")

    # 4. Assemble exact 46-byte in-place replacement (zero stack touch, zero code cave)
    alt_delta = cont_alt_id - 0x20
    assert 0 < alt_delta <= 127
    buf = bytearray()
    # dec eax ; cmp eax, 1 ; setbe al  (8B: al = 1 iff orig_eax in {1, 2})
    buf.extend(b"\xFF\xC8\x83\xF8\x01\x0F\x96\xC0")
    # mov rdx, [rip + g_input_rva]  (7B)
    buf.extend(b"\x48\x8B\x15")
    buf.extend(struct.pack("<i", g_input_rva - (b2_rva + len(buf) + 4)))
    # mov cl, [rdx + p1_held_off] ; or cl, [rdx + p2_held_off] ; test cl, 1  (15B)
    buf.extend(b"\x8A\x8A" + struct.pack("<I", p1_held_off))
    buf.extend(b"\x0A\x8A" + struct.pack("<I", p2_held_off))
    buf.extend(b"\xF6\xC1\x01")
    # jnz b1_rva (2B: if P1 or P2 Start held -> Total Results / Logout 0x21/alt+1)
    jnz_delta = b1_rva - (b2_rva + len(buf) + 2)
    if not (-128 <= jnz_delta <= 127):
        raise RuntimeError(f"Force Logout (Hold Start): jnz rel8 overflow ({jnz_delta})")
    buf.extend(bytes([0x75, jnz_delta & 0xFF]))
    # mov edx, 0x20 ; test al, al ; jz +3 ; add edx, alt_delta  (12B)
    buf.extend(b"\xBA\x20\x00\x00\x00\x84\xC0\x74\x03\x83\xC2" + bytes([alt_delta]))
    # jmp call_shared_rva (2B: mov rcx, rdi; call finish; jmp epilogue)
    jmp_delta = call_shared_rva - (b2_rva + len(buf) + 2)
    if not (-128 <= jmp_delta <= 127):
        raise RuntimeError(f"Force Logout (Hold Start): jmp rel8 overflow ({jmp_delta})")
    buf.extend(bytes([0xEB, jmp_delta & 0xFF]))
    assert len(buf) == b2_len

    stock_bytes = pe.data[b2_raw:b2_raw + b2_len]
    print(
        f"  [BUILD] Force Logout by Holding Start (Fake PFREE): @0x{b2_raw:X} ({len(buf)}B in-place, "
        f"logout=0x{b1_rva:X}, g_input=0x{g_input_rva:X} +0x{p1_held_off:X}/+0x{p2_held_off:X})"
    )
    return {
        "name": "Force Logout by Holding Start",
        "description": (
            "Hold P1 or P2 Start while exiting the Stage Results screen to bypass infinite 2nd Stage (Fake PFREE) "
            "and go straight to Total Results / Card Save / Logout so your gameplay mods and profile save cleanly."
        ),
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {
                "offset": b2_raw,
                "dllName": "gamemdx.dll",
                "dataDisabled": stock_bytes.hex().upper(),
                "dataEnabled": bytes(buf).hex().upper(),
            }
        ],
    }


def build_skip_results_hold_start(pe: PEImage) -> dict[str, Any]:
    """
    Hold P1 or P2 Start during the Stage Failed banner to skip the Results screen
    (flow 0x1E -> 0x19) and return directly to Song Select for faster retries.
    Pure 61-byte in-place replacement of the unrolled stack-zeroing block inside
    TransitionSequence::createNextSequence (zero code caves, zero prologue touch).
    """
    g_input_rva, p1_held_off, p2_held_off = _find_g_input_info(pe)

    # Locate TransitionSequence::createNextSequence via "EntryFlow(%2d,%2d)"
    _, ef_xrefs = pe.find_rdata_string_xrefs(b"EntryFlow(%2d,%2d)\x00")
    if len(ef_xrefs) != 1:
        raise RuntimeError(f"Skip Results (Hold Start): expected 1 EntryFlow xref, found {len(ef_xrefs)}")
    ef_rva, _ = pe.raw_to_rva(ef_xrefs[0])
    assert ef_rva is not None
    fn_matches = [rf for rf in pe.pdata_funcs() if rf[0] <= ef_rva < rf[1]]
    if len(fn_matches) != 1:
        raise RuntimeError("Skip Results (Hold Start): could not find createNextSequence .pdata entry")
    fn_rva = fn_matches[0][0]
    fn_raw, _ = pe.rva_to_raw(fn_rva)
    assert fn_raw is not None

    # Parse prologue frame offsets:
    #   48 8D A8 <rbp_disp32>   (lea rbp, [rax + rbp_disp32])
    #   48 89 58 <rbx_home8>    (mov [rax + rbx_home8], rbx)
    #   48 89 85 <cookie_disp32>(mov [rbp + cookie_disp32], rax)
    #   8D 7A FF 48 8B F1       (lea edi, [rdx-1]; mov rsi, rcx)
    #   C6 85 <buf_disp32> 00   (start of 61-byte unrolled stack-zeroing block before 44 8B CA)
    prol = pe.data[fn_raw:fn_raw + 0xB0]
    m_rbp = re.search(b"\x48\x8D\xA8(....)", prol, re.S)
    m_rbx = re.search(b"\x48\x89\x58(.)", prol, re.S)
    m_ck = re.search(b"\x48\x89\x85(....)\x8D\x7A\xFF\x48\x8B\xF1\xC6\x85(....)\x00", prol, re.S)
    if not m_rbp or not m_rbx or not m_ck:
        raise RuntimeError(f"Skip Results (Hold Start): unexpected createNextSequence prologue at 0x{fn_raw:X}")

    rbp_disp = struct.unpack("<i", m_rbp.group(1))[0]
    rbx_home = m_rbx.group(1)[0]
    cookie_disp = struct.unpack("<i", m_ck.group(1))[0]
    buf_disp = struct.unpack("<i", m_ck.group(2))[0]
    rbx_from_rbp = (-rbp_disp) + rbx_home  # e.g. 0x298 + 0x18 = 0x2B0

    if cookie_disp < buf_disp + 40:
        raise RuntimeError(
            f"Skip Results (Hold Start): stack buffer [rbp+0x{buf_disp:X}..+40] would touch cookie at +0x{cookie_disp:X}"
        )

    blk_raw = fn_raw + m_ck.start() + 13  # points at `C6 85 <buf_disp32> 00`
    blk_rva, _ = pe.raw_to_rva(blk_raw)
    assert blk_rva is not None
    blk_len = 61
    if pe.data[blk_raw + blk_len:blk_raw + blk_len + 3] != b"\x44\x8B\xCA":
        raise RuntimeError(
            f"Skip Results (Hold Start): expected `44 8B CA` (mov r9d, edx) after 61B zero block at 0x{blk_raw:X}"
        )
    reloc_hits = [r for r in pe.reloc_rvas() if blk_rva <= r < blk_rva + blk_len]
    if reloc_hits:
        raise RuntimeError(f"Skip Results (Hold Start): unexpected .reloc inside site: {[hex(r) for r in reloc_hits]}")

    # Assemble 58 bytes + 3 NOPs = 61 bytes exact (zero stack touch, zero code cave)
    buf = bytearray()
    # xor eax, eax ; mov ecx, 5  (7B)
    buf.extend(b"\x31\xC0\xB9\x05\x00\x00\x00")
    # loop_zero (pos 7): mov [rbp + rcx*8 + (buf_disp - 8)], rax ; loop -10  (10B -> pos 17)
    buf.extend(b"\x48\x89\x84\xCD" + struct.pack("<i", buf_disp - 8))
    buf.extend(b"\xE2\xF6")
    # cmp edi, 0x1D ; jne done  (5B -> pos 22; done is at pos 59 -> delta = +37 = 0x25)
    buf.extend(b"\x83\xFF\x1D\x75\x25")
    # mov rax, [rip + g_input_rva]  (7B -> pos 29)
    buf.extend(b"\x48\x8B\x05" + struct.pack("<i", g_input_rva - (blk_rva + len(buf) + 7)))
    # mov cl, [rax + p1_held_off] ; or cl, [rax + p2_held_off] ; test cl, 1 ; je done  (17B -> pos 46; delta = +13 = 0x0D)
    buf.extend(b"\x8A\x88" + struct.pack("<I", p1_held_off))
    buf.extend(b"\x0A\x88" + struct.pack("<I", p2_held_off))
    buf.extend(b"\xF6\xC1\x01\x74\x0D")
    # sub edi, 5 ; sub edx, 5 ; sub dword ptr [rbp + rbx_from_rbp], 5  (13B -> pos 59)
    buf.extend(b"\x83\xEF\x05\x83\xEA\x05\x83\xAD" + struct.pack("<i", rbx_from_rbp) + b"\x05")
    assert len(buf) == 59
    buf.extend(b"\x90" * (blk_len - len(buf)))
    assert len(buf) == blk_len

    stock_bytes = pe.data[blk_raw:blk_raw + blk_len]
    print(
        f"  [BUILD] Skip Results on Stage Failed (Hold Start): @0x{blk_raw:X} (59/{blk_len}B in-place, "
        f"buf=[rbp+0x{buf_disp:X}], saved_rbx=[rbp+0x{rbx_from_rbp:X}], g_input=0x{g_input_rva:X})"
    )
    return {
        "name": "Skip Results on Stage Failed (Hold Start)",
        "description": (
            "Hold P1 or P2 Start during the 'STAGE FAILED' screen (or song end) to skip the Results screen "
            "and go straight back to Song Select for faster retries."
        ),
        "caution": "Do not hold Start at the end of a cleared song if you want to view/save the Results screen.",
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {
                "offset": blk_raw,
                "dllName": "gamemdx.dll",
                "dataDisabled": stock_bytes.hex().upper(),
                "dataEnabled": bytes(buf).hex().upper(),
            }
        ],
    }


# ---------------------------------------------------------------------------
# Subcommand: inspect
# ---------------------------------------------------------------------------

def cmd_inspect(target: Path) -> int:
    dll_path = resolve_dll(target, "gamemdx.dll") if target.is_dir() else target
    if not dll_path or not dll_path.is_file():
        print(f"Error: could not find gamemdx.dll in {target}", file=sys.stderr)
        return 1
    pe = PEImage(dll_path)
    print(f"=== PE Inspection: {dll_path} ===")
    print(f"File size:             {len(pe.data):,} bytes")
    print(f"TimeDateStamp:         0x{pe.timestamp:08X}")
    print(f"AddressOfEntryPoint:   0x{pe.entry_point:X}")
    print(f"Expected patch JSON:   {pe.patch_filename}")
    print("\nSections:")
    for s in pe.section_list:
        delta = s["vaddr"] - s["rptr"]
        exec_flag = "X" if (s["chars"] & 0x20000000) else " "
        print(
            f"  {s['name']:<8s} [{exec_flag}] VA=0x{s['vaddr']:08X} VSize=0x{s['vsize']:08X} "
            f"RawPtr=0x{s['rptr']:08X} RawSize=0x{s['rsize']:08X} (RVA=Raw+0x{delta:X})"
        )

    tail_start, tail_len = pe.text_tail_zero_cave()
    tail_rva, _ = pe.raw_to_rva(tail_start)
    print(f"\n.text tail zero-padding: raw=0x{tail_start:X} ({tail_start}) rva=0x{tail_rva or 0:X} len={tail_len} bytes")

    rt_start, rt_len = pe.rdata_tail_zero_cave()
    rt_rva, _ = pe.raw_to_rva(rt_start)
    print(f".rdata tail zero-padding: raw=0x{rt_start:X} ({rt_start}) rva=0x{rt_rva or 0:X} len={rt_len} bytes")

    cc16 = pe.pdata_cc_caves(min_len=16)
    cc10 = pe.pdata_cc_caves(min_len=10)
    cc16.sort(key=lambda x: -x[1])
    print(f".pdata-verified inter-function 0xCC caves: >=10B: {len(cc10)}, >=16B: {len(cc16)}")
    for raw, ln in cc16[:10]:
        rva, _ = pe.raw_to_rva(raw)
        print(f"  raw=0x{raw:06X} ({raw}) rva=0x{rva:06X} len={ln}")

    if target.is_dir():
        ark_path = resolve_dll(target, "arkmdxp4.dll")
        if ark_path:
            ark = PEImage(ark_path)
            print(f"\nFound arkmdxp4.dll: {ark_path} (TS=0x{ark.timestamp:08X}, EP=0x{ark.entry_point:X})")
    return 0


# ---------------------------------------------------------------------------
# Subcommand: verify
# ---------------------------------------------------------------------------

def cmd_verify(json_path: Path, target_dir: Path) -> int:
    entries = json.loads(json_path.read_text(encoding="utf-8"))
    dll_cache: dict[str, PEImage | None] = {}

    def get_pe(name: str) -> PEImage | None:
        if name not in dll_cache:
            p = resolve_dll(target_dir, name)
            dll_cache[name] = PEImage(p) if p else None
        return dll_cache[name]

    game_pe = get_pe("gamemdx.dll")
    if not game_pe:
        print(f"Error: gamemdx.dll not found in {target_dir}", file=sys.stderr)
        return 1

    print(f"=== Verifying {json_path.name} against {target_dir} ===")
    if json_path.name.lower() == game_pe.patch_filename.lower():
        print(f"  [OK]   Filename matches PE header ({game_pe.patch_filename})")
    else:
        print(f"  [WARN] Filename '{json_path.name}' != expected '{game_pe.patch_filename}'")

    errors = 0
    warnings = 0
    mem_checked = 0
    mem_skipped = 0
    ranges: dict[str, list[tuple[int, int, str]]] = {}
    number_patches: list[tuple[str, int, int, str]] = []

    for entry in entries:
        name = entry.get("name")
        if not name:
            continue
        ptype = entry.get("type")
        if ptype == "memory":
            for i, p in enumerate(entry["patches"]):
                dname = p["dllName"]
                off = p["offset"]
                dis = bytes.fromhex(p["dataDisabled"])
                ena = bytes.fromhex(p["dataEnabled"])
                if len(dis) != len(ena):
                    print(f"  [FAIL] {name} #{i}: dataDisabled ({len(dis)}B) != dataEnabled ({len(ena)}B)")
                    errors += 1
                    continue
                pe = get_pe(dname)
                if pe is None:
                    print(f"  [SKIP] {name} #{i}: {dname} not present in {target_dir}")
                    mem_skipped += 1
                    continue
                got = pe.data[off:off + len(dis)]
                if got != dis:
                    print(
                        f"  [FAIL] {name} #{i} ({dname} @{off}/0x{off:X}): "
                        f"expected {dis.hex().upper()}, found {got.hex().upper()}"
                    )
                    errors += 1
                else:
                    mem_checked += 1
                ranges.setdefault(dname, []).append((off, off + len(dis), f"{name} #{i}"))
        elif ptype == "union":
            first = entry["patches"][0]["patch"]
            dname, off = first["dllName"], first["offset"]
            want = bytes.fromhex(first["data"])
            pe = get_pe(dname)
            if pe is None:
                print(f"  [SKIP] {name} (union): {dname} not present")
            else:
                got = pe.data[off:off + len(want)]
                if got != want:
                    print(f"  [FAIL] {name} (union @{off}/0x{off:X}): default {want.hex().upper()} != {got.hex().upper()}")
                    errors += 1
                else:
                    print(f"  [OK]   {name} (union @{off}/0x{off:X}, {len(entry['patches'])} choices)")
                ranges.setdefault(dname, []).append((off, off + len(want), name))
        elif ptype == "number":
            p = entry["patch"]
            number_patches.append((p["dllName"], p["offset"], p["size"], name))

    # Overlap check (memory + union)
    for dname, rlist in ranges.items():
        rlist.sort()
        for a, b in zip(rlist, rlist[1:]):
            if a[1] > b[0]:
                print(f"  [FAIL] Overlap in {dname}: {a[2]} [{a[0]}..{a[1]}) vs {b[2]} [{b[0]}..{b[1]})")
                errors += 1

    # Number patch sanity + overlap check (against memory/union AND other number patches)
    num_ranges: dict[str, list[tuple[int, int, str]]] = {}
    for dname, off, sz, name in number_patches:
        overlapping = [lbl for s, e, lbl in ranges.get(dname, []) if s < off + sz and e > off]
        if overlapping:
            print(
                f"  [FAIL] {name} (number @{off}/0x{off:X}, size={sz}) overlaps {overlapping[0]} "
                f"(causes Spice2x 'Bad patch; patch is neither on nor off')"
            )
            errors += 1
        else:
            pe = get_pe(dname)
            cur = pe.data[off:off + sz].hex().upper() if pe else "??"
            print(f"  [OK]   {name} (number @{off}/0x{off:X}, size={sz}, initial={cur}, non-overlapping)")
        num_ranges.setdefault(dname, []).append((off, off + sz, name))

    for dname, rlist in num_ranges.items():
        rlist.sort()
        for a, b in zip(rlist, rlist[1:]):
            if a[1] > b[0]:
                print(f"  [FAIL] Number patch overlap in {dname}: {a[2]} vs {b[2]}")
                errors += 1

    status = "PASS" if errors == 0 else "FAIL"
    print(f"=== Result: {status} ({mem_checked} memory patches OK, {mem_skipped} skipped, {warnings} warnings, {errors} errors) ===")
    return 0 if errors == 0 else 1


# ---------------------------------------------------------------------------
# Subcommand: enrich (inject/upgrade all 6 universal-modpack static patches)
# ---------------------------------------------------------------------------

OFFSET_PATCH_NAMES = {
    n for _, t, n_name, *_ in TIMING_OFFSET_SPECS for n in (t, n_name)
} | {"Choose Cabinet Timing Preset"}


def collect_existing_game_ranges(entries: list[dict[str, Any]], exclude_names: set[str]) -> list[tuple[int, int]]:
    used: list[tuple[int, int]] = []
    for e in entries:
        nm = e.get("name")
        if not nm or nm in exclude_names:
            continue
        t = e.get("type")
        if t == "memory":
            for p in e["patches"]:
                if p["dllName"] == "gamemdx.dll":
                    used.append((p["offset"], p["offset"] + len(bytes.fromhex(p["dataDisabled"]))))
        elif t == "union":
            p = e["patches"][0]["patch"]
            if p["dllName"] == "gamemdx.dll":
                used.append((p["offset"], p["offset"] + len(bytes.fromhex(p["data"]))))
        elif t == "number":
            p = e["patch"]
            if p["dllName"] == "gamemdx.dll":
                used.append((p["offset"], p["offset"] + p["size"]))
    return used


def cmd_enrich(
    target_dir: Path,
    json_path: Path,
    out_path: Path | None,
    extra_splits: dict[str, tuple[int, int, int, int, int]] | None = None,
    with_spice_offsets: bool = False,
    with_timing_windows: bool = False,
) -> int:
    live_path = resolve_dll(target_dir, "gamemdx.dll")
    stock_path = resolve_stock_dll(target_dir, "gamemdx.dll")
    if not live_path or not stock_path:
        print(f"Error: gamemdx.dll not found in {target_dir}", file=sys.stderr)
        return 1
    pe = PEImage(stock_path)
    live_pe = PEImage(live_path)
    is_baked, _ = parse_split_ssq_table_from_dll(live_pe)
    entries = json.loads(json_path.read_text(encoding="utf-8"))
    if out_path is None:
        out_path = json_path

    print(f"=== Enriching {json_path.name} with universal-modpack + hybrid Service Menu patches ===")
    if is_baked:
        print(f"  [NOTE] gamemdx.dll is baked; omitting all {len(BAKED_PATCH_NAMES)} baked patches from JSON and reserving their caves.")
    if not with_spice_offsets:
        print("  [NOTE] Omitting Spice2x Global Offset entries (pass --with-spice-offsets to include).")
    if not with_timing_windows:
        print("  [NOTE] Omitting Timing Windows union patch (pass --with-timing-windows to include).")
    managed_names = {
        "Skip Boot Intro Splashes",
        "Hide Timer Display",
        "Anytime Speedmod Adjustment",
        "0.05x Speed Toggle Increments",
        "Hide Bottom Status Text",
        "Force Logout by Holding Start",
        "Skip Results on Stage Failed (Hold Start)",
        "Force Platinum Pass Features",
        "Increase Song Limit",
        "Split SSQ Table (GF + Stock)",
        "Timing Windows",
        "Service Menu Offset Adjustments",
    } | OFFSET_PATCH_NAMES
    if is_baked:
        managed_names |= BAKED_PATCH_NAMES

    used = collect_existing_game_ranges(entries, managed_names)
    if is_baked:
        # Reserve any non-zero bytes in live baked gamemdx.dll's .text/.rdata tail caves
        # (e.g., baked "NOW LOADING" caves and baked Service Menu .rdata cave)
        t_start, t_len = pe.text_tail_zero_cave()
        r_start, r_len = pe.rdata_tail_zero_cave()
        for base_off, span in ((t_start, t_len), (r_start, r_len)):
            i = 0
            while i < span:
                if live_pe.data[base_off + i] != 0:
                    j = i + 1
                    while j < span and live_pe.data[base_off + j] != 0:
                        j += 1
                    used.append((base_off + i, base_off + j))
                    i = j
                else:
                    i += 1
    alloc = CaveAllocator(pe, existing_used=used)

    # Check if tail needs 16B for the 4 offset slots and Fake PFREE is currently sitting in tail
    tail_start, tail_len = pe.text_tail_zero_cave()
    if with_spice_offsets and alloc.tail_remaining(align=4) < 16:
        for e in entries:
            if e.get("name") == "Fake PFREE":
                p0, p1 = e["patches"]
                if tail_start <= p1["offset"] < tail_start + tail_len:
                    # Relocate Fake PFREE cave to a .pdata-verified CC gap to free .text tail
                    old_cave_range = (p1["offset"], p1["offset"] + len(bytes.fromhex(p1["dataEnabled"])))
                    used = [u for u in used if u != old_cave_range]
                    alloc = CaveAllocator(pe, existing_used=used)
                    new_cave = alloc.alloc_cc(15, prefer_near=p0["offset"])
                    if new_cave is None:
                        raise RuntimeError("Could not relocate Fake PFREE cave to free 16B in .text tail")
                    prefix = bytes.fromhex(p1["dataEnabled"])[:-5]
                    p0["dataEnabled"] = (b"\xE9" + pe.rel32(p0["offset"], 5, new_cave) + b"\x90").hex().upper()
                    p1["offset"] = new_cave
                    p1["dataDisabled"] = "CC" * 15
                    p1["dataEnabled"] = (prefix + b"\xE9" + pe.rel32(new_cave + len(prefix), 5, p0["offset"] + 6)).hex().upper()
                    print(f"  [MOVE] Relocated Fake PFREE cave to 0x{new_cave:X} (CC) to free 16B .text tail")

    # Preserve any previously added dynamic split entries already inside json_path
    existing_splits: dict[str, tuple[int, int, int, int, int]] = {}
    for e in entries:
        if e.get("name") == "Split SSQ Table (GF + Stock)":
            existing_splits.update(parse_split_ssq_table_from_entry(e))
    if extra_splits:
        existing_splits.update(extra_splits)

    skip_intros = build_skip_boot_intros(pe)
    hide_timer = build_hide_timer_display(pe)
    anytime_speed = None if is_baked else build_anytime_speedmod(pe)
    speed_005 = None if is_baked else build_speed_toggle_005(pe)
    hide_bottom = build_hide_bottom_text(pe)
    force_logout = build_force_logout_hold_start(pe)
    skip_results = build_skip_results_hold_start(pe)
    plat_pass = build_force_platinum_pass(pe)
    song_limit = None if is_baked else build_increase_song_limit(pe)
    split_ssq = None if is_baked else build_split_ssq_table(pe, extra_splits=existing_splits or None)
    timing_windows = build_timing_windows(pe) if with_timing_windows else None
    service_offsets = None if is_baked else build_service_menu_offsets(pe, used)
    cab_preset = build_cabinet_timing_preset(pe)

    offset_entries: list[dict[str, Any]] = []
    if timing_windows is not None:
        offset_entries.append(timing_windows)
    if service_offsets is not None:
        offset_entries.append(service_offsets)
    offset_entries.append(cab_preset)
    if with_spice_offsets:
        offset_sites = find_timing_offset_read_sites(pe)
        for spec in TIMING_OFFSET_SPECS:
            m_e, n_e = build_timing_offset_pair(pe, alloc, offset_sites, *spec)
            offset_entries.extend([m_e, n_e])

    # Rebuild ordered list: keep existing patches in order, inject new ones in logical places
    out_entries: list[dict[str, Any]] = []
    inserted_skip = False
    inserted_hide_timer = False
    inserted_anytime = False
    inserted_hide_bottom = False
    inserted_plat = False

    for e in entries:
        nm = e.get("name")
        if nm in managed_names:
            if nm == "Increase Song Limit" and not is_baked:
                assert song_limit and split_ssq
                out_entries.append(song_limit)
                out_entries.append(split_ssq)
            continue
        out_entries.append(e)
        if nm == '"NOW LOADING" Screen Optimization':
            out_entries.append(skip_intros)
            inserted_skip = True
        elif nm == '"Real Speed" Calculations Fix' and not is_baked:
            assert anytime_speed and speed_005
            out_entries.append(anytime_speed)
            out_entries.append(speed_005)
            inserted_anytime = True
        elif nm == "Timer Freeze":
            out_entries.append(hide_timer)
            inserted_hide_timer = True
        elif nm == "Mute Announcer":
            out_entries.append(hide_bottom)
            inserted_hide_bottom = True
        elif nm == "Fake PFREE":
            out_entries.append(force_logout)
            out_entries.append(skip_results)
            out_entries.append(plat_pass)
            inserted_plat = True

    if not inserted_skip:
        out_entries.insert(1, skip_intros)
    if not is_baked and not inserted_anytime:
        assert anytime_speed and speed_005
        out_entries.append(anytime_speed)
        out_entries.append(speed_005)
    if not inserted_hide_timer:
        out_entries.append(hide_timer)
    if not inserted_hide_bottom:
        out_entries.append(hide_bottom)
    if not inserted_plat:
        out_entries.append(force_logout)
        out_entries.append(skip_results)
        out_entries.append(plat_pass)
    if not is_baked:
        assert song_limit and split_ssq
        if not any(e.get("name") == "Increase Song Limit" for e in out_entries):
            out_entries.append(song_limit)
        if not any(e.get("name") == "Split SSQ Table (GF + Stock)" for e in out_entries):
            out_entries.append(split_ssq)
    out_entries.extend(offset_entries)

    out_path.write_text(json.dumps(out_entries, indent=4) + "\n", encoding="utf-8")
    print(f"\nWrote {out_path}\n")
    return cmd_verify(out_path, target_dir)


# ---------------------------------------------------------------------------
# Subcommand: port
# ---------------------------------------------------------------------------

def infer_version_string(new_dir: Path, fallback: str) -> str:
    m = re.search(r"MDX-(\d{3})-(\d{4})(\d{2})(\d{2})", new_dir.name, re.IGNORECASE)
    if m:
        rev, y, mo, d = m.groups()
        return f"{y}-{mo}-{d} ({rev})"
    return fallback


def port_now_loading(
    entry: dict[str, Any],
    old_pe: PEImage,
    new_pe: PEImage,
    alloc: CaveAllocator,
) -> dict[str, Any]:
    out = copy.deepcopy(entry)
    p0, p1, p2, p3 = out["patches"]
    old_p0_off = p0["offset"]
    old_p1_off = p1["offset"]
    old_c3_off = p3["offset"]

    new_p0_off, how0 = locate_site(old_pe, new_pe, old_p0_off, 7)
    new_p1_off, how1 = locate_site(old_pe, new_pe, old_p1_off, 5)
    if new_p0_off is None or new_p1_off is None:
        raise RuntimeError(f"NOW LOADING: failed to locate #0 ({new_p0_off}) or #1 ({new_p1_off})")

    new_p0_bytes = new_pe.data[new_p0_off:new_p0_off + 7]
    new_p1_bytes = new_pe.data[new_p1_off:new_p1_off + 5]
    if new_p0_bytes[:3] != b"\x48\x8D\x05":
        raise RuntimeError(f"NOW LOADING #0 at 0x{new_p0_off:X} is not LEA RAX,[RIP+disp]: {new_p0_bytes.hex()}")
    if new_p1_bytes != bytes.fromhex(p1["dataDisabled"]):
        raise RuntimeError(f"NOW LOADING #1 at 0x{new_p1_off:X} mismatch: {new_p1_bytes.hex()}")

    new_p0_rva, _ = new_pe.raw_to_rva(new_p0_off)
    assert new_p0_rva is not None
    new_lea_target_rva = new_p0_rva + 7 + struct.unpack_from("<i", new_p0_bytes, 3)[0]

    c2_old = bytes.fromhex(p2["dataEnabled"])
    c3_old = bytes.fromhex(p3["dataEnabled"])
    old_c3_rva, _ = old_pe.raw_to_rva(old_c3_off)
    assert old_c3_rva is not None

    idx_c2_lea = c2_old.rindex(b"\x48\x8D\x05")
    idx_c3_mov = c3_old.index(b"\x48\x8B\x05")
    idx_c3_jmp = c3_old.rindex(b"\xE9")

    old_global_rva = old_c3_rva + idx_c3_mov + 7 + struct.unpack_from("<i", c3_old, idx_c3_mov + 3)[0]
    old_fn_rva = old_c3_rva + idx_c3_jmp + 5 + struct.unpack_from("<i", c3_old, idx_c3_jmp + 1)[0]
    old_fn_raw, _ = old_pe.rva_to_raw(old_fn_rva)
    assert old_fn_raw is not None

    t_new = new_pe.sections[".text"]
    prol = old_pe.data[old_fn_raw:old_fn_raw + 32]
    fn_hits = [h + t_new["rptr"] for h in find_all(new_pe.data[t_new["rptr"]:t_new["rptr"] + t_new["vsize"]], prol)]
    if not fn_hits:
        raise RuntimeError("NOW LOADING: could not find function prologue in new gamemdx.dll")
    new_fn_raw = min(fn_hits, key=lambda h: abs((new_p0_off - h) - (old_p0_off - old_fn_raw)))

    t_old = old_pe.sections[".text"]
    old_xref_posts: list[tuple[bytes, bytes]] = []
    for raw in range(old_fn_raw, old_p1_off - 7):
        if old_pe.data[raw] in (0x48, 0x4C) and old_pe.data[raw + 1] == 0x8B and (old_pe.data[raw + 2] & 0xC7) == 0x05:
            rva = raw - t_old["rptr"] + t_old["vaddr"]
            if rva + 7 + struct.unpack_from("<i", old_pe.data, raw + 3)[0] == old_global_rva:
                old_xref_posts.append((old_pe.data[raw:raw + 3], old_pe.data[raw + 7:raw + 19]))

    resolved_globals: set[int] = set()
    for op3, post in old_xref_posts:
        for raw in range(new_fn_raw, new_p1_off - 7):
            if new_pe.data[raw:raw + 3] == op3 and new_pe.data[raw + 7:raw + 19] == post:
                rva = raw - t_new["rptr"] + t_new["vaddr"]
                resolved_globals.add(rva + 7 + struct.unpack_from("<i", new_pe.data, raw + 3)[0])
    if len(resolved_globals) != 1:
        raise RuntimeError(f"NOW LOADING: expected 1 resolved global RVA, got {[hex(x) for x in resolved_globals]}")
    new_global_rva = next(iter(resolved_globals))

    new_c2_off = alloc.alloc_tail_zero(len(c2_old), align=16)
    new_c3_off = alloc.alloc_tail_zero(len(c3_old), align=16)
    if new_c2_off is None or new_c3_off is None:
        raise RuntimeError("NOW LOADING: insufficient .text tail zero-padding for caves #2 and #3")

    new_p0_ena = b"\xE8" + new_pe.rel32(new_p0_off, 5, new_c2_off) + b"\x66\x90"
    new_p1_ena = b"\xE9" + new_pe.rel32(new_p1_off, 5, new_c3_off)
    new_c2_ena = c2_old[:idx_c2_lea + 3] + new_pe.rip_rel32(new_c2_off + idx_c2_lea, 7, new_lea_target_rva) + c2_old[idx_c2_lea + 7:]
    new_c3_ena = (
        c3_old[:idx_c3_mov + 3]
        + new_pe.rip_rel32(new_c3_off + idx_c3_mov, 7, new_global_rva)
        + c3_old[idx_c3_mov + 7:idx_c3_jmp + 1]
        + new_pe.rel32(new_c3_off + idx_c3_jmp, 5, new_fn_raw)
        + c3_old[idx_c3_jmp + 5:]
    )

    p0["offset"], p0["dataDisabled"], p0["dataEnabled"] = new_p0_off, new_p0_bytes.hex().upper(), new_p0_ena.hex().upper()
    p1["offset"], p1["dataDisabled"], p1["dataEnabled"] = new_p1_off, new_p1_bytes.hex().upper(), new_p1_ena.hex().upper()
    p2["offset"], p2["dataDisabled"], p2["dataEnabled"] = new_c2_off, "00" * len(new_c2_ena), new_c2_ena.hex().upper()
    p3["offset"], p3["dataDisabled"], p3["dataEnabled"] = new_c3_off, "00" * len(new_c3_ena), new_c3_ena.hex().upper()

    print(
        f"  [PORT] NOW LOADING: #0=0x{new_p0_off:X} ({how0}), #1=0x{new_p1_off:X} ({how1}), "
        f"fn=0x{new_fn_raw:X}, lea_rva=0x{new_lea_target_rva:X}, global_rva=0x{new_global_rva:X}, "
        f"caves=0x{new_c2_off:X}/0x{new_c3_off:X}"
    )
    return out


def port_fake_pfree(
    entry: dict[str, Any],
    old_pe: PEImage,
    new_pe: PEImage,
    alloc: CaveAllocator,
    reserve_tail_bytes: int,
) -> dict[str, Any]:
    out = copy.deepcopy(entry)
    p0, p1 = out["patches"]
    dis0 = bytes.fromhex(p0["dataDisabled"])
    new_p0_off, how0 = locate_site(old_pe, new_pe, p0["offset"], len(dis0))
    if new_p0_off is None or new_pe.data[new_p0_off:new_p0_off + len(dis0)] != dis0:
        raise RuntimeError(f"Fake PFREE: failed to locate #0 (got {new_p0_off})")

    cave_len = len(bytes.fromhex(p1["dataEnabled"]))  # 15 bytes
    cave_off = alloc.alloc_tail_zero(cave_len, align=16) if alloc.tail_remaining(align=16) >= cave_len + reserve_tail_bytes else None
    cave_pad = "00"
    if cave_off is None:
        cave_off = alloc.alloc_cc(cave_len, prefer_near=new_p0_off)
        cave_pad = "CC"
    if cave_off is None:
        raise RuntimeError("Fake PFREE: no suitable 15-byte cave found")

    old_cave_ena = bytes.fromhex(p1["dataEnabled"])
    prefix = old_cave_ena[:-5]
    new_p0_ena = b"\xE9" + new_pe.rel32(new_p0_off, 5, cave_off) + b"\x90"
    new_cave_ena = prefix + b"\xE9" + new_pe.rel32(cave_off + len(prefix), 5, new_p0_off + len(dis0))

    p0["offset"], p0["dataEnabled"] = new_p0_off, new_p0_ena.hex().upper()
    p1["offset"], p1["dataDisabled"], p1["dataEnabled"] = cave_off, cave_pad * cave_len, new_cave_ena.hex().upper()
    print(f"  [PORT] Fake PFREE: #0=0x{new_p0_off:X} ({how0}), cave=0x{cave_off:X} ({cave_pad})")
    return out


def port_center_arrows(
    entry: dict[str, Any],
    old_pe: PEImage,
    new_pe: PEImage,
    alloc: CaveAllocator,
) -> dict[str, Any]:
    out = copy.deepcopy(entry)
    plist = out["patches"]

    deltas: list[int] = []
    for idx in (0, 1, 2, 3, 5):
        p = plist[idx]
        dis = bytes.fromhex(p["dataDisabled"])
        off, _ = locate_site(old_pe, new_pe, p["offset"], len(dis))
        if off is None or new_pe.data[off:off + len(dis)] != dis:
            raise RuntimeError(f"Center arrows #{idx}: failed to match")
        deltas.append(off - p["offset"])
        p["offset"] = off

    func_delta = sorted(deltas)[len(deltas) // 2]

    p4 = plist[4]
    dis4 = bytes.fromhex(p4["dataDisabled"])
    off4, how4 = locate_site(old_pe, new_pe, p4["offset"], len(dis4), expected_delta=func_delta)
    if off4 is None or new_pe.data[off4:off4 + len(dis4)] != dis4:
        raise RuntimeError("Center arrows #4: failed to match")
    p4["offset"] = off4

    p7 = plist[7]
    dis7 = bytes.fromhex(p7["dataDisabled"])
    off7, how7 = locate_site(old_pe, new_pe, p7["offset"], len(dis7))
    if off7 is None or new_pe.data[off7:off7 + len(dis7)] != dis7:
        raise RuntimeError("Center arrows #7: failed to match")
    p7["offset"] = off7

    p3 = plist[3]
    p6 = plist[6]
    cave_len = len(bytes.fromhex(p6["dataEnabled"]))
    pref_cave = p6["offset"] + func_delta
    cave_off = alloc.alloc_cc(cave_len, prefer_near=p3["offset"], preferred_exact=pref_cave)
    if cave_off is None:
        raise RuntimeError("Center arrows #6: no 10-byte CC cave found")
    p6["offset"] = cave_off
    p6["dataDisabled"] = "CC" * cave_len

    old_p3_ena = bytes.fromhex(p3["dataEnabled"])
    new_p3_ena = b"\xE8" + new_pe.rel32(p3["offset"], 5, cave_off) + old_p3_ena[5:]
    p3["dataEnabled"] = new_p3_ena.hex().upper()

    print(
        f"  [PORT] Center arrows: fn_delta={func_delta:+d} (0x{func_delta:+X}), "
        f"#4=0x{off4:X} ({how4}), #6_cave=0x{cave_off:X}, #7=0x{off7:X} ({how7})"
    )
    return out


def port_generic_memory(
    entry: dict[str, Any],
    old_dlls: dict[str, PEImage | None],
    new_dlls: dict[str, PEImage | None],
) -> dict[str, Any]:
    out = copy.deepcopy(entry)
    name = out["name"]
    sibling_delta: int | None = None

    for idx, p in enumerate(out["patches"]):
        dname = p["dllName"]
        old_pe = old_dlls.get(dname)
        new_pe = new_dlls.get(dname)
        if old_pe is None or new_pe is None:
            print(f"  [KEEP] {name} #{idx} ({dname}): DLL not available in both dirs; keeping offset {p['offset']}")
            continue

        old_off = p["offset"]
        old_dis = bytes.fromhex(p["dataDisabled"])
        old_ena = bytes.fromhex(p["dataEnabled"])

        new_off, how = locate_site(old_pe, new_pe, old_off, len(old_dis), expected_delta=sibling_delta)
        if new_off is None:
            raise RuntimeError(f"{name} #{idx} ({dname} @0x{old_off:X}): could not locate in new DLL")

        new_bytes = new_pe.data[new_off:new_off + len(old_dis)]
        if new_bytes != old_dis:
            is_nop = all(b == 0x90 for b in old_ena)
            same_op = (
                (len(old_dis) == 2 and old_dis[0] == new_bytes[0])
                or (len(old_dis) == 6 and old_dis[:2] == new_bytes[:2])
            )
            if is_nop and same_op:
                print(
                    f"  [PORT] {name} #{idx} ({dname}): 0x{old_off:X} -> 0x{new_off:X} ({how}) "
                    f"updated dis {old_dis.hex().upper()} -> {new_bytes.hex().upper()}"
                )
                p["dataDisabled"] = new_bytes.hex().upper()
            else:
                raise RuntimeError(
                    f"{name} #{idx} ({dname} @0x{new_off:X}): byte mismatch "
                    f"want={old_dis.hex().upper()} got={new_bytes.hex().upper()} ({how})"
                )
        else:
            print(f"  [PORT] {name} #{idx} ({dname}): 0x{old_off:X} -> 0x{new_off:X} ({how})")

        p["offset"] = new_off
        if sibling_delta is None:
            sibling_delta = new_off - old_off

    return out


def cmd_port(old_dir: Path, old_json_path: Path, new_dir: Path, out_path: Path | None, version_override: str | None) -> int:
    old_entries = json.loads(old_json_path.read_text(encoding="utf-8"))

    dll_names: set[str] = {"gamemdx.dll"}
    for e in old_entries:
        if e.get("type") == "memory":
            for p in e["patches"]:
                dll_names.add(p["dllName"])
        elif e.get("type") == "union":
            for p in e["patches"]:
                dll_names.add(p["patch"]["dllName"])
        elif e.get("type") == "number":
            dll_names.add(e["patch"]["dllName"])

    old_dlls = {n: PEImage(p) if (p := resolve_stock_dll(old_dir, n)) else None for n in dll_names}
    new_dlls = {n: PEImage(p) if (p := resolve_stock_dll(new_dir, n)) else None for n in dll_names}

    old_game = old_dlls["gamemdx.dll"]
    new_game = new_dlls["gamemdx.dll"]
    if not old_game or not new_game:
        print("Error: gamemdx.dll must exist in both old_dir and new_dir", file=sys.stderr)
        return 1

    if out_path is None:
        out_path = new_dir / new_game.patch_filename

    # Count how many 4-byte timing offset slots we need to reserve in .text tail
    num_offset_slots = sum(1 for e in old_entries if e.get("type") == "number")
    reserve_tail = num_offset_slots * 4

    alloc = CaveAllocator(new_game)
    print(f"=== Porting {old_json_path.name} -> {out_path.name} ===")

    timing_spec_by_toggle = {spec[1]: spec for spec in TIMING_OFFSET_SPECS}
    timing_num_names = {spec[2] for spec in TIMING_OFFSET_SPECS}
    timing_sites: dict[str, int] | None = None
    pending_num_entries: dict[str, dict[str, Any]] = {}

    new_entries: list[dict[str, Any]] = []
    pfc_offset: int | None = None

    for entry in old_entries:
        name = entry.get("name")
        if not name:
            hdr = copy.deepcopy(entry)
            hdr["version"] = version_override or infer_version_string(new_dir, hdr.get("version", ""))
            new_entries.append(hdr)
            continue

        ptype = entry.get("type")
        if name == '"NOW LOADING" Screen Optimization':
            new_entries.append(port_now_loading(entry, old_game, new_game, alloc))
        elif name == "Skip Boot Intro Splashes":
            new_entries.append(build_skip_boot_intros(new_game))
        elif name == "Anytime Speedmod Adjustment":
            new_entries.append(build_anytime_speedmod(new_game))
        elif name == "0.05x Speed Toggle Increments":
            new_entries.append(build_speed_toggle_005(new_game))
        elif name == "Hide Timer Display":
            new_entries.append(build_hide_timer_display(new_game))
        elif name == "Hide Bottom Status Text":
            new_entries.append(build_hide_bottom_text(new_game))
        elif name == "Force Logout by Holding Start":
            new_entries.append(build_force_logout_hold_start(new_game))
        elif name == "Skip Results on Stage Failed (Hold Start)":
            new_entries.append(build_skip_results_hold_start(new_game))
        elif name == "Force Platinum Pass Features":
            new_entries.append(build_force_platinum_pass(new_game))
        elif name == "Increase Song Limit":
            new_entries.append(build_increase_song_limit(new_game))
        elif name == "Split SSQ Table (GF + Stock)":
            prev_splits = parse_split_ssq_table_from_entry(entry)
            new_entries.append(build_split_ssq_table(new_game, extra_splits=prev_splits or None))
        elif name == "Timing Windows":
            new_entries.append(build_timing_windows(new_game))
        elif name == "Service Menu Offset Adjustments":
            new_entries.append(build_service_menu_offsets(new_game, collect_existing_game_ranges(new_entries, set())))
        elif name == "Choose Cabinet Timing Preset":
            new_entries.append(build_cabinet_timing_preset(new_game))
        elif name == "Fake PFREE":
            new_entries.append(port_fake_pfree(entry, old_game, new_game, alloc, reserve_tail))
        elif name == "Center arrows for single player":
            new_entries.append(port_center_arrows(entry, old_game, new_game, alloc))
        elif name == "PFC Mode":
            ported = port_generic_memory(entry, old_dlls, new_dlls)
            pfc_offset = ported["patches"][0]["offset"]
            new_entries.append(ported)
        elif name in ("GFC Mode", "MFC Mode"):
            if pfc_offset is None:
                raise RuntimeError(f"{name}: requires PFC Mode earlier in JSON")
            if new_game.data[pfc_offset + 7:pfc_offset + 13] != bytes.fromhex("B001C332C0C3"):
                raise RuntimeError(f"{name}: unexpected bytes after PFC Mode at 0x{pfc_offset:X}")
            jt0_off, jt1_off = pfc_offset + 13, pfc_offset + 17
            jt0_val = new_game.data[jt0_off:jt0_off + 2].hex().upper()
            jt1_val = new_game.data[jt1_off:jt1_off + 2].hex().upper()
            out = copy.deepcopy(entry)
            if name == "GFC Mode":
                out["patches"][0]["offset"], out["patches"][0]["dataDisabled"], out["patches"][0]["dataEnabled"] = jt1_off, jt1_val, jt0_val
            else:
                out["patches"][0]["offset"], out["patches"][0]["dataDisabled"], out["patches"][0]["dataEnabled"] = jt0_off, jt0_val, jt1_val
            print(f"  [PORT] {name}: 0x{out['patches'][0]['offset']:X} ({out['patches'][0]['dataDisabled']} -> {out['patches'][0]['dataEnabled']})")
            new_entries.append(out)
        elif name in timing_spec_by_toggle:
            if timing_sites is None:
                timing_sites = find_timing_offset_read_sites(new_game)
            spec = timing_spec_by_toggle[name]
            m_e, n_e = build_timing_offset_pair(new_game, alloc, timing_sites, *spec)
            pending_num_entries[spec[2]] = n_e
            new_entries.append(m_e)
        elif name in timing_num_names and ptype == "number":
            if name not in pending_num_entries:
                raise RuntimeError(f"{name}: requires its matching enable toggle earlier in JSON")
            new_entries.append(pending_num_entries.pop(name))
        elif ptype == "memory":
            new_entries.append(port_generic_memory(entry, old_dlls, new_dlls))
        elif ptype == "union":
            out = copy.deepcopy(entry)
            first = out["patches"][0]["patch"]
            dname = first["dllName"]
            old_pe, new_pe = old_dlls[dname], new_dlls[dname]
            assert old_pe and new_pe
            want = bytes.fromhex(first["data"])
            new_off, how = locate_site(old_pe, new_pe, first["offset"], len(want))
            if new_off is None or new_pe.data[new_off:new_off + len(want)] != want:
                raise RuntimeError(f"{name} (union): failed to match default entry")
            for choice in out["patches"]:
                choice["patch"]["offset"] = new_off
            print(f"  [PORT] {name} (union): 0x{first['offset']:X} -> 0x{new_off:X} ({how})")
            new_entries.append(out)
        else:
            new_entries.append(copy.deepcopy(entry))

    out_path.write_text(json.dumps(new_entries, indent=4) + "\n", encoding="utf-8")
    print(f"\nWrote {out_path}\n")
    return cmd_verify(out_path, new_dir)


# ---------------------------------------------------------------------------
# Baked Patch #9: Service Menu BPL Battle Loop & Hold-START Skip Song
# ---------------------------------------------------------------------------

def ensure_bpl_exec_section(buf: bytearray, size: int = 0x1000) -> tuple[int, int]:
    """
    Append a clean 4 KB executable `.bpl` section to `gamemdx.dll` without
    modifying TimeDateStamp, AddressOfEntryPoint, or any existing section's
    VA/RawPtr/RawSize (preserving Spice2x PE ID and all existing JSON offsets).
    Returns (section_vaddr, section_raw_ptr).
    """
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    nsect = struct.unpack_from("<H", buf, pe_off + 6)[0]
    optsz = struct.unpack_from("<H", buf, pe_off + 20)[0]
    sect_align = struct.unpack_from("<I", buf, pe_off + 24 + 32)[0]
    file_align = struct.unpack_from("<I", buf, pe_off + 24 + 36)[0]
    hdr_size = struct.unpack_from("<I", buf, pe_off + 24 + 60)[0]
    sect_tbl = pe_off + 24 + optsz

    max_va_end = 0
    max_raw_end = 0
    for i in range(nsect):
        sh = sect_tbl + i * 40
        name = bytes(buf[sh:sh + 8]).rstrip(b"\x00")
        vs, va, rs, rp = struct.unpack_from("<4I", buf, sh + 8)
        if name == b".bpl":
            return va, rp
        max_va_end = max(max_va_end, va + max(vs, rs))
        max_raw_end = max(max_raw_end, rp + rs)

    new_sh = sect_tbl + nsect * 40
    if new_sh + 40 > hdr_size or any(buf[new_sh:new_sh + 40]):
        raise RuntimeError("ensure_bpl_exec_section: no free 40-byte slot in PE section header table")

    new_va = (max_va_end + sect_align - 1) & ~(sect_align - 1)
    new_rp = (max(max_raw_end, len(buf)) + file_align - 1) & ~(file_align - 1)
    new_rs = (size + file_align - 1) & ~(file_align - 1)

    if len(buf) < new_rp + new_rs:
        buf.extend(b"\x00" * (new_rp + new_rs - len(buf)))

    # IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
    chars = 0x60000020
    struct.pack_into("<8sIIIIIIHHI", buf, new_sh, b".bpl\x00\x00\x00\x00", size, new_va, new_rs, new_rp, 0, 0, 0, 0, chars)
    struct.pack_into("<H", buf, pe_off + 6, nsect + 1)
    struct.pack_into("<I", buf, pe_off + 24 + 56, new_va + ((size + sect_align - 1) & ~(sect_align - 1)))
    struct.pack_into("<I", buf, pe_off + 24 + 64, 0)  # zero PE checksum
    return new_va, new_rp


def _find_import_iat_rva(pe: PEImage, func_name: bytes) -> int:
    """Locate the IAT slot RVA of an imported function by name in `pe`."""
    pe_off = struct.unpack_from("<I", pe.data, 0x3C)[0]
    imp_rva = struct.unpack_from("<I", pe.data, pe_off + 24 + 120)[0]
    if not imp_rva:
        raise RuntimeError(f"IAT lookup: no import directory for {func_name!r}")
    imp_raw, _ = pe.rva_to_raw(imp_rva)
    assert imp_raw is not None
    off = imp_raw
    while True:
        oft, _ts, _fc, name_rva, ft = struct.unpack_from("<5I", pe.data, off)
        if not name_rva and not ft:
            break
        thunk_rva = oft if oft else ft
        t_raw, _ = pe.rva_to_raw(thunk_rva)
        assert t_raw is not None
        idx = 0
        while True:
            val = struct.unpack_from("<Q", pe.data, t_raw + idx * 8)[0]
            if val == 0:
                break
            if (val & (1 << 63)) == 0:
                ibn_raw, _ = pe.rva_to_raw(int(val))
                if ibn_raw is not None:
                    end = pe.data.find(b"\x00", ibn_raw + 2)
                    if pe.data[ibn_raw + 2:end] == func_name:
                        return ft + idx * 8
            idx += 1
        off += 20
    raise RuntimeError(f"IAT lookup: {func_name!r} not found")


def _find_pdata_func_start(pe: PEImage, rva: int) -> int:
    for b, e in pe.pdata_funcs():
        if b <= rva < e:
            return b
    raise RuntimeError(f"No .pdata RUNTIME_FUNCTION containing RVA 0x{rva:X}")


def build_service_menu_bpl_loop(
    pe: PEImage,
    bpl_sec_va: int,
    bpl_sec_raw: int,
) -> tuple[dict[str, Any], dict[str, int]]:
    """
    Bake BPL Battle Loop + Hold-START Skip Song directly into `gamemdx.dll`,
    controlled live via TEST -> GAME OPTIONS:
      - /gameOptions/bpl_loop/current  (0=OFF, 1=ON)
      - /gameOptions/bpl_skip/current  (0=OFF, 1=ON)
    Zero external DLLs; all targets resolved dynamically via AOBs.
    """
    # 1. arkGetTestModeSettingsS32 IAT slot (via /gameOptions/max_stage/current)
    _, ms_xrefs = pe.find_rdata_string_xrefs(b"/gameOptions/max_stage/current\x00")
    get_int_rvas: set[int] = set()
    for xr in ms_xrefs:
        if pe.data[xr + 7:xr + 9] == b"\xFF\x15":
            crva, _ = pe.raw_to_rva(xr + 7)
            assert crva is not None
            get_int_rvas.add(crva + 6 + struct.unpack_from("<i", pe.data, xr + 9)[0])
    if len(get_int_rvas) != 1:
        raise RuntimeError(f"BPL Loop: expected 1 GetTestModeSettingsS32 IAT RVA, got {len(get_int_rvas)}")
    get_int_iat_rva = next(iter(get_int_rvas))

    # 2. finish() RVA
    fin_aob = "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 48 8B 59 08 48 8B F1 8B FA F6 43 20 20 75 3E 48 8B 03 44 8B C7 BA 01 02 00 00"
    fin_hits = pe.scan_aob(fin_aob, ".text")
    if len(fin_hits) != 1:
        raise RuntimeError(f"BPL Loop: expected 1 finish() hit, found {len(fin_hits)}")
    finish_rva, _ = pe.raw_to_rva(fin_hits[0])
    assert finish_rva is not None

    # 3. Result leave call site (`call finish` preceded by 0x21 + ts_total cmovne)
    t_sec = pe.sections[".text"]
    t_rp, t_rs, t_va = t_sec["rptr"], t_sec["rsize"], t_sec["vaddr"]
    leave_call_raw: int | None = None
    leave_call_rva: int | None = None
    ts_total: int | None = None
    for off in range(t_rp, t_rp + t_rs - 5):
        if pe.data[off] != 0xE8:
            continue
        rva = t_va + (off - t_rp)
        disp = struct.unpack_from("<i", pe.data, off + 1)[0]
        if rva + 5 + disp != finish_rva:
            continue
        win = pe.data[max(t_rp, off - 0x35):off]
        # Pattern A (0224): BA 21 00 00 00 B9 <ts> 84 C0 0F 45 D1
        # Pattern B (0324): B9 21 00 00 00 BA <ts> 84 C0 0F 45 CA
        m_a = re.search(rb"\xba\x21\x00\x00\x00\xb9(.{4})\x84\xc0\x0f\x45\xd1", win, re.S)
        m_b = re.search(rb"\xb9\x21\x00\x00\x00\xba(.{4})\x84\xc0\x0f\x45\xca", win, re.S)
        m = m_a or m_b
        if m:
            leave_call_raw = off
            leave_call_rva = rva
            ts_total = struct.unpack("<I", m.group(1))[0]
            break
    if leave_call_raw is None or leave_call_rva is None or ts_total is None:
        raise RuntimeError("BPL Loop: Result leave call site not found")
    ts_loop = ts_total - 10  # 56->46 (0224), 57->47 (0324)

    # 4. Matching-set manager (rva_set), game_ptr (rva_game), struct stride (0x98/0x1D0), stage-done flag offset (0x2A/0x136)
    ms_aob = "48 8B 05 ?? ?? ?? ?? 48 8B 88 A0 00 00 00 48 8B 80 A8 00 00 00"
    rva_set = rva_game = stride = flag_off = None
    off_stage = 0xC
    for hit in pe.scan_aob(ms_aob, ".text"):
        chunk = pe.data[hit:hit + 0x70]
        # Must contain `add rcx, imm32` (48 81 C1 xx xx 00 00) AND `cmp dword ptr [rax+0xC], 0` (83 78 0C 00)
        m_stride = re.search(rb"\x48\x81\xc1(.{4})", chunk, re.S)
        m_game = re.search(rb"\x48\x8b\x15(.{4})\x48\x8b\x02\x83\x78\x0c\x00", chunk, re.S)
        if not m_stride or not m_game:
            continue
        cand_stride = struct.unpack("<I", m_stride.group(1))[0]
        if cand_stride not in (0x98, 0x1D0):
            continue
        # Extract flag_off from `movzx eax, byte ptr [rcx + off]` after game_ptr check
        tail = chunk[m_game.end():]
        m_f8 = re.search(rb"\x0f\xb6\x41(.)\xff\xc8", tail, re.S)
        m_f32 = re.search(rb"\x0f\xb6\x81(.{4})\xff\xc8", tail, re.S)
        if m_f8:
            flag_off = m_f8.group(1)[0]
        elif m_f32:
            flag_off = struct.unpack("<I", m_f32.group(1))[0]
        else:
            continue
        hit_rva, _ = pe.raw_to_rva(hit)
        assert hit_rva is not None
        rva_set = hit_rva + 7 + struct.unpack_from("<i", pe.data, hit + 3)[0]
        g_off_in_chunk = m_game.start()
        rva_game = (hit_rva + g_off_in_chunk) + 7 + struct.unpack("<i", m_game.group(1))[0]
        stride = cand_stride
        break
    if rva_set is None or rva_game is None or stride is None or flag_off is None:
        raise RuntimeError("BPL Loop: matching-set table / game_ptr not found")

    # 5. DancePlaySequence::onUpdate & MatchingDancePlaySequence::onUpdate
    _, mdp_xrefs = pe.find_rdata_string_xrefs(b"sequence::dance::MatchingDancePlaySequence::onUpdate\x00")
    if not mdp_xrefs:
        raise RuntimeError("BPL Skip: MatchingDancePlaySequence::onUpdate string xref not found")
    mdp_xr_rva, _ = pe.raw_to_rva(mdp_xrefs[0])
    assert mdp_xr_rva is not None
    mdp_rva = _find_pdata_func_start(pe, mdp_xr_rva)
    mdp_raw, _ = pe.rva_to_raw(mdp_rva)
    assert mdp_raw is not None

    _, hp_xrefs = pe.find_rdata_string_xrefs(b"HIGH_PRECISION_BEGIN_TICK\x00")
    dp_rva: int | None = None
    for xr in hp_xrefs:
        xr_rva, _ = pe.raw_to_rva(xr)
        assert xr_rva is not None
        fn = _find_pdata_func_start(pe, xr_rva)
        if fn != mdp_rva:
            dp_rva = fn
            break
    if dp_rva is None:
        raise RuntimeError("BPL Skip: DancePlaySequence::onUpdate not found")
    dp_raw, _ = pe.rva_to_raw(dp_rva)
    assert dp_raw is not None

    # Verify both start with exact 6-byte prologue: 48 8B C4 55 41 54 (mov rax,rsp; push rbp; push r12)
    want_prolog = b"\x48\x8B\xC4\x55\x41\x54"
    if pe.data[dp_raw:dp_raw + 6] != want_prolog or pe.data[mdp_raw:mdp_raw + 6] != want_prolog:
        raise RuntimeError("BPL Skip: unexpected onUpdate prologue bytes")

    # 6. advance_state(), io_state RVA, arkMDXGetStart IAT RVA
    adv_aob = "0F B7 41 2A 45 33 C9 4C 8B C1 89 14 C1 0F B7 41 2A 44 89 4C C1 04 0F B7 51 2A 41 0F B7 40 28 FF"
    adv_hits = pe.scan_aob(adv_aob, ".text")
    if len(adv_hits) != 1:
        raise RuntimeError(f"BPL Skip: expected 1 advance_state hit, found {len(adv_hits)}")
    adv_rva, _ = pe.raw_to_rva(adv_hits[0])
    assert adv_rva is not None

    io_aob = "4C 8B 1D ?? ?? ?? ?? B9 05 00 00 00 41 8B 93 98 04 00 00 C1 EA 07 80 E2 01"
    io_hits = pe.scan_aob(io_aob, ".text")
    io_rvas: set[int] = set()
    for ih in io_hits:
        ih_rva, _ = pe.raw_to_rva(ih)
        assert ih_rva is not None
        io_rvas.add(ih_rva + 7 + struct.unpack_from("<i", pe.data, ih + 3)[0])
    if len(io_rvas) != 1:
        raise RuntimeError(f"BPL Skip: expected 1 unique io_state RVA, found {[hex(x) for x in io_rvas]}")
    io_state_rva = next(iter(io_rvas))

    _, gs_xrefs = pe.find_rdata_string_xrefs(b"arkMDXGetStart\x00")
    if len(gs_xrefs) != 1:
        raise RuntimeError(f"BPL Skip: expected 1 arkMDXGetStart xref, found {len(gs_xrefs)}")
    gs_xr = gs_xrefs[0]
    # Next LEA RIP-rel within +16 bytes points to the .data function-pointer slot
    get_start_iat_rva: int | None = None
    for delta in range(7, 24):
        if pe.data[gs_xr + delta:gs_xr + delta + 3] == b"\x48\x8D\x05":
            slot_xr_rva, _ = pe.raw_to_rva(gs_xr + delta)
            assert slot_xr_rva is not None
            get_start_iat_rva = slot_xr_rva + 7 + struct.unpack_from("<i", pe.data, gs_xr + delta + 3)[0]
            break
    if get_start_iat_rva is None:
        raise RuntimeError("BPL Skip: arkMDXGetStart .data slot not found")

    # 7. Reserve 8 bytes in .data tail zero-padding for (hold_frames: u32, already_skipped: u32)
    d_sec = pe.sections[".data"]
    state_raw = (d_sec["rptr"] + d_sec["rsize"] - 16) & ~7
    if pe.data[state_raw:state_raw + 8] != b"\x00" * 8:
        raise RuntimeError("BPL Skip: .data tail zero-padding not available for 8-byte state")
    state_rva = d_sec["vaddr"] + (state_raw - d_sec["rptr"])

    # 8. Assemble shellcode + NVRAM strings inside `.bpl` section (bpl_sec_va)
    buf = bytearray()
    labels: dict[str, int] = {}
    fix_rel8: list[tuple[int, str]] = []
    fix_rel32_lbl: list[tuple[int, int, str]] = []
    fix_rip32_rva: list[tuple[int, int, int]] = []

    def mark(lbl: str) -> None:
        labels[lbl] = len(buf)

    def emit(b: bytes) -> None:
        buf.extend(b)

    def jcc8(op: int, lbl: str) -> None:
        buf.append(op)
        fix_rel8.append((len(buf), lbl))
        buf.append(0)

    def jmp32_rva(target_rva: int) -> None:
        buf.append(0xE9)
        pos = len(buf)
        buf.extend(b"\x00\x00\x00\x00")
        fix_rip32_rva.append((pos, len(buf), target_rva))

    def call32_rva(target_rva: int) -> None:
        buf.append(0xE8)
        pos = len(buf)
        buf.extend(b"\x00\x00\x00\x00")
        fix_rip32_rva.append((pos, len(buf), target_rva))

    def emit_rip32_rva(prefix: bytes, target_rva: int, suffix: bytes = b"") -> None:
        buf.extend(prefix)
        pos = len(buf)
        buf.extend(b"\x00\x00\x00\x00")
        buf.extend(suffix)
        fix_rip32_rva.append((pos, len(buf), target_rva))

    def emit_rip32_lbl(prefix: bytes, lbl: str, suffix: bytes = b"") -> None:
        buf.extend(prefix)
        pos = len(buf)
        buf.extend(b"\x00\x00\x00\x00")
        buf.extend(suffix)
        fix_rel32_lbl.append((pos, len(buf), lbl))

    def call_lbl(lbl: str) -> None:
        buf.append(0xE8)
        pos = len(buf)
        buf.extend(b"\x00\x00\x00\x00")
        fix_rel32_lbl.append((pos, len(buf), lbl))

    def jcc32(op2: int, lbl: str) -> None:
        buf.extend(bytes([0x0F, op2]))
        pos = len(buf)
        buf.extend(b"\x00\x00\x00\x00")
        fix_rel32_lbl.append((pos, len(buf), lbl))

    def jmp32_lbl(lbl: str) -> None:
        buf.append(0xE9)
        pos = len(buf)
        buf.extend(b"\x00\x00\x00\x00")
        fix_rel32_lbl.append((pos, len(buf), lbl))

    # --- Routine 1: bpl_loop_trampoline(rcx=this, edx=nextId) ---
    mark("bpl_loop")
    # cmp edx, ts_total ; jne passthrough
    emit(b"\x83\xFA" + bytes([ts_total]))
    jcc32(0x85, "loop_pass")

    # Save callee/arg regs (6 pushes = 48B + sub rsp, 0x38 = 104B -> 16B aligned after call; [rsp+0x20]=out_val)
    emit(b"\x51\x52\x53\x56\x57\x41\x54")  # push rcx, rdx, rbx, rsi, rdi, r12
    emit(b"\x48\x83\xEC\x38")              # sub rsp, 0x38

    # int val = 0; if (arkGetTestModeSettingsS32("/gameOptions/bpl_loop/current", &val) != 0 || val == 0) goto loop_restore
    emit(b"\xC7\x44\x24\x20\x00\x00\x00\x00")  # mov dword ptr [rsp+0x20], 0
    emit_rip32_lbl(b"\x48\x8D\x0D", "str_bpl_loop")
    emit(b"\x48\x8D\x54\x24\x20")              # lea rdx, [rsp+0x20]
    emit_rip32_rva(b"\xFF\x15", get_int_iat_rva)
    emit(b"\x85\xC0")
    jcc32(0x85, "loop_restore")                # jne loop_restore (error)
    emit(b"\x83\x7C\x24\x20\x00")              # cmp dword ptr [rsp+0x20], 0
    jcc32(0x84, "loop_restore")                # je loop_restore (OFF)

    # rax = **[rva_game]
    emit_rip32_rva(b"\x48\x8B\x05", rva_game)
    emit(b"\x48\x85\xC0")
    jcc32(0x84, "loop_restore")
    emit(b"\x48\x8B\x00")
    emit(b"\x48\x85\xC0")
    jcc32(0x84, "loop_restore")

    # if (*(int*)(rax + off_stage) < 1) goto loop_restore
    emit(b"\x83\x78" + bytes([off_stage, 1]))
    jcc32(0x8C, "loop_restore")

    # *(int*)(rax + off_stage) = 0
    emit(b"\xC7\x40" + bytes([off_stage]) + b"\x00\x00\x00\x00")

    # Rewrite saved edx on stack (rsp+0x38 + 4*8 = rsp+0x58) to ts_loop
    emit(b"\xC7\x44\x24\x58" + struct.pack("<I", ts_loop))

    # Resolve active matching-set name std::string at rax+0x60 (capacity at rax+0x78)
    # rbx = (*(u64*)(rax+0x78) >= 0x10) ? *(char**)(rax+0x60) : (char*)(rax+0x60)
    emit(b"\x48\x8D\x58\x60")              # lea rbx, [rax+0x60]
    emit(b"\x48\x83\x78\x78\x10")          # cmp qword ptr [rax+0x78], 0x10
    jcc8(0x72, "name_ready")               # jb name_ready
    emit(b"\x48\x8B\x1B")                  # mov rbx, [rbx]
    mark("name_ready")
    emit(b"\x48\x85\xDB")                  # test rbx, rbx
    jcc8(0x74, "loop_restore")
    emit(b"\x80\x3B\x00")                  # cmp byte ptr [rbx], 0
    jcc8(0x74, "loop_restore")

    # Scan matching-set vector: [rva_set]->(+0xA0 .. +0xA8), stride, strcmp(cur+0xC, rbx)
    emit_rip32_rva(b"\x48\x8B\x05", rva_set)
    emit(b"\x48\x85\xC0")
    jcc8(0x74, "loop_restore")
    emit(b"\x48\x8B\xB0\xA0\x00\x00\x00")  # mov rsi, [rax+0xA0] (cur)
    emit(b"\x4C\x8B\xA0\xA8\x00\x00\x00")  # mov r12, [rax+0xA8] (end)
    emit(b"\x48\x85\xF6")
    jcc8(0x74, "loop_restore")

    mark("set_loop")
    emit(b"\x49\x39\xF4")                  # cmp r12, rsi
    jcc8(0x76, "loop_restore")             # jbe loop_restore (cur >= end)
    # inline strcmp(rsi+0xC, rbx) using rdi, rcx, al, dl
    emit(b"\x48\x8D\x7E\x0C")              # lea rdi, [rsi+0xC]
    emit(b"\x48\x89\xD9")                  # mov rcx, rbx
    mark("cmp_ch")
    emit(b"\x8A\x07")                      # mov al, [rdi]
    emit(b"\x3A\x01")                      # cmp al, [rcx]
    jcc8(0x75, "set_next")                 # jne set_next
    emit(b"\x84\xC0")                      # test al, al
    jcc8(0x74, "set_found")                # je set_found
    emit(b"\x48\xFF\xC7\x48\xFF\xC1")      # inc rdi; inc rcx
    jcc8(0xEB, "cmp_ch")
    mark("set_found")
    # *(uint8_t*)(rsi + flag_off) = 0
    if flag_off < 0x80:
        emit(b"\xC6\x46" + bytes([flag_off, 0]))
    else:
        emit(b"\xC6\x86" + struct.pack("<I", flag_off) + b"\x00")
    jcc8(0xEB, "loop_restore")

    mark("set_next")
    emit(b"\x48\x81\xC6" + struct.pack("<I", stride))  # add rsi, stride
    jcc8(0xEB, "set_loop")

    mark("loop_restore")
    emit(b"\x48\x83\xC4\x38")
    emit(b"\x41\x5C\x5F\x5E\x5B\x5A\x59")  # pop r12, rdi, rsi, rbx, rdx, rcx
    mark("loop_pass")
    jmp32_rva(finish_rva)

    # Align to 16 bytes
    while len(buf) % 16:
        buf.append(0xCC)

    # --- Routine 2: bpl_skip_dp_stub (hooks DancePlaySequence::onUpdate) ---
    mark("skip_dp")
    # Save rcx, call bpl_skip_common(rcx, edx=7, r8d=8), restore rcx, run orig 6B, jmp dp+6
    emit(b"\x51\x48\x83\xEC\x20")          # push rcx; sub rsp, 0x20 (aligned!)
    emit(b"\xBA\x07\x00\x00\x00")          # mov edx, 7
    emit(b"\x41\xB8\x08\x00\x00\x00")      # mov r8d, 8
    call_lbl("skip_common")
    emit(b"\x48\x83\xC4\x20\x59")          # add rsp, 0x20; pop rcx
    emit(want_prolog)
    jmp32_rva(dp_rva + 6)

    while len(buf) % 16:
        buf.append(0xCC)

    # --- Routine 3: bpl_skip_mdp_stub (hooks MatchingDancePlaySequence::onUpdate) ---
    mark("skip_mdp")
    emit(b"\x51\x48\x83\xEC\x20")
    emit(b"\xBA\x0B\x00\x00\x00")          # mov edx, 11
    emit(b"\x41\xB8\x0C\x00\x00\x00")      # mov r8d, 12
    call_lbl("skip_common")
    emit(b"\x48\x83\xC4\x20\x59")
    emit(want_prolog)
    jmp32_rva(mdp_rva + 6)

    while len(buf) % 16:
        buf.append(0xCC)

    # --- Routine 4: skip_common(rcx=this, edx=expect_state, r8d=target_state) ---
    # Uses 8 bytes at state_rva: [0]=hold_frames (u32), [4]=already_skipped (u32)
    mark("skip_common")
    emit(b"\x53\x56\x57\x41\x54\x41\x55")  # 5 pushes (40B) + sub rsp, 0x30 (48B) -> 88B + 8B ret = 96B (16B aligned)
    emit(b"\x48\x83\xEC\x30")
    emit(b"\x48\x89\xCB")                  # mov rbx, rcx (this)
    emit(b"\x89\xD6")                      # mov esi, edx (expect_state)
    emit(b"\x89\xC7")                      # nop? no: mov r12d, r8d -> 45 89 C4
    buf[-2:] = b"\x45\x89\xC4"             # mov r12d, r8d (target_state)

    emit(b"\x48\x85\xDB")
    jcc32(0x84, "skip_ret")
    # cur_idx = *(u16*)(rbx + 0x92); if (cur_idx >= 0x20) ret
    emit(b"\x0F\xB7\x83\x92\x00\x00\x00")  # movzx eax, word ptr [rbx+0x92]
    emit(b"\x83\xF8\x20")
    jcc32(0x83, "skip_ret")
    # cur_state = *(u32*)(rbx + 0x68 + rax*8)
    emit(b"\x3B\x74\xC3\x68")              # cmp esi, dword ptr [rbx+rax*8+0x68]
    jcc8(0x74, "state_match")
    # Not in playing state: reset hold_frames and already_skipped to 0
    emit_rip32_rva(b"\x48\x8D\x05", state_rva)
    emit(b"\x48\xC7\x00\x00\x00\x00\x00")  # mov qword ptr [rax], 0
    jmp32_lbl("skip_ret")

    mark("state_match")
    # Check Service Menu toggle: arkGetTestModeSettingsS32("/gameOptions/bpl_skip/current", &val)
    emit(b"\xC7\x44\x24\x20\x00\x00\x00\x00")  # mov dword ptr [rsp+0x20], 0
    emit_rip32_lbl(b"\x48\x8D\x0D", "str_bpl_skip")
    emit(b"\x48\x8D\x54\x24\x20")              # lea rdx, [rsp+0x20]
    emit_rip32_rva(b"\xFF\x15", get_int_iat_rva)
    emit(b"\x85\xC0")
    jcc32(0x85, "skip_reset_hold")             # jne (error)
    emit(b"\x83\x7C\x24\x20\x00")              # cmp dword ptr [rsp+0x20], 0
    jcc32(0x84, "skip_reset_hold")             # je (OFF)

    # Poll P1 (0) and P2 (1) START via io_state bit 0 AND arkMDXGetStart(p, &b1, &b2)
    emit(b"\x31\xFF")                      # xor edi, edi (p = 0)
    mark("poll_player")
    emit(b"\x83\xFF\x02")
    jcc32(0x83, "skip_reset_hold")         # neither player holding START

    # Check io_state: rdx = [io_state_rva]; if (rdx) check ((*(u32*)(rdx+p*0x498+8) | *(u32*)(rdx+p*0x498+4)) & 1)
    emit_rip32_rva(b"\x48\x8B\x15", io_state_rva)
    emit(b"\x48\x85\xD2")
    jcc8(0x74, "try_get_start")
    emit(b"\x69\xC7\x98\x04\x00\x00")      # imul eax, edi, 0x498
    emit(b"\x8B\x4C\x02\x08")              # mov ecx, [rdx+rax+8]
    emit(b"\x0B\x4C\x02\x04")              # or  ecx, [rdx+rax+4]
    emit(b"\xF6\xC1\x01")                  # test cl, 1
    jcc8(0x75, "start_held")

    mark("try_get_start")
    emit_rip32_rva(b"\x48\x8B\x05", get_start_iat_rva)
    emit(b"\x48\x85\xC0")
    jcc8(0x74, "next_player")
    emit(b"\xC6\x44\x24\x20\x00")          # byte [rsp+0x20] = 0
    emit(b"\xC6\x44\x24\x21\x00")          # byte [rsp+0x21] = 0
    emit(b"\x89\xF9")                      # mov ecx, edi (player)
    emit(b"\x48\x8D\x54\x24\x20")          # lea rdx, [rsp+0x20]
    emit(b"\x4C\x8D\x44\x24\x21")          # lea r8,  [rsp+0x21]
    emit(b"\xFF\xD0")                      # call rax
    emit(b"\x8A\x44\x24\x20")
    emit(b"\x0A\x44\x24\x21")
    emit(b"\x84\xC0")
    jcc8(0x75, "start_held")
    mark("next_player")
    emit(b"\xFF\xC7")                      # inc edi
    jcc8(0xEB, "poll_player")

    mark("start_held")
    emit_rip32_rva(b"\x48\x8D\x05", state_rva)
    emit(b"\x83\x78\x04\x00")              # cmp dword ptr [rax+4], 0 (already_skipped)
    jcc8(0x75, "skip_ret")
    emit(b"\x8B\x08\xFF\xC1\x89\x08")      # mov ecx,[rax]; inc ecx; mov [rax],ecx
    emit(b"\x83\xF9\x18")                  # cmp ecx, 24 (~400ms at 60 FPS)
    jcc8(0x72, "skip_ret")
    emit(b"\xC7\x40\x04\x01\x00\x00\x00")  # already_skipped = 1
    emit(b"\x48\x8D\x4B\x68")              # lea rcx, [rbx+0x68]
    emit(b"\x44\x89\xE2")                  # mov edx, r12d (target_state)
    call32_rva(adv_rva)
    jcc8(0xEB, "skip_ret")

    mark("skip_reset_hold")
    emit_rip32_rva(b"\x48\x8D\x05", state_rva)
    emit(b"\xC7\x00\x00\x00\x00\x00")      # hold_frames = 0
    emit(b"\xC7\x40\x04\x00\x00\x00\x00")  # already_skipped = 0

    mark("skip_ret")
    emit(b"\x48\x83\xC4\x30")
    emit(b"\x41\x5D\x41\x5C\x5F\x5E\x5B\xC3")

    # Align & emit NVRAM path strings inside `.bpl`
    while len(buf) % 16:
        buf.append(0x00)
    mark("str_bpl_loop")
    emit(b"/gameOptions/bpl_loop/current\x00")
    while len(buf) % 16:
        buf.append(0x00)
    mark("str_bpl_skip")
    emit(b"/gameOptions/bpl_skip/current\x00")

    # Resolve all fixups
    for pos, lbl in fix_rel8:
        delta = labels[lbl] - (pos + 1)
        if not (-128 <= delta <= 127):
            raise RuntimeError(f"BPL Loop: rel8 overflow to {lbl}: {delta}")
        buf[pos] = delta & 0xFF
    for pos, next_pos, lbl in fix_rel32_lbl:
        struct.pack_into("<i", buf, pos, labels[lbl] - next_pos)
    for pos, next_pos, target_rva in fix_rip32_rva:
        struct.pack_into("<i", buf, pos, target_rva - (bpl_sec_va + next_pos))

    # Build the 3 hook patches in `.text` + 1 blob patch in `.bpl`
    loop_tramp_rva = bpl_sec_va + labels["bpl_loop"]
    skip_dp_rva = bpl_sec_va + labels["skip_dp"]
    skip_mdp_rva = bpl_sec_va + labels["skip_mdp"]

    call_loop_ena = b"\xE8" + struct.pack("<i", loop_tramp_rva - (leave_call_rva + 5))
    jmp_dp_ena = b"\xE9" + struct.pack("<i", skip_dp_rva - (dp_rva + 5)) + b"\x90"
    jmp_mdp_ena = b"\xE9" + struct.pack("<i", skip_mdp_rva - (mdp_rva + 5)) + b"\x90"

    print(
        f"  [BUILD] Service Menu BPL Loop & Skip Song: .bpl@0x{bpl_sec_va:X} ({len(buf)} B), "
        f"TS {ts_total}->{ts_loop}, stride=0x{stride:X}, flag=+0x{flag_off:X}"
    )

    entry = {
        "name": "Service Menu BPL Loop & Skip Song",
        "description": "Baked BPL Battle Loop + Hold-START Skip Song controlled live via TEST -> GAME OPTIONS.",
        "gameCode": "MDX",
        "type": "memory",
        "patches": [
            {
                "dllName": "gamemdx.dll",
                "offset": bpl_sec_raw,
                "dataDisabled": ("00" * len(buf)),
                "dataEnabled": buf.hex().upper(),
            },
            {
                "dllName": "gamemdx.dll",
                "offset": leave_call_raw,
                "dataDisabled": pe.data[leave_call_raw:leave_call_raw + 5].hex().upper(),
                "dataEnabled": call_loop_ena.hex().upper(),
            },
            {
                "dllName": "gamemdx.dll",
                "offset": dp_raw,
                "dataDisabled": want_prolog.hex().upper(),
                "dataEnabled": jmp_dp_ena.hex().upper(),
            },
            {
                "dllName": "gamemdx.dll",
                "offset": mdp_raw,
                "dataDisabled": want_prolog.hex().upper(),
                "dataEnabled": jmp_mdp_ena.hex().upper(),
            },
        ],
    }
    meta = {
        "bpl_sec_va": bpl_sec_va,
        "bpl_sec_raw": bpl_sec_raw,
        "bpl_len": len(buf),
        "loop_rva": loop_tramp_rva,
        "skip_common_rva": bpl_sec_va + labels["skip_common"],
        "get_int_iat_rva": get_int_iat_rva,
        "get_start_iat_rva": get_start_iat_rva,
        "finish_rva": finish_rva,
        "adv_rva": adv_rva,
        "rva_game": rva_game,
        "rva_set": rva_set,
        "io_state_rva": io_state_rva,
        "state_rva": state_rva,
        "ts_total": ts_total,
        "ts_loop": ts_loop,
        "stride": stride,
        "flag_off": flag_off,
        "off_stage": off_stage,
    }
    return entry, meta


def verify_bpl_loop_live_x64(pe: PEImage, baked_buf: bytearray, meta: dict[str, int]) -> int:
    """
    Execute the baked `bpl_loop` and `skip_common` shellcode live on x64 CPU
    via VirtualAlloc with mock callbacks/structs to verify 6/6 scenarios.
    """
    import ctypes

    img_size = meta["bpl_sec_va"] + 0x10000
    k32 = ctypes.windll.kernel32
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
    k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]

    base = k32.VirtualAlloc(None, img_size, 0x3000, 0x40)
    if not base:
        raise RuntimeError("BPL Loop live test: VirtualAlloc failed")

    try:
        # Copy `.bpl` section
        bpl_bytes = bytes(baked_buf[meta["bpl_sec_raw"]:meta["bpl_sec_raw"] + meta["bpl_len"]])
        ctypes.memmove(base + meta["bpl_sec_va"], bpl_bytes, len(bpl_bytes))

        # Mock finish() stub at finish_rva: stores edx into [mock_out] and returns 0
        # Actually use a CFUNCTYPE callback and place `mov rax, imm64; jmp rax` at finish_rva & adv_rva
        toggle_vals = {"/gameOptions/bpl_loop/current": 0, "/gameOptions/bpl_skip/current": 0}
        captured = {"finish_next": -1, "adv_target": -1, "start_pressed": 0}

        GET_INT_T = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int32))
        GET_START_T = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_int32, ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_uint8))
        FINISH_T = ctypes.CFUNCTYPE(None, ctypes.c_uint64, ctypes.c_uint32)
        ADV_T = ctypes.CFUNCTYPE(None, ctypes.c_uint64, ctypes.c_uint32)

        @GET_INT_T
        def mock_get_int(path_b: bytes, out_ptr) -> int:
            key = path_b.decode("ascii")
            if key not in toggle_vals:
                return 1
            out_ptr[0] = toggle_vals[key]
            return 0

        @GET_START_T
        def mock_get_start(player: int, b1, b2) -> int:
            if player == 0 and captured["start_pressed"]:
                b1[0] = 1
            return 0

        @FINISH_T
        def mock_finish(_this: int, next_id: int) -> None:
            captured["finish_next"] = next_id

        @ADV_T
        def mock_adv(_sm: int, tgt: int) -> None:
            captured["adv_target"] = tgt

        def write_abs_jmp(rva: int, fn_ptr: int) -> None:
            stub = b"\x48\xB8" + struct.pack("<Q", fn_ptr) + b"\xFF\xE0"
            ctypes.memmove(base + rva, stub, len(stub))

        write_abs_jmp(meta["finish_rva"], ctypes.cast(mock_finish, ctypes.c_void_p).value)
        write_abs_jmp(meta["adv_rva"], ctypes.cast(mock_adv, ctypes.c_void_p).value)
        ctypes.memmove(base + meta["get_int_iat_rva"], struct.pack("<Q", ctypes.cast(mock_get_int, ctypes.c_void_p).value), 8)
        ctypes.memmove(base + meta["get_start_iat_rva"], struct.pack("<Q", ctypes.cast(mock_get_start, ctypes.c_void_p).value), 8)

        # Build mock game struct + set_mgr vector
        game_obj = (ctypes.c_uint8 * 0x100)()
        game_ptr_holder = ctypes.c_uint64(ctypes.addressof(game_obj))
        ctypes.memmove(base + meta["rva_game"], struct.pack("<Q", ctypes.addressof(game_ptr_holder)), 8)

        # Small-string name "SET_A\0" at game_obj + 0x60, capacity 0x0F at +0x78
        name_b = b"SET_A\x00"
        ctypes.memmove(ctypes.addressof(game_obj) + 0x60, name_b, len(name_b))
        ctypes.memmove(ctypes.addressof(game_obj) + 0x78, struct.pack("<Q", 0x0F), 8)

        stride = meta["stride"]
        vec_buf = (ctypes.c_uint8 * (stride * 2))()
        ctypes.memmove(ctypes.addressof(vec_buf) + 0x0C, b"OTHER\x00", 6)
        ctypes.memmove(ctypes.addressof(vec_buf) + stride + 0x0C, name_b, len(name_b))
        set_mgr = (ctypes.c_uint8 * 0xC0)()
        ctypes.memmove(ctypes.addressof(set_mgr) + 0xA0, struct.pack("<Q", ctypes.addressof(vec_buf)), 8)
        ctypes.memmove(ctypes.addressof(set_mgr) + 0xA8, struct.pack("<Q", ctypes.addressof(vec_buf) + stride * 2), 8)
        ctypes.memmove(base + meta["rva_set"], struct.pack("<Q", ctypes.addressof(set_mgr)), 8)

        loop_fn = ctypes.CFUNCTYPE(None, ctypes.c_uint64, ctypes.c_uint32)(base + meta["loop_rva"])

        # Test 1: bpl_loop=0 (OFF), stage=1 -> finish receives ts_total, stage & flag untouched
        toggle_vals["/gameOptions/bpl_loop/current"] = 0
        ctypes.memmove(ctypes.addressof(game_obj) + meta["off_stage"], struct.pack("<i", 1), 4)
        vec_buf[stride + meta["flag_off"]] = 1
        captured["finish_next"] = -1
        loop_fn(0x1234, meta["ts_total"])
        assert captured["finish_next"] == meta["ts_total"], f"Test 1 failed: {captured}"
        assert vec_buf[stride + meta["flag_off"]] == 1

        # Test 2: bpl_loop=1 (ON), stage=1 -> finish receives ts_loop, stage=0, flag=0
        toggle_vals["/gameOptions/bpl_loop/current"] = 1
        captured["finish_next"] = -1
        loop_fn(0x1234, meta["ts_total"])
        assert captured["finish_next"] == meta["ts_loop"], f"Test 2 failed: {captured}"
        stage_after = struct.unpack_from("<i", bytes(game_obj), meta["off_stage"])[0]
        assert stage_after == 0, f"Test 2 stage not reset: {stage_after}"
        assert vec_buf[stride + meta["flag_off"]] == 0, "Test 2 matching-set flag not cleared"

        # Test 3: bpl_loop=1 (ON), stage=0 -> finish receives ts_total (does not loop on stage 0)
        captured["finish_next"] = -1
        loop_fn(0x1234, meta["ts_total"])
        assert captured["finish_next"] == meta["ts_total"], f"Test 3 failed: {captured}"

        # Test 4-6: skip_common(this, expect_state=7, target_state=8)
        skip_fn = ctypes.CFUNCTYPE(None, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32)(base + meta["skip_common_rva"])
        seq_obj = (ctypes.c_uint8 * 0x100)()
        ctypes.memmove(ctypes.addressof(seq_obj) + 0x92, struct.pack("<H", 0), 2)
        ctypes.memmove(ctypes.addressof(seq_obj) + 0x68, struct.pack("<I", 7), 4)

        # Test 4: bpl_skip=0 (OFF), START held 30 frames -> never skips
        toggle_vals["/gameOptions/bpl_skip/current"] = 0
        captured["start_pressed"] = 1
        captured["adv_target"] = -1
        for _ in range(30):
            skip_fn(ctypes.addressof(seq_obj), 7, 8)
        assert captured["adv_target"] == -1, "Test 4 failed: skipped when OFF"

        # Test 5: bpl_skip=1 (ON), START held 23 frames -> not yet skipped
        toggle_vals["/gameOptions/bpl_skip/current"] = 1
        for _ in range(23):
            skip_fn(ctypes.addressof(seq_obj), 7, 8)
        assert captured["adv_target"] == -1, "Test 5 failed: skipped too early"

        # Test 6: 24th frame -> calls advance_state(seq+0x68, 8)
        skip_fn(ctypes.addressof(seq_obj), 7, 8)
        assert captured["adv_target"] == 8, f"Test 6 failed: {captured}"
        return 6
    finally:
        k32.VirtualFree(base, 0, 0x8000)


# ---------------------------------------------------------------------------
# Subcommand: setup-service-menu (add SOUND/INPUT/RENDER/BOMB + BPL UI to XMLs)
# ---------------------------------------------------------------------------

SERVICE_MENU_OFFSET_ITEMS: list[tuple[str, str, int, int, int, tuple[str, ...] | None]] = [
    ("        SOUND OFFSET", "sound", 87, -500, 500, None),
    ("        INPUT OFFSET", "input", 28, -500, 500, None),
    ("        RENDER OFFSET", "render", 36, -500, 500, None),
    ("        BOMB FRAME OFFSET", "bomb", 1, -50, 50, None),
    ("        BPL BATTLE LOOP", "bpl_loop", 0, 0, 1, ("OFF", "ON")),
    ("        HOLD START SKIP SONG", "bpl_skip", 0, 0, 1, ("OFF", "ON")),
]


def _backup_once(path: Path) -> bool:
    bak = path.with_name(path.name + ".orig.bak")
    if not bak.exists():
        shutil.copy2(path, bak)
        return True
    return False


def _validate_shiftjis_xml(raw_bytes: bytes, label: str) -> None:
    txt = raw_bytes.decode("cp932")
    # Konami testmodelayout*.xml files start with a Shift-JIS comment before <?xml ...?>
    decl = txt.find("<?xml")
    xml_body = txt[decl:] if decl != -1 else txt
    # ET parses UTF-8/Unicode strings if encoding attribute isn't conflicting with str input
    xml_body = re.sub(r'encoding="[^"]+"', 'encoding="UTF-8"', xml_body, count=1)
    ET.fromstring(xml_body.encode("utf-8"))


def _patch_testmodelayout(path: Path) -> str:
    raw = path.read_bytes()
    eol = "\r\n" if b"\r\n" in raw else "\n"
    txt = raw.decode("cp932")
    g0 = txt.find("<gameOptions>")
    if g0 == -1:
        return "skip (no <gameOptions>)"
    g1 = txt.find("</gameOptions>", g0) + len("</gameOptions>")
    block = txt[g0:g1]

    missing_items = [
        it for it in SERVICE_MENU_OFFSET_ITEMS
        if f'<name __type="str">{it[1]}</name>' not in block
    ]
    if not missing_items:
        return "already patched"

    # Match <itemCount> and <itemCursor>
    mc = re.search(r'(<itemCount __type="s32">)(\d+)(</itemCount>)', block)
    mr = re.search(r'(<itemCursor __type="s32">)(\d+)(</itemCursor>)', block)
    if not mc or not mr:
        raise RuntimeError(f"{path.name}: missing <itemCount> or <itemCursor> in <gameOptions>")
    old_count = int(mc.group(2))
    old_cursor = int(mr.group(2))

    # Locate all <itemN>...</itemN> inside <gameOptions><list>
    item_rx = re.compile(r'([ \t]*)<item(\d+)>(.*?)</item\2>', re.S)
    items = list(item_rx.finditer(block))
    if len(items) != old_count:
        raise RuntimeError(f"{path.name}: <itemCount>={old_count} != parsed items ({len(items)})")

    factset_idx: int | None = None
    for idx, m in enumerate(items):
        if int(m.group(2)) != idx:
            raise RuntimeError(f"{path.name}: non-sequential item{m.group(2)} at index {idx}")
        if '<action __type="str">factset</action>' in m.group(3):
            factset_idx = idx
            break
    if factset_idx is None or factset_idx == 0:
        raise RuntimeError(f"{path.name}: could not find factset item in <gameOptions>")

    prev_y_m = re.search(r'<positionY __type="s32">(\d+)</positionY>', items[factset_idx - 1].group(3))
    if not prev_y_m:
        raise RuntimeError(f"{path.name}: could not read positionY of item{factset_idx - 1}")
    prev_y = int(prev_y_m.group(1))
    indent = items[factset_idx].group(1)

    # Build the missing items right before factset, spaced by +2 Y
    n_add = len(missing_items)
    y_shift = n_add * 2
    inserted_chunks: list[str] = []
    for k, (lbl, name, _f, _mn, _mx, val_labels) in enumerate(missing_items):
        item_num = factset_idx + k
        pos_y = prev_y + (k + 1) * 2
        sel_lines = [
            f"{indent}  <selected>",
            f'{indent}    <action __type="str">value</action>',
            f'{indent}    <name __type="str">{name}</name>',
        ]
        if val_labels:
            for vi, vtxt in enumerate(val_labels):
                sel_lines.append(f'{indent}    <value{vi} __type="str">{vtxt}</value{vi}>')
        sel_lines.append(f"{indent}  </selected>")
        chunk = eol.join([
            f"{indent}<item{item_num}>",
            f'{indent}  <label __type="str">{lbl}</label>',
            f'{indent}  <align __type="str">left</align>',
            f'{indent}  <positionX __type="s32">31</positionX>',
            f'{indent}  <positionY __type="s32">{pos_y}</positionY>',
            *sel_lines,
            f"{indent}</item{item_num}>",
        ])
        inserted_chunks.append(chunk)

    # Rebuild trailing items (factset..end): renumber item{j} -> item{j+4} and shift positionY by +8
    tail_start = items[factset_idx].start()
    tail_end = items[-1].end()
    rebuilt_tail_parts: list[str] = []
    prev_pos = tail_start
    for idx in range(factset_idx, len(items)):
        m = items[idx]
        rebuilt_tail_parts.append(block[prev_pos:m.start()])
        new_num = idx + n_add
        body = re.sub(
            r'(<positionY __type="s32">)(\d+)(</positionY>)',
            lambda ym: f"{ym.group(1)}{int(ym.group(2)) + y_shift}{ym.group(3)}",
            m.group(3),
            count=1,
        )
        rebuilt_tail_parts.append(f"{m.group(1)}<item{new_num}>{body}</item{new_num}>")
        prev_pos = m.end()
    rebuilt_tail_parts.append(block[prev_pos:tail_end])

    new_block = (
        block[:tail_start]
        + eol.join(inserted_chunks)
        + eol
        + "".join(rebuilt_tail_parts)
        + block[tail_end:]
    )
    new_block = re.sub(
        r'(<itemCount __type="s32">)\d+(</itemCount>)',
        rf"\g<1>{old_count + n_add}\g<2>",
        new_block,
        count=1,
    )
    new_block = re.sub(
        r'(<itemCursor __type="s32">)\d+(</itemCursor>)',
        rf"\g<1>{old_cursor + n_add}\g<2>",
        new_block,
        count=1,
    )

    new_txt = txt[:g0] + new_block + txt[g1:]
    new_raw = new_txt.encode("cp932")
    _validate_shiftjis_xml(new_raw, path.name)
    _backup_once(path)
    path.write_bytes(new_raw)
    return f"patched (items {old_count}->{old_count + n_add}, cursor {old_cursor}->{old_cursor + n_add}, Y={prev_y + 2}..{prev_y + y_shift})"


def _patch_testmode_v(path: Path) -> str:
    raw = path.read_bytes()
    eol = "\r\n" if b"\r\n" in raw else "\n"
    txt = raw.decode("cp932")
    g0 = txt.find("<gameOptions>")
    if g0 == -1:
        raise RuntimeError(f"{path}: missing <gameOptions>")
    g1 = txt.find("</gameOptions>", g0)
    if g1 == -1:
        raise RuntimeError(f"{path}: missing </gameOptions>")
    block = txt[g0:g1]
    missing_items = [it for it in SERVICE_MENU_OFFSET_ITEMS if f"<{it[1]}>" not in block]
    if not missing_items:
        return "already patched"

    chunks: list[str] = []
    for _lbl, name, factory, vmin, vmax, val_labels in missing_items:
        lines = [
            f"    <{name}>",
            f'      <factory __type="s32">{factory}</factory>',
            f'      <current __type="s32">{factory}</current>',
        ]
        if not val_labels:
            lines.append(f'      <min __type="s32">{vmin}</min>')
        lines.extend([
            f'      <max __type="s32">{vmax}</max>',
            f"    </{name}>",
        ])
        chunks.append(eol.join(lines))
    # Insert right before the closing "  </gameOptions>" line
    line_start = txt.rfind("\n", 0, g1) + 1
    new_txt = txt[:line_start] + eol.join(chunks) + eol + txt[line_start:]
    # Bump <version> so arkmdxp4.dll auto-reseeds /dev/nvram/testmode-v.xml on next boot
    new_txt = re.sub(
        r'(<version __type="s32">)(\d+)(</version>)',
        lambda vm: f"{vm.group(1)}{int(vm.group(2)) + 1}{vm.group(3)}",
        new_txt,
        count=1,
    )
    new_raw = new_txt.encode("cp932")
    _validate_shiftjis_xml(new_raw, path.name)
    _backup_once(path)
    path.write_bytes(new_raw)
    return f"patched (+{'/'.join(it[1] for it in missing_items)})"


def cmd_setup_service_menu(target_dir: Path) -> int:
    print(f"=== Setting up Service Menu Offset UI in {target_dir} ===")
    layout_dir = target_dir / "arkdata" / "ark" / "xml"
    layouts = sorted(layout_dir.glob("testmodelayout*.xml"))
    if not layouts:
        print(f"Error: no testmodelayout*.xml found in {layout_dir}", file=sys.stderr)
        return 1
    for lf in layouts:
        if lf.name.endswith(".orig.bak"):
            continue
        status = _patch_testmodelayout(lf)
        print(f"  [XML] {lf.relative_to(target_dir)}: {status}")

    tv_path = target_dir / "prop" / "testmode-v.xml"
    if not tv_path.is_file():
        print(f"Error: {tv_path} not found", file=sys.stderr)
        return 1
    tv_status = _patch_testmode_v(tv_path)
    print(f"  [XML] {tv_path.relative_to(target_dir)}: {tv_status}")

    # Back up and recreate empty conf/nvram once so AVS2/bootstrap.xml seeds
    # /dev/nvram/testmode-v.xml fresh from the updated prop/testmode-v.xml.
    nv_dir = target_dir / "conf" / "nvram"
    nv_bak = target_dir / "conf" / "nvram.orig.bak"
    if nv_dir.is_dir() and any(nv_dir.iterdir()) and not nv_bak.exists():
        nv_dir.rename(nv_bak)
        nv_dir.mkdir(parents=True, exist_ok=True)
        print(f"  [NVRAM] Backed up conf/nvram -> conf/nvram.orig.bak and created fresh empty conf/nvram")
    elif nv_bak.exists():
        # If prop/testmode-v.xml gained new keys (e.g. bpl_loop/bpl_skip), clear only
        # cached testmode-v.{xml,crc} inside conf/nvram/0..3 so AVS2 re-seeds them
        # without losing ea3-config.xml or bookkeeping.
        if tv_status.startswith("patched"):
            removed_nv = 0
            for nv_file in list(nv_dir.glob("*/testmode-v.xml")) + list(nv_dir.glob("*/testmode-v.crc")):
                nv_file.unlink()
                removed_nv += 1
            print(f"  [NVRAM] Cleared {removed_nv} cached testmode-v file(s) in conf/nvram/* so AVS2 re-seeds new keys")
        else:
            print(f"  [NVRAM] conf/nvram.orig.bak already exists (left conf/nvram untouched)")

    print(
        "\nDone! Next steps:\n"
        "  1. In Spice2x Patch Manager, turn ON 'Service Menu Offset Adjustments'\n"
        "     and turn OFF 'Use Offset Mods Below' / 'Use Input/Render/Bomb Offset Mod Below'.\n"
        "  2. Boot DDR WORLD (AVS2 automatically seeds fresh NVRAM from prop/testmode-v.xml)\n"
        "     and open TEST -> GAME OPTIONS to adjust SOUND / INPUT / RENDER / BOMB FRAME OFFSET live!"
    )
    return 0


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def print_usage() -> None:
    print(__doc__.strip())


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] in ("-h", "--help", "help"):
        print_usage()
        return 0

    cmd = argv[1].lower()
    if cmd == "inspect" and len(argv) == 3:
        return cmd_inspect(Path(argv[2]))
    if cmd == "verify" and len(argv) == 4:
        return cmd_verify(Path(argv[2]), Path(argv[3]))
    if cmd == "enrich" and len(argv) >= 4:
        args = argv[2:]
        extra_splits: dict[str, tuple[int, int, int, int, int]] | None = None
        with_spice_offsets = False
        with_timing_windows = False
        if "--with-spice-offsets" in args:
            with_spice_offsets = True
            args.remove("--with-spice-offsets")
        if "--with-timing-windows" in args:
            with_timing_windows = True
            args.remove("--with-timing-windows")
        if "--extra-splits" in args:
            si = args.index("--extra-splits")
            raw_sp = json.loads(Path(args[si + 1]).read_text(encoding="utf-8"))
            extra_splits = {k: tuple(int(x) for x in v) for k, v in raw_sp.items()}  # type: ignore[misc]
            args = args[:si] + args[si + 2:]
        out_p = Path(args[2]) if len(args) >= 3 else None
        return cmd_enrich(
            Path(args[0]),
            Path(args[1]),
            out_p,
            extra_splits=extra_splits,
            with_spice_offsets=with_spice_offsets,
            with_timing_windows=with_timing_windows,
        )
    if cmd == "bake" and len(argv) >= 3:
        args = argv[2:]
        patch_json_arg: Path | None = None
        extra_splits_bake: dict[str, tuple[int, int, int, int, int]] | None = None
        if "--patch-json" in args:
            pi = args.index("--patch-json")
            patch_json_arg = Path(args[pi + 1])
            args = args[:pi] + args[pi + 2:]
        if "--extra-splits" in args:
            si = args.index("--extra-splits")
            raw_sp = json.loads(Path(args[si + 1]).read_text(encoding="utf-8"))
            extra_splits_bake = {k: tuple(int(x) for x in v) for k, v in raw_sp.items()}  # type: ignore[misc]
            args = args[:si] + args[si + 2:]
        return cmd_bake(Path(args[0]), patch_json=patch_json_arg, extra_splits=extra_splits_bake)
    if cmd == "setup-service-menu" and len(argv) == 3:
        return cmd_setup_service_menu(Path(argv[2]))
    if cmd == "port" and len(argv) >= 5:
        args = argv[2:]
        version_override = None
        if "--version" in args:
            vi = args.index("--version")
            version_override = args[vi + 1]
            args = args[:vi] + args[vi + 2:]
        old_dir, old_json, new_dir = Path(args[0]), Path(args[1]), Path(args[2])
        out_path = Path(args[3]) if len(args) >= 4 else None
        return cmd_port(old_dir, old_json, new_dir, out_path, version_override)

    print_usage()
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
