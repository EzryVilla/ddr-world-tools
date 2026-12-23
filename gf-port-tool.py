#!/usr/bin/env python3
"""
gf-port-tool.py — Standalone DDR GRAND FREE (gf) -> DDR WORLD (MDX) song porter.

Ports songs directly into a DDR WORLD installation without requiring
ddr-world-universal-modpack (LayeredFS / ddr_world_hook.dll):
  - Synthesizes DDR WORLD musicdb.xml entries (adds required <limited_ary>,
    strips A3-only/incompatible tags, enforces psmap length limits) and repacks
    data/arc/startup.arc (64-byte aligned).
  - Copies per-song SSQ (base + split _1.._5.ssq), XACT audio (.xwb/.xsb),
    512x512 jacket (_jk.arc), and optionally .mp4 background movies.
  - Converts each song's lossless 512x512 _jk.png into a stock-spec 192x192
    DXT1 (BC1) _tn.dds (18,560 bytes exact) via Windows built-in .NET
    System.Drawing + inline C# BC1 encoder (zero pip/external deps) and
    repacks data/arc/thumbnail/jacket_thumbnails_ja_<series>.arc.
  - Verifies every declared diffLv slot against actual SSQ type-3 chunks before
    modifying any game archives (prevents ME1529 boot corruption errors).

Usage:
  python gf-port-tool.py list [--gf <gf_contents>] [--world <world_dir>]
  python gf-port-tool.py port --songs gien [--copy-movies] [--dry-run]
  python gf-port-tool.py port --all [--copy-movies] [--skip-splits] [--dry-run]
"""

from __future__ import annotations

import argparse
import collections
import importlib.util
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

DEFAULT_GF_DIR = r"C:\Program Files (x86)\DDR GRAND FREE Launcher\gf\contents"
DEFAULT_WORLD_DIR = r"D:\MDX-003-2026032400"
DEFAULT_PLUGIN_DIR = r"d:\code\New folder\mdx-3.2.3-fork"
DEFAULT_FFMPEG_PATHS = [
    r"C:\Program Files\HakuNeko Desktop\ffmpeg.exe",
]
MASTERLIST_URL = "https://zenius-i-vanisher.com/ddrmasterlist.txt"

ARC_MAGIC = 0x19751120
ARC_VERSION = 1
ARC_COMP_NONE = 0
ARC_ALIGN = 64

MAX_TEXT_BYTES = 127
THUMBNAIL_SIZE = 192
THUMBNAIL_DDS_LEN = 18560

# Slot index (0..9) -> expected SSQ type-3 param2 chart code & level (1..5)
SLOT_CHART_CODES: List[Tuple[int, int, str]] = [
    (0x0414, 1, "SP Beginner"),
    (0x0114, 2, "SP Basic"),
    (0x0214, 3, "SP Difficult"),
    (0x0314, 4, "SP Expert"),
    (0x0614, 5, "SP Challenge"),
    (0x0418, 1, "DP Beginner"),
    (0x0118, 2, "DP Basic"),
    (0x0218, 3, "DP Difficult"),
    (0x0318, 4, "DP Expert"),
    (0x0618, 5, "DP Challenge"),
]


# ---------------------------------------------------------------------------
# Konami LZ77 + ARC v1 reader/writer (64-byte aligned)
# ---------------------------------------------------------------------------


def lz77_decompress(data: bytes) -> bytes:
    """Decompress a Konami LZ77 stream (4096-byte sliding window)."""
    if not data:
        return b""
    out = bytearray()
    window = bytearray(0x1000)
    wpos = 0
    i = 0
    n = len(data)
    while i < n:
        flags = data[i]
        i += 1
        for bit in range(8):
            if i >= n:
                return bytes(out)
            if (flags >> bit) & 1:
                b = data[i]
                i += 1
                out.append(b)
                window[wpos] = b
                wpos = (wpos + 1) & 0xFFF
            else:
                if i + 1 >= n:
                    return bytes(out)
                w = (data[i] << 8) | data[i + 1]
                i += 2
                if w == 0:
                    return bytes(out)
                dist = w >> 4
                length = (w & 0x0F) + 3
                src = (wpos - dist) & 0xFFF
                for _ in range(length):
                    b = window[src & 0xFFF]
                    out.append(b)
                    window[wpos] = b
                    wpos = (wpos + 1) & 0xFFF
                    src += 1
    return bytes(out)


def read_arc(arc_path: Path) -> Dict[str, bytes]:
    """Load all members from an ARC v1 archive into {member_path: raw_bytes}."""
    buf = arc_path.read_bytes()
    if len(buf) < 16:
        raise ValueError(f"{arc_path}: file too small ({len(buf)} B)")
    magic, _ver, count, _comp = struct.unpack_from("<IIII", buf, 0)
    if magic != ARC_MAGIC:
        raise ValueError(f"{arc_path}: bad ARC magic 0x{magic:08X}")

    members: Dict[str, bytes] = {}
    for idx in range(count):
        str_off, data_off, unp_sz, pk_sz = struct.unpack_from("<IIII", buf, 16 + idx * 16)
        end_str = buf.find(b"\x00", str_off)
        name = buf[str_off:end_str].decode("utf-8", errors="strict")
        blob = buf[data_off : data_off + pk_sz]
        if pk_sz != unp_sz:
            blob = lz77_decompress(blob)
            if len(blob) != unp_sz:
                raise ValueError(
                    f"{arc_path}::{name}: decompressed {len(blob)} B != expected {unp_sz} B"
                )
        members[name] = blob
    return members


def write_arc_uncompressed(arc_path: Path, members: Dict[str, bytes]) -> int:
    """
    Write name-sorted members as an uncompressed, 64-byte-aligned ARC v1
    (matches ddr-world-universal-modpack's core/art/arcpack.rs layout).
    """
    def align_up(v: int) -> int:
        return (v + ARC_ALIGN - 1) & ~(ARC_ALIGN - 1)

    sorted_items = sorted(members.items(), key=lambda kv: kv[0])
    count = len(sorted_items)
    str_cursor = 16 + count * 16
    str_offsets: List[int] = []
    name_bytes: List[bytes] = []
    for name, _ in sorted_items:
        nb = name.encode("utf-8") + b"\x00"
        str_offsets.append(str_cursor)
        name_bytes.append(nb)
        str_cursor += len(nb)

    data_start = align_up(str_cursor)
    data_cursor = data_start
    data_offsets: List[int] = []
    for _, blob in sorted_items:
        data_offsets.append(data_cursor)
        data_cursor = align_up(data_cursor + len(blob))

    out = bytearray(data_cursor)
    struct.pack_into("<IIII", out, 0, ARC_MAGIC, ARC_VERSION, count, ARC_COMP_NONE)
    for i, (_, blob) in enumerate(sorted_items):
        sz = len(blob)
        struct.pack_into("<IIII", out, 16 + i * 16, str_offsets[i], data_offsets[i], sz, sz)
    pos = 16 + count * 16
    for nb in name_bytes:
        out[pos : pos + len(nb)] = nb
        pos += len(nb)
    for i, (_, blob) in enumerate(sorted_items):
        off = data_offsets[i]
        out[off : off + len(blob)] = blob

    arc_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = arc_path.with_suffix(arc_path.suffix + ".tmp")
    tmp_path.write_bytes(out)
    os.replace(tmp_path, arc_path)
    return len(out)


# ---------------------------------------------------------------------------
# SSQ chart validation
# ---------------------------------------------------------------------------


def ssq_chart_codes(ssq_path: Path) -> Set[int]:
    """Return the set of type-3 chart param2 codes in an SSQ file."""
    data = ssq_path.read_bytes()
    codes: Set[int] = set()
    i = 0
    n = len(data)
    while i + 12 <= n:
        length, ctype, param2 = struct.unpack_from("<IHH", data, i)
        if length == 0 or param2 == 0xFFFF:
            break
        if length < 12 or i + length > n:
            break
        if ctype == 3:
            codes.add(param2)
        i += length
    return codes


def verify_song_ssqs(ssq_dir: Path, basename: str, diff_lv: List[int]) -> Tuple[List[Path], List[str]]:
    """
    Find all SSQ files for `basename` in `ssq_dir` and verify every declared
    non-zero diffLv slot has a matching type-3 chart chunk.
    Returns (ssq_files, errors).
    """
    base_file = ssq_dir / f"{basename}.ssq"
    split_files = [ssq_dir / f"{basename}_{k}.ssq" for k in range(1, 6)]
    present_files = ([base_file] if base_file.is_file() else []) + [
        p for p in split_files if p.is_file()
    ]
    if not present_files:
        return [], [f"no SSQ files found for {basename}"]

    base_codes = ssq_chart_codes(base_file) if base_file.is_file() else set()
    split_codes = {
        k: ssq_chart_codes(ssq_dir / f"{basename}_{k}.ssq")
        for k in range(1, 6)
        if (ssq_dir / f"{basename}_{k}.ssq").is_file()
    }

    errors: List[str] = []
    for slot_idx, lv in enumerate(diff_lv):
        if lv == 0:
            continue
        code, level, label = SLOT_CHART_CODES[slot_idx]
        # For GF split songs, check exact _{level}.ssq first, then base.ssq
        in_split = code in split_codes.get(level, set())
        in_base = code in base_codes
        if not (in_split or in_base):
            errors.append(f"missing {label} (0x{code:04X}) for {basename}")
    return present_files, errors


# ---------------------------------------------------------------------------
# Built-in Windows .NET System.Drawing + C# BC1 (DXT1) thumbnail generator
# ---------------------------------------------------------------------------

PS_BC1_SCRIPT = r"""
param([string]$ManifestPath)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$csharp = @"
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;

public static class Bc1Thumb {
    private const int SIZE = 192;
    private const int DDS_HEADER_LEN = 128;
    private const int BC1_PAYLOAD_LEN = (SIZE / 4) * (SIZE / 4) * 8; // 18432

    private static ushort ToRgb565(int r, int g, int b) {
        if (r < 0) r = 0; else if (r > 255) r = 255;
        if (g < 0) g = 0; else if (g > 255) g = 255;
        if (b < 0) b = 0; else if (b > 255) b = 255;
        return (ushort)(((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3));
    }

    private static void Expand565(ushort c, out int r, out int g, out int b) {
        int r5 = (c >> 11) & 31;
        int g6 = (c >> 5) & 63;
        int b5 = c & 31;
        r = (r5 << 3) | (r5 >> 2);
        g = (g6 << 2) | (g6 >> 4);
        b = (b5 << 3) | (b5 >> 2);
    }

    private static void EncodeBlock(byte[] blockRgb, byte[] dst, int dstOff) {
        // Compute bounding box in RGB space
        int minR = 255, minG = 255, minB = 255;
        int maxR = 0, maxG = 0, maxB = 0;
        for (int i = 0; i < 48; i += 3) {
            int r = blockRgb[i], g = blockRgb[i + 1], b = blockRgb[i + 2];
            if (r < minR) minR = r; if (r > maxR) maxR = r;
            if (g < minG) minG = g; if (g > maxG) maxG = g;
            if (b < minB) minB = b; if (b > maxB) maxB = b;
        }

        // Standard 1/16 bounding-box inset for higher BC1 PSNR
        int insetR = (maxR - minR) >> 4;
        int insetG = (maxG - minG) >> 4;
        int insetB = (maxB - minB) >> 4;
        int c0r = Math.Max(0, maxR - insetR);
        int c0g = Math.Max(0, maxG - insetG);
        int c0b = Math.Max(0, maxB - insetB);
        int c1r = Math.Min(255, minR + insetR);
        int c1g = Math.Min(255, minG + insetG);
        int c1b = Math.Min(255, minB + insetB);

        // Also test diagonal corners (handles anti-correlated channels like blue/yellow)
        int[,] candidates = new int[4, 6] {
            { c0r, c0g, c0b, c1r, c1g, c1b },
            { c0r, c0g, c1b, c1r, c1g, c0b },
            { c0r, c1g, c0b, c1r, c0g, c1b },
            { c1r, c0g, c0b, c0r, c1g, c1b }
        };

        ushort bestC0 = 0, bestC1 = 0;
        uint bestMask = 0;
        long bestErr = long.MaxValue;

        int[] pr = new int[4], pg = new int[4], pb = new int[4];

        for (int cand = 0; cand < 4; cand++) {
            ushort a = ToRgb565(candidates[cand, 0], candidates[cand, 1], candidates[cand, 2]);
            ushort b = ToRgb565(candidates[cand, 3], candidates[cand, 4], candidates[cand, 5]);
            if (a < b) { ushort t = a; a = b; b = t; }

            if (a == b) {
                Expand565(a, out pr[0], out pg[0], out pb[0]);
                long err = 0;
                for (int p = 0; p < 16; p++) {
                    int dr = blockRgb[p * 3] - pr[0];
                    int dg = blockRgb[p * 3 + 1] - pg[0];
                    int db = blockRgb[p * 3 + 2] - pb[0];
                    err += dr * dr + dg * dg + db * db;
                }
                if (err < bestErr) {
                    bestErr = err;
                    bestC0 = a;
                    bestC1 = b;
                    bestMask = 0; // index 0 = opaque c0
                }
                continue;
            }

            // 4-color opaque BC1 palette (c0 > c1)
            Expand565(a, out pr[0], out pg[0], out pb[0]);
            Expand565(b, out pr[1], out pg[1], out pb[1]);
            pr[2] = (2 * pr[0] + pr[1] + 1) / 3;
            pg[2] = (2 * pg[0] + pg[1] + 1) / 3;
            pb[2] = (2 * pb[0] + pb[1] + 1) / 3;
            pr[3] = (pr[0] + 2 * pr[1] + 1) / 3;
            pg[3] = (pg[0] + 2 * pg[1] + 1) / 3;
            pb[3] = (pb[0] + 2 * pb[1] + 1) / 3;

            uint mask = 0;
            long totalErr = 0;
            for (int p = 0; p < 16; p++) {
                int r = blockRgb[p * 3];
                int g = blockRgb[p * 3 + 1];
                int bl = blockRgb[p * 3 + 2];
                int bi = 0;
                int be = int.MaxValue;
                for (int k = 0; k < 4; k++) {
                    int dr = r - pr[k], dg = g - pg[k], db = bl - pb[k];
                    int e = dr * dr + dg * dg + db * db;
                    if (e < be) { be = e; bi = k; }
                }
                totalErr += be;
                mask |= (uint)(bi << (p * 2));
            }

            if (totalErr < bestErr) {
                bestErr = totalErr;
                bestC0 = a;
                bestC1 = b;
                bestMask = mask;
            }
        }

        dst[dstOff + 0] = (byte)(bestC0 & 0xFF);
        dst[dstOff + 1] = (byte)(bestC0 >> 8);
        dst[dstOff + 2] = (byte)(bestC1 & 0xFF);
        dst[dstOff + 3] = (byte)(bestC1 >> 8);
        dst[dstOff + 4] = (byte)(bestMask & 0xFF);
        dst[dstOff + 5] = (byte)((bestMask >> 8) & 0xFF);
        dst[dstOff + 6] = (byte)((bestMask >> 16) & 0xFF);
        dst[dstOff + 7] = (byte)((bestMask >> 24) & 0xFF);
    }

    private static void WriteU32(byte[] buf, int off, uint v) {
        buf[off + 0] = (byte)(v & 0xFF);
        buf[off + 1] = (byte)((v >> 8) & 0xFF);
        buf[off + 2] = (byte)((v >> 16) & 0xFF);
        buf[off + 3] = (byte)((v >> 24) & 0xFF);
    }

    private static Bitmap LoadSourceBitmap(string srcPath) {
        if (srcPath.EndsWith(".dds", StringComparison.OrdinalIgnoreCase)) {
            byte[] raw = File.ReadAllBytes(srcPath);
            if (raw.Length < 128 || raw[0] != 'D' || raw[1] != 'D' || raw[2] != 'S' || raw[3] != ' ')
                throw new InvalidDataException("Invalid DDS header: " + srcPath);
            int h = BitConverter.ToInt32(raw, 12);
            int w = BitConverter.ToInt32(raw, 16);
            int bpp = BitConverter.ToInt32(raw, 88);
            if (bpp != 32 || raw.Length < 128 + w * h * 4)
                throw new InvalidDataException("Unsupported DDS jacket format (expected 32bpp A8R8G8B8): " + srcPath);
            var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb);
            var bd = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
            try {
                for (int y = 0; y < h; y++) {
                    Marshal.Copy(raw, 128 + y * w * 4, IntPtr.Add(bd.Scan0, y * bd.Stride), w * 4);
                }
            } finally {
                bmp.UnlockBits(bd);
            }
            return bmp;
        }
        return new Bitmap(srcPath);
    }

    public static void ConvertImageToThumbnailDds(string srcPath, string ddsPath) {
        byte[] rgb = new byte[SIZE * SIZE * 3];
        using (var src = LoadSourceBitmap(srcPath))
        using (var dst = new Bitmap(SIZE, SIZE, PixelFormat.Format24bppRgb)) {
            using (var g = Graphics.FromImage(dst)) {
                g.Clear(Color.Black); // force opaque canvas for any alpha PNGs
                g.CompositingMode = CompositingMode.SourceOver;
                g.CompositingQuality = CompositingQuality.HighQuality;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                using (var ia = new ImageAttributes()) {
                    ia.SetWrapMode(WrapMode.TileFlipXY);
                    g.DrawImage(src, new Rectangle(0, 0, SIZE, SIZE), 0, 0, src.Width, src.Height, GraphicsUnit.Pixel, ia);
                }
            }
            var bd = dst.LockBits(new Rectangle(0, 0, SIZE, SIZE), ImageLockMode.ReadOnly, PixelFormat.Format24bppRgb);
            try {
                byte[] scan = new byte[bd.Stride * SIZE];
                Marshal.Copy(bd.Scan0, scan, 0, scan.Length);
                for (int y = 0; y < SIZE; y++) {
                    int rowSrc = y * bd.Stride;
                    int rowDst = y * SIZE * 3;
                    for (int x = 0; x < SIZE; x++) {
                        // GDI+ Format24bppRgb stores BGR in memory
                        rgb[rowDst + x * 3 + 0] = scan[rowSrc + x * 3 + 2]; // R
                        rgb[rowDst + x * 3 + 1] = scan[rowSrc + x * 3 + 1]; // G
                        rgb[rowDst + x * 3 + 2] = scan[rowSrc + x * 3 + 0]; // B
                    }
                }
            } finally {
                dst.UnlockBits(bd);
            }
        }

        byte[] dds = new byte[DDS_HEADER_LEN + BC1_PAYLOAD_LEN];
        dds[0] = (byte)'D'; dds[1] = (byte)'D'; dds[2] = (byte)'S'; dds[3] = (byte)' ';
        WriteU32(dds, 4, 0x7Cu);           // dwSize
        WriteU32(dds, 8, 0x00081007u);     // CAPS | HEIGHT | WIDTH | PIXELFORMAT | LINEARSIZE
        WriteU32(dds, 12, SIZE);           // dwHeight
        WriteU32(dds, 16, SIZE);           // dwWidth
        WriteU32(dds, 20, BC1_PAYLOAD_LEN);// dwLinearSize
        WriteU32(dds, 24, 0u);             // dwDepth
        WriteU32(dds, 28, 1u);             // dwMipMapCount
        WriteU32(dds, 76, 0x20u);          // ddspf.dwSize
        WriteU32(dds, 80, 0x4u);           // DDPF_FOURCC
        dds[84] = (byte)'D'; dds[85] = (byte)'X'; dds[86] = (byte)'T'; dds[87] = (byte)'1';
        WriteU32(dds, 108, 0x1000u);       // DDSCAPS_TEXTURE

        byte[] block = new byte[48];
        int outOff = DDS_HEADER_LEN;
        for (int by = 0; by < SIZE; by += 4) {
            for (int bx = 0; bx < SIZE; bx += 4) {
                int p = 0;
                for (int dy = 0; dy < 4; dy++) {
                    int row = (by + dy) * SIZE * 3;
                    for (int dx = 0; dx < 4; dx++) {
                        int idx = row + (bx + dx) * 3;
                        block[p++] = rgb[idx + 0];
                        block[p++] = rgb[idx + 1];
                        block[p++] = rgb[idx + 2];
                    }
                }
                EncodeBlock(block, dds, outOff);
                outOff += 8;
            }
        }

        File.WriteAllBytes(ddsPath, dds);
    }

    public static void ConvertBatch(string[] srcs, string[] dsts) {
        System.Threading.Tasks.Parallel.For(0, srcs.Length, i => {
            ConvertImageToThumbnailDds(srcs[i], dsts[i]);
        });
    }
}
"@

Add-Type -TypeDefinition $csharp -ReferencedAssemblies System.Drawing
$items = @(Get-Content -Raw -Encoding UTF8 $ManifestPath | ConvertFrom-Json)
$srcs = [string[]]($items | ForEach-Object { $_.src })
$dsts = [string[]]($items | ForEach-Object { $_.dds })
[Bc1Thumb]::ConvertBatch($srcs, $dsts)
"""


def convert_jackets_to_thumbnails_dds(jacket_map: Dict[str, Tuple[str, bytes]]) -> Dict[str, bytes]:
    """
    Batch-convert {basename: (ext, image_bytes)} (.png or 32bpp uncompressed .dds)
    into {basename: 18560-byte 192x192 DXT1 DDS}.
    """
    if not jacket_map:
        return {}
    with tempfile.TemporaryDirectory(prefix="gf_thumb_") as tmpdir:
        tmp = Path(tmpdir)
        ps_file = tmp / "encode_bc1.ps1"
        ps_file.write_text(PS_BC1_SCRIPT, encoding="utf-8")

        manifest = []
        out_paths: Dict[str, Path] = {}
        for basename, (ext, img_bytes) in jacket_map.items():
            src_path = tmp / f"{basename}_jk{ext}"
            dds_path = tmp / f"{basename}_tn.dds"
            src_path.write_bytes(img_bytes)
            manifest.append({"src": str(src_path), "dds": str(dds_path)})
            out_paths[basename] = dds_path

        manifest_path = tmp / "manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(ps_file),
                str(manifest_path),
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"BC1 thumbnail encoding failed (rc={res.returncode}):\n"
                f"STDOUT: {res.stdout}\nSTDERR: {res.stderr}"
            )

        result: Dict[str, bytes] = {}
        for basename, dds_path in out_paths.items():
            dds = dds_path.read_bytes()
            if len(dds) != THUMBNAIL_DDS_LEN or dds[:4] != b"DDS " or dds[84:88] != b"DXT1":
                raise RuntimeError(
                    f"Invalid DDS generated for {basename}: len={len(dds)}, sig={dds[:4]!r}"
                )
            result[basename] = dds
        return result


# ---------------------------------------------------------------------------
# musicdb.xml synthesis (DDR WORLD schema)
# ---------------------------------------------------------------------------


def clip_utf8(text: str, max_bytes: int = MAX_TEXT_BYTES) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    # Trim at valid UTF-8 character boundary
    cut = raw[:max_bytes]
    while True:
        try:
            return cut.decode("utf-8")
        except UnicodeDecodeError:
            cut = cut[:-1]


def xml_escape_text(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def build_world_music_xml(
    gf_elem: ET.Element,
    movie_info: Optional[Tuple[int, Optional[str], Optional[str]]] = None,
) -> str:
    """
    Convert a GF (A3-schema) <music> Element into a DDR WORLD <music> XML string.
    `movie_info`, if not None, is (movie_val, movieoffset, movieoverride).
    """
    mcode = int(gf_elem.findtext("mcode") or "0")
    basename = (gf_elem.findtext("basename") or "").strip()
    if not (1 <= len(basename) <= 6) or not basename.isascii():
        raise ValueError(f"Invalid basename {basename!r} (must be 1..6 ASCII chars)")

    title = xml_escape_text(clip_utf8((gf_elem.findtext("title") or basename).strip()))
    yomi_raw = (gf_elem.findtext("title_yomi") or "").strip()
    artist_raw = (gf_elem.findtext("artist") or "").strip()

    bpmmax = int(gf_elem.findtext("bpmmax") or "120")
    bpmmin_txt = (gf_elem.findtext("bpmmin") or "").strip()
    series = int(gf_elem.findtext("series") or "21")
    if not (1 <= series <= 21):
        raise ValueError(f"{basename}: series={series} outside stock 1..21 range")

    diff_lv = [int(x) for x in (gf_elem.findtext("diffLv") or "").split()]
    if len(diff_lv) != 10:
        raise ValueError(f"{basename}: diffLv has {len(diff_lv)} items (expected 10)")
    if 255 in diff_lv or all(v == 0 for v in diff_lv):
        raise ValueError(f"{basename}: invalid diffLv {diff_lv}")
    if diff_lv[5] != 0:
        raise ValueError(f"{basename}: non-zero Double Beginner diffLv[5]={diff_lv[5]}")

    limited_ary = [0 if v > 0 else -1 for v in diff_lv]

    lines = [
        "  <music>",
        f'    <mcode __type="u32">{mcode}</mcode>',
        f"    <basename>{xml_escape_text(basename)}</basename>",
        f"    <title>{title}</title>",
    ]
    if yomi_raw:
        lines.append(f"    <title_yomi>{xml_escape_text(clip_utf8(yomi_raw))}</title_yomi>")
    if artist_raw:
        lines.append(f"    <artist>{xml_escape_text(clip_utf8(artist_raw))}</artist>")
    lines.append(f'    <bpmmax __type="u16">{bpmmax}</bpmmax>')
    if bpmmin_txt:
        lines.append(f'    <bpmmin __type="u16">{int(bpmmin_txt)}</bpmmin>')
    lines.append(f'    <series __type="u8">{series}</series>')

    if movie_info is not None:
        mv_val, mv_off, mv_ov = movie_info
        lines.append(f'    <movie __type="u8">{mv_val}</movie>')
        if mv_off:
            lines.append(f'    <movieoffset __type="u32">{int(mv_off)}</movieoffset>')
        if mv_ov:
            lines.append(f"    <movieoverride>{xml_escape_text(clip_utf8(mv_ov, 15))}</movieoverride>")

    lines.append(
        '    <limited_ary __type="s32" __count="10">'
        + " ".join(str(x) for x in limited_ary)
        + "</limited_ary>"
    )
    lines.append(
        '    <diffLv __type="u8" __count="10">'
        + " ".join(str(x) for x in diff_lv)
        + "</diffLv>"
    )
    lines.append("  </music>")
    return "\n".join(lines) + "\n"


def insert_music_entries(world_xml_bytes: bytes, fragments: List[str]) -> bytes:
    """Insert synthesized <music> XML fragments right before the final </mdb>."""
    if not fragments:
        return world_xml_bytes
    needle = b"</mdb>"
    pos = world_xml_bytes.rfind(needle)
    if pos == -1:
        raise ValueError("WORLD musicdb.xml has no </mdb> closing tag")
    payload = "".join(fragments).encode("utf-8")
    prefix = world_xml_bytes[:pos]
    if prefix and not prefix.endswith(b"\n"):
        prefix += b"\n"
    return prefix + payload + world_xml_bytes[pos:]


def patch_existing_music_charts(
    world_xml_bytes: bytes,
    updates_by_mcode: Dict[str, Tuple[List[int], List[int]]],
) -> Tuple[bytes, int]:
    """
    In-place update <diffLv> and <limited_ary> inside existing <music> blocks
    whose mcode is in `updates_by_mcode` -> (new_diff_lv, new_limited_ary).
    Preserves all other XML tags and formatting byte-for-byte.
    """
    if not updates_by_mcode:
        return world_xml_bytes, 0

    text = world_xml_bytes.decode("utf-8")
    patched = 0

    def repl_block(match: re.Match) -> str:
        nonlocal patched
        blk = match.group(0)
        mc_m = re.search(r"<mcode\b[^>]*>(\d+)</mcode>", blk)
        if not mc_m:
            return blk
        mc = mc_m.group(1)
        if mc not in updates_by_mcode:
            return blk
        new_lv, new_lim = updates_by_mcode[mc]
        lv_str = " ".join(str(x) for x in new_lv)
        lim_str = " ".join(str(x) for x in new_lim)

        new_blk, n_lv = re.subn(
            r"(<diffLv\b[^>]*>)[^<]*(</diffLv>)",
            rf"\g<1>{lv_str}\g<2>",
            blk,
            count=1,
        )
        new_blk, n_lim = re.subn(
            r"(<limited_ary\b[^>]*>)[^<]*(</limited_ary>)",
            rf"\g<1>{lim_str}\g<2>",
            new_blk,
            count=1,
        )
        if n_lv != 1 or n_lim != 1:
            raise ValueError(f"Failed to patch diffLv/limited_ary in existing mcode={mc}")
        patched += 1
        return new_blk

    new_text = re.sub(r"<music>.*?</music>", repl_block, text, flags=re.DOTALL)
    return new_text.encode("utf-8"), patched


def backup_once(path: Path) -> Optional[Path]:
    """Create `<path>.orig.bak` if it does not already exist."""
    bak = Path(str(path) + ".orig.bak")
    if path.is_file() and not bak.exists():
        shutil.copy2(path, bak)
        return bak
    return None


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def resolve_movie(gf_dir: Path, gf_elem: ET.Element) -> Optional[Tuple[int, Optional[str], Optional[str], Path]]:
    """
    If the GF entry has a real .mp4 movie file in gf/data/mdb_apx/movie/, return
    (movie_val, movieoffset, movieoverride, mp4_path). Otherwise return None.
    """
    mv_txt = (gf_elem.findtext("movie") or "").strip()
    if not mv_txt:
        return None
    mv_val = int(mv_txt)
    if mv_val == 0:
        return None
    basename = (gf_elem.findtext("basename") or "").strip()
    mv_ov = (gf_elem.findtext("movieoverride") or "").strip() or None
    mv_off = (gf_elem.findtext("movieoffset") or "").strip() or None

    movie_dir = gf_dir / "data" / "mdb_apx" / "movie"
    stem = mv_ov if mv_ov else basename
    mp4_path = movie_dir / f"{stem}.mp4"
    if not (mp4_path.is_file() and mp4_path.stat().st_size > 0):
        # Fall back to basename.mp4 if movieoverride was dummy (e.g. "x") or 0-byte placeholder
        if mv_ov:
            alt = movie_dir / f"{basename}.mp4"
            if alt.is_file() and alt.stat().st_size > 0:
                mp4_path = alt
                mv_ov = None
            else:
                return None
        else:
            return None
    # DDR WORLD uses <movie>1</movie> for standard video songs; keep 1/3/4 as-is, promote 2 -> 1 if real mp4 exists
    if mv_val == 2:
        mv_val = 1
    return (mv_val, mv_off, mv_ov, mp4_path)


def find_ffmpeg(override: Optional[str] = None) -> Optional[Path]:
    if override:
        p = Path(override)
        return p if p.is_file() else None
    found = shutil.which("ffmpeg")
    if found:
        return Path(found)
    for cand in DEFAULT_FFMPEG_PATHS:
        p = Path(cand)
        if p.is_file():
            return p
    return None


def detect_video_codec(path: Path) -> str:
    if not path.is_file() or path.stat().st_size == 0:
        return "EMPTY"
    with open(path, "rb") as f:
        head = f.read(65536)
    if head[:4] == b"\x30\x26\xb2\x75":
        return "WMV"
    sz = path.stat().st_size
    tail = b""
    if sz > 65536:
        with open(path, "rb") as f:
            f.seek(max(0, sz - 262144))
            tail = f.read(262144)
    blob = head + tail
    if b"hvc1" in blob or b"hev1" in blob:
        return "HEVC"
    if b"avc1" in blob:
        return "H264"
    return "OTHER"


def transcode_to_hevc(
    ffmpeg_path: Path,
    src_path: Path,
    dst_path: Path,
    crf: int = 27,
    preset: str = "fast",
) -> Tuple[int, int]:
    """Transcode a video to 8-bit full-resolution HEVC (hvc1) MP4 saved at dst_path."""
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dst_path.with_suffix(".hevc.tmp")
    cmd = [
        str(ffmpeg_path),
        "-y",
        "-hide_banner",
        "-loglevel", "error",
        "-i", str(src_path),
        "-an",
        "-vf", "scale=trunc(iw/2)*2:trunc(ih/2)*2",
        "-c:v", "libx265",
        "-preset", preset,
        "-crf", str(crf),
        "-x265-params", "log-level=error",
        "-pix_fmt", "yuv420p",
        "-tag:v", "hvc1",
        "-movflags", "+faststart",
        "-f", "mp4",
        str(tmp_path),
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"ffmpeg failed on {src_path.name} (rc={res.returncode}): {res.stderr.strip()[:300]}")
        if not tmp_path.is_file() or tmp_path.stat().st_size < 1024:
            raise RuntimeError(f"HEVC output too small for {src_path.name}")
        if detect_video_codec(tmp_path) != "HEVC":
            raise RuntimeError(f"HEVC verification failed for {src_path.name}")
        src_sz = src_path.stat().st_size
        dst_sz = tmp_path.stat().st_size
        os.replace(tmp_path, dst_path)
        return src_sz, dst_sz
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def load_mdx_patch_tool() -> Any:
    tool_path = Path(__file__).resolve().parent / "mdx-patch-tool.py"
    if not tool_path.is_file():
        raise FileNotFoundError(f"mdx-patch-tool.py not found next to {__file__}")
    spec = importlib.util.spec_from_file_location("mdx_patch_tool", tool_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def find_active_patch_json(world_dir: Path, mp: Any, override: Optional[str] = None) -> Optional[Path]:
    if override:
        p = Path(override)
        return p if p.is_file() else None
    game_dll = mp.resolve_dll(world_dir, "gamemdx.dll")
    if not game_dll:
        return None
    pe = mp.PEImage(game_dll)
    for cand in (world_dir / "patches" / pe.patch_filename, world_dir / pe.patch_filename):
        if cand.is_file():
            return cand
    return None


def read_active_split_map(
    world_dir: Path,
    patch_json_path: Optional[Path],
    mp: Any,
) -> Tuple[bool, Dict[str, Tuple[int, int, int, int, int]]]:
    """Return (is_baked_in_dll, split_map) from live gamemdx.dll or Spice2x patch JSON."""
    live_dll = mp.resolve_dll(world_dir, "gamemdx.dll")
    if live_dll:
        live_pe = mp.PEImage(live_dll)
        is_baked, dll_map = mp.parse_split_ssq_table_from_dll(live_pe)
        if is_baked and dll_map:
            return True, dll_map
    if patch_json_path and patch_json_path.is_file():
        entries = json.loads(patch_json_path.read_text(encoding="utf-8"))
        for e in entries:
            if e.get("name") == "Split SSQ Table (GF + Stock)":
                parsed = mp.parse_split_ssq_table_from_entry(e)
                if parsed:
                    return False, parsed
    return False, dict(mp.SPLIT_SSQ_TABLE_ENTRIES)


def compute_required_split_routing(
    ssq_dir: Path,
    basename: str,
    diff_lv: List[int],
    existing_routing: Optional[Tuple[int, int, int, int, int]],
) -> Optional[Tuple[int, int, int, int, int]]:
    """
    Determine whether `existing_routing` (or unsplit (0,0,0,0,0)) already satisfies all
    non-zero diff_lv slots using files in `ssq_dir`. If yes, return None.
    Otherwise compute and return the required 5-tuple (d0..d4).
    """
    base_file = ssq_dir / f"{basename}.ssq"
    base_codes = ssq_chart_codes(base_file) if base_file.is_file() else set()
    split_codes = {
        k: ssq_chart_codes(ssq_dir / f"{basename}_{k}.ssq")
        for k in range(1, 6)
        if (ssq_dir / f"{basename}_{k}.ssq").is_file()
    }

    def routing_ok(routing: Tuple[int, int, int, int, int]) -> bool:
        for slot_idx, lv in enumerate(diff_lv):
            if lv == 0 or lv == 255:
                continue
            code, level, _ = SLOT_CHART_CODES[slot_idx]
            suf = routing[level - 1]
            codes = base_codes if suf == 0 else split_codes.get(suf, set())
            if code not in codes:
                return False
        return True

    cur = existing_routing if existing_routing is not None else (0, 0, 0, 0, 0)
    if routing_ok(cur):
        return None

    # Prefer full Pattern A (1,2,3,4,5) when no base.ssq exists and _1.._5 cover all slots
    if not base_file.is_file() and routing_ok((1, 2, 3, 4, 5)):
        return (1, 2, 3, 4, 5)

    # Otherwise build minimal per-level routing: 0 if base has all declared charts for level, else level
    chosen = [0, 0, 0, 0, 0]
    for level in range(1, 6):
        need_codes = [
            SLOT_CHART_CODES[idx][0]
            for idx in (level - 1, level + 4)
            if diff_lv[idx] > 0 and diff_lv[idx] != 255
        ]
        if not need_codes:
            chosen[level - 1] = 0 if base_file.is_file() else level
            continue
        if all(c in base_codes for c in need_codes):
            chosen[level - 1] = 0
        elif all(c in split_codes.get(level, set()) for c in need_codes):
            chosen[level - 1] = level
        elif level >= 3 and all(c in split_codes.get(3, set()) for c in need_codes):
            chosen[level - 1] = 3
        else:
            raise ValueError(f"{basename}: cannot compute valid split-SSQ routing for level {level}")

    res = tuple(chosen)
    assert len(res) == 5
    if not routing_ok(res):  # type: ignore[arg-type]
        raise ValueError(f"{basename}: computed routing {res} failed chart verification")
    return res  # type: ignore[return-value]


def fetch_ddrmasterlist() -> Optional[Dict[int, Tuple[str, str]]]:
    try:
        req = urllib.request.Request(MASTERLIST_URL, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            txt = resp.read().decode("utf-8", errors="replace")
        out: Dict[int, Tuple[str, str]] = {}
        for line in txt.splitlines()[2:]:
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].strip().isdigit():
                out[int(parts[0].strip())] = (parts[1].strip(), parts[2].strip())
        return out
    except Exception as exc:
        print(f"  [WARN] Could not fetch {MASTERLIST_URL}: {exc}")
        return None


def validate_world_install(
    world_dir: Path,
    split_map: Dict[str, Tuple[int, int, int, int, int]],
    patch_json_path: Optional[Path],
    mp: Any,
) -> bool:
    """Comprehensive post-sync integrity check across musicdb, SSQ routing, audio, jackets, thumbnails, movies, and patches."""
    print(f"\n=== Validating {world_dir} ===")
    w_members = read_arc(world_dir / "data" / "arc" / "startup.arc")
    root = ET.fromstring(w_members["data/gamedata/musicdb.xml"])
    musics = root.findall("music")

    tn_by_series: Dict[int, Dict[str, bytes]] = {}
    for arc in sorted((world_dir / "data" / "arc" / "thumbnail").glob("jacket_thumbnails_ja_*.arc")):
        ser = int(arc.stem.split("_")[-1])
        tn_by_series[ser] = read_arc(arc)

    ssq_dir = world_dir / "data" / "mdb_apx" / "ssq"
    dance_dir = world_dir / "data" / "sound" / "win" / "dance"
    jk_dir = world_dir / "data" / "arc" / "jacket"
    mov_dir = world_dir / "data" / "mdb_apx" / "movie"

    ssq_cache: Dict[Path, Optional[Set[int]]] = {}

    def get_codes(p: Path) -> Optional[Set[int]]:
        if p not in ssq_cache:
            ssq_cache[p] = ssq_chart_codes(p) if p.is_file() else None
        return ssq_cache[p]

    dup_mc = collections.Counter()
    dup_b = collections.Counter()
    miss_ssq: List[Tuple[str, str, str]] = []
    miss_ch: List[Tuple[str, str, str, str]] = []
    miss_xwb = miss_xsb = miss_jk = miss_tn = 0
    total_charts = 0

    for m in musics:
        mc = (m.findtext("mcode") or "").strip()
        b = (m.findtext("basename") or "").strip()
        ser = int(m.findtext("series") or "0")
        dup_mc[mc] += 1
        dup_b[b] += 1
        lv = [int(x) for x in (m.findtext("diffLv") or "").split()]
        routing = split_map.get(b, (0, 0, 0, 0, 0))
        for i, d in enumerate(lv):
            if d == 0 or d == 255:
                continue
            total_charts += 1
            code, level, label = SLOT_CHART_CODES[i]
            suf = routing[level - 1]
            fname = f"{b}_{suf}.ssq" if suf else f"{b}.ssq"
            codes = get_codes(ssq_dir / fname)
            if codes is None:
                miss_ssq.append((mc, b, fname))
            elif code not in codes:
                miss_ch.append((mc, b, fname, label))
        if not (dance_dir / f"{b}.xwb").is_file():
            miss_xwb += 1
        if not (dance_dir / f"{b}.xsb").is_file():
            miss_xsb += 1
        if not (jk_dir / f"{b}_jk.arc").is_file():
            miss_jk += 1
        if f"data/jacket/thumbnail/{b}_tn.dds" not in tn_by_series.get(ser, {}):
            miss_tn += 1

    # Movie directory audit
    all_mov_rels: Set[str] = set()
    empty_movs: List[str] = []
    h264_movs: List[str] = []
    for p in sorted(mov_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() == ".tmp":
            continue
        rel = p.relative_to(mov_dir).as_posix().lower()
        all_mov_rels.add(rel)
        if p.stat().st_size == 0:
            empty_movs.append(rel)
        elif detect_video_codec(p) == "H264":
            h264_movs.append(rel)

    mv_covered = 0
    mv_missing = 0
    for m in musics:
        mv_txt = (m.findtext("movie") or "").strip()
        if not mv_txt or mv_txt == "0":
            continue
        ov = (m.findtext("movieoverride") or "").strip()
        stem = (ov if ov else (m.findtext("basename") or "").strip()).lower()
        cands = [f"{stem}.wmv", f"{stem}_w.wmv", f"{stem}_m.wmv", f"{stem}_vj.wmv", f"{stem}_sel.wmv"]
        if any(c in all_mov_rels for c in cands):
            mv_covered += 1
        else:
            mv_missing += 1

    dup_mc_n = sum(v > 1 for v in dup_mc.values())
    dup_b_n = sum(v > 1 for v in dup_b.values())
    print(f"  Songs: {len(musics)} ({total_charts} active charts) | Dup mcodes={dup_mc_n}, Dup basenames={dup_b_n}")
    print(
        f"  Assets: missing SSQ={len(miss_ssq)}, missing chart chunks={len(miss_ch)}, "
        f"XWB={miss_xwb}, XSB={miss_xsb}, JK={miss_jk}, TN={miss_tn}"
    )
    if miss_ssq:
        print(f"    Missing SSQ sample: {miss_ssq[:5]}")
    if miss_ch:
        print(f"    Missing chart sample: {miss_ch[:5]}")
    print(
        f"  Movies: {len(all_mov_rels)} files | <movie> coverage={mv_covered}/{mv_covered + mv_missing} "
        f"| 0-byte={len(empty_movs)} | H.264={len(h264_movs)}"
    )
    if h264_movs:
        print(f"    [WARN] H.264 movies present (need LAV H.264 tweak or HEVC encode): {h264_movs[:10]}")

    patch_ok = True
    if patch_json_path and patch_json_path.is_file():
        rc = mp.cmd_verify(patch_json_path, world_dir)
        patch_ok = rc == 0

    ok = (
        dup_mc_n == 0
        and dup_b_n == 0
        and len(miss_ssq) == 0
        and len(miss_ch) == 0
        and miss_xwb == 0
        and miss_xsb == 0
        and miss_jk == 0
        and miss_tn == 0
        and len(empty_movs) == 0
        and patch_ok
    )
    print(f"=== Validation Result: {'PASS' if ok else 'FAIL'} ===")
    return ok


def cmd_list(args: argparse.Namespace) -> int:
    gf_dir = Path(args.gf)
    world_dir = Path(args.world)

    gf_members = read_arc(gf_dir / "data" / "arc" / "startup.arc")
    w_members = read_arc(world_dir / "data" / "arc" / "startup.arc")
    gf_root = ET.fromstring(gf_members["data/gamedata/musicdb.xml"])
    w_root = ET.fromstring(w_members["data/gamedata/musicdb.xml"])

    w_mcodes = {m.findtext("mcode") for m in w_root.findall("music")}
    w_bases = {m.findtext("basename") for m in w_root.findall("music")}
    w_norm_titles = {
        re.sub(r"\s+", "", (m.findtext("title") or "").lower())
        for m in w_root.findall("music")
    }
    gf_ssqs = set(os.listdir(gf_dir / "data" / "mdb_apx" / "ssq"))

    eligible = 0
    collisions = 0
    split_songs = []
    movie_songs = 0
    for m in gf_root.findall("music"):
        mc = (m.findtext("mcode") or "").strip()
        b = (m.findtext("basename") or "").strip()
        if mc in w_mcodes:
            continue
        if b in w_bases:
            collisions += 1
            continue
        if getattr(args, "world_only", False):
            gflag = int(m.findtext("genreflag") or "0")
            mc_int = int(mc) if mc.isdigit() else 0
            norm_t = re.sub(r"\s+", "", (m.findtext("title") or "").lower())
            if not (gflag & 256) or (gflag & 1024) or mc_int < 38600 or norm_t in w_norm_titles:
                continue
        eligible += 1
        splits = [k for k in range(1, 6) if f"{b}_{k}.ssq" in gf_ssqs]
        mv = resolve_movie(gf_dir, m)
        if mv:
            movie_songs += 1
        if splits:
            split_songs.append((mc, b, m.findtext("title"), splits, mv is not None))

    scope = "official DDR WORLD (--world-only)" if getattr(args, "world_only", False) else "all GF"
    print(f"WORLD songs: {len(w_mcodes)}")
    print(f"GF-only eligible ({scope}): {eligible} (skipped {collisions} basename collisions)")
    print(f"GF-only with real .mp4 movie: {movie_songs}")
    print(f"GF-only split-SSQ songs ({len(split_songs)}):")
    for mc, b, t, sp, has_mv in split_songs:
        print(f"  mcode={mc:>5}  base={b:<6}  splits={sp}  mp4={has_mv}  title={t}")
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    """
    End-to-end incremental GF -> DDR WORLD sync:
      1. Analyze missing official DDR WORLD songs, chart upgrades, missing movies, and split-SSQ needs
      2. Optionally cross-check against Zenius-I-vanisher ddrmasterlist.txt (--masterlist)
      3. Port delta songs/charts/thumbnails/startup.arc
      4. Copy movies, auto-transcoding any H.264 source into 8-bit full-res HEVC (hvc1)
      5. Auto-update Split SSQ Table (GF + Stock) in active Spice2x patch JSON + live x64 verify if needed
      6. Run full post-sync validation
    """
    gf_dir = Path(args.gf)
    world_dir = Path(args.world)
    mp = load_mdx_patch_tool()
    patch_json_path = find_active_patch_json(world_dir, mp, args.patch_json)
    split_is_baked, active_split_map = read_active_split_map(world_dir, patch_json_path, mp)
    ffmpeg_path = None if args.no_hevc else find_ffmpeg(args.ffmpeg)

    w_startup_path = world_dir / "data" / "arc" / "startup.arc"
    gf_startup_path = gf_dir / "data" / "arc" / "startup.arc"

    split_loc = "BAKED in gamemdx.dll" if split_is_baked else (patch_json_path.name if patch_json_path else "default table")
    print(f"=== GF -> DDR WORLD Sync ({'DRY RUN' if args.dry_run else 'LIVE'}) ===")
    print(f"  GF source   : {gf_dir}")
    print(f"  WORLD target: {world_dir}")
    print(f"  Spice2x JSON: {patch_json_path if patch_json_path else '(not found)'}")
    print(f"  Split-SSQ   : {split_loc} ({len(active_split_map)} entries)")
    print(f"  Auto-HEVC   : {'disabled (--no-hevc)' if args.no_hevc else (str(ffmpeg_path) if ffmpeg_path else 'UNAVAILABLE (ffmpeg not found)')}")

    gf_members = read_arc(gf_startup_path)
    w_members = read_arc(w_startup_path)
    gf_root = ET.fromstring(gf_members["data/gamedata/musicdb.xml"])
    w_xml_bytes = w_members["data/gamedata/musicdb.xml"]
    w_root = ET.fromstring(w_xml_bytes)

    w_by_mc = {m.findtext("mcode"): m for m in w_root.findall("music")}
    w_by_base = {m.findtext("basename"): m for m in w_root.findall("music")}
    w_norm_titles = {
        re.sub(r"\s+", "", (m.findtext("title") or "").lower())
        for m in w_root.findall("music")
    }

    gf_ssq_dir = gf_dir / "data" / "mdb_apx" / "ssq"
    gf_dance_dir = gf_dir / "data" / "sound" / "win" / "dance"
    gf_jk_dir = gf_dir / "data" / "arc" / "jacket"
    gf_mov_dir = gf_dir / "data" / "mdb_apx" / "movie"
    w_mov_dir = world_dir / "data" / "mdb_apx" / "movie"
    w_all_mov_rels = {
        p.relative_to(w_mov_dir).as_posix().lower()
        for p in w_mov_dir.rglob("*")
        if p.is_file() and p.stat().st_size > 0
    }

    world_only = not args.all_songs
    selected: List[Tuple[ET.Element, List[Path], Optional[Tuple[int, Optional[str], Optional[str], Path]]]] = []
    chart_upgrades: List[Tuple[str, str, str, List[int], List[int], List[int], List[Path]]] = []
    existing_movies_to_copy: List[Tuple[str, Path]] = []
    needed_splits: Dict[str, Tuple[int, int, int, int, int]] = {}
    skipped: List[str] = []

    for m in gf_root.findall("music"):
        mc = (m.findtext("mcode") or "").strip()
        b = (m.findtext("basename") or "").strip()

        wm_mc = w_by_mc.get(mc)
        wm_base = w_by_base.get(b)
        if wm_mc is not None or wm_base is not None:
            wm = wm_mc if wm_mc is not None else wm_base
            assert wm is not None
            w_mc = (wm.findtext("mcode") or "").strip()
            w_b = (wm.findtext("basename") or "").strip()
            if wm_mc is not None and w_b == b:
                glv = [int(x) for x in (m.findtext("diffLv") or "").split()]
                wlv = [int(x) for x in (wm.findtext("diffLv") or "").split()]
                wlim = [int(x) for x in (wm.findtext("limited_ary") or "").split()]
                if len(glv) == 10 and len(wlv) == 10 and len(wlim) == 10:
                    new_slots = [
                        i for i in range(10)
                        if glv[i] > 0 and glv[i] != 255 and (wlv[i] == 0 or wlv[i] == 255)
                    ]
                    if new_slots:
                        merged_lv = list(wlv)
                        merged_lim = list(wlim)
                        for s in new_slots:
                            merged_lv[s] = glv[s]
                            merged_lim[s] = 0
                        ssq_files, errs = verify_song_ssqs(gf_ssq_dir, b, merged_lv)
                        if errs:
                            skipped.append(f"{w_b} ({w_mc}) chart upgrade failed: {'; '.join(errs)}")
                        else:
                            req_route = compute_required_split_routing(
                                gf_ssq_dir, w_b, merged_lv, active_split_map.get(w_b)
                            )
                            if req_route is not None:
                                needed_splits[w_b] = req_route
                            chart_upgrades.append(
                                (w_mc, w_b, (wm.findtext("title") or w_b).strip(), new_slots, merged_lv, merged_lim, ssq_files)
                            )
            # Check missing movies for existing WORLD songs (plain, _w, _m, _vj)
            w_mv_txt = (wm.findtext("movie") or "").strip()
            if not args.skip_movies and w_mv_txt and w_mv_txt != "0" and w_b == b:
                w_ov = (wm.findtext("movieoverride") or "").strip()
                w_stem = (w_ov if w_ov else w_b).lower()
                cands = [f"{w_stem}.wmv", f"{w_stem}_w.wmv", f"{w_stem}_m.wmv", f"{w_stem}_vj.wmv", f"{w_stem}_sel.wmv"]
                if not any(c in w_all_mov_rels for c in cands):
                    # Try GF plain, then _w, _m, _vj
                    for suf in ("", "_w", "_m", "_vj"):
                        gp = gf_mov_dir / f"{w_stem}{suf}.mp4"
                        if gp.is_file() and gp.stat().st_size > 0:
                            existing_movies_to_copy.append((f"{w_stem}{suf}.wmv", gp))
                            break
            continue

        if world_only:
            gflag = int(m.findtext("genreflag") or "0")
            mc_int = int(mc) if mc.isdigit() else 0
            norm_t = re.sub(r"\s+", "", (m.findtext("title") or "").lower())
            if not (gflag & 256) or (gflag & 1024) or mc_int < 38600 or norm_t in w_norm_titles:
                continue

        diff_lv = [int(x) for x in (m.findtext("diffLv") or "").split()]
        ssq_files, errs = verify_song_ssqs(gf_ssq_dir, b, diff_lv)
        if errs:
            skipped.append(f"{b} ({mc}): SSQ validation failed: {'; '.join(errs)}")
            continue

        for req_path, desc in [
            (gf_dance_dir / f"{b}.xwb", "XWB"),
            (gf_dance_dir / f"{b}.xsb", "XSB"),
            (gf_jk_dir / f"{b}_jk.arc", "jacket ARC"),
        ]:
            if not req_path.is_file():
                skipped.append(f"{b} ({mc}): missing {desc} ({req_path.name})")
                break
        else:
            req_route = compute_required_split_routing(
                gf_ssq_dir, b, diff_lv, active_split_map.get(b)
            )
            if req_route is not None:
                needed_splits[b] = req_route
            mv = None if args.skip_movies else resolve_movie(gf_dir, m)
            selected.append((m, ssq_files, mv))

    # Build movie plan (codec detection: HEVC direct copy vs H.264 auto-transcode)
    movie_jobs: List[Tuple[str, Path, str]] = []  # (dst_rel, src_mp4, codec)
    seen_dst_movs: Set[str] = set()
    for _, _, mv in selected:
        if mv:
            dst_name = mv[3].stem + ".wmv"
            if dst_name.lower() not in seen_dst_movs and dst_name.lower() not in w_all_mov_rels:
                seen_dst_movs.add(dst_name.lower())
                movie_jobs.append((dst_name, mv[3], detect_video_codec(mv[3])))
    for dst_name, src_mp4 in existing_movies_to_copy:
        if dst_name.lower() not in seen_dst_movs and dst_name.lower() not in w_all_mov_rels:
            seen_dst_movs.add(dst_name.lower())
            movie_jobs.append((dst_name, src_mp4, detect_video_codec(src_mp4)))

    h264_jobs = [j for j in movie_jobs if j[2] == "H264"]

    print(
        f"\nSync Delta Summary:\n"
        f"  + New official DDR WORLD songs : {len(selected)}\n"
        f"  ^ Existing song chart upgrades : {len(chart_upgrades)}\n"
        f"  * New/updated Split-SSQ entries: {len(needed_splits)}\n"
        f"  > New/missing movies           : {len(movie_jobs)} ({len(h264_jobs)} H.264 -> auto-HEVC, {len(movie_jobs) - len(h264_jobs)} already HEVC)"
    )

    for m, ssq_files, mv in selected:
        mc = (m.findtext("mcode") or "").strip()
        b = (m.findtext("basename") or "").strip()
        title = (m.findtext("title") or "").strip()
        ser = (m.findtext("series") or "21").strip()
        sp_tag = f" [SPLIT->{needed_splits[b]}]" if b in needed_splits else (" [SPLIT-OK]" if any("_" in p.stem for p in ssq_files) else "")
        mv_tag = f" [movie:{mv[3].name}/{detect_video_codec(mv[3])}]" if mv else ""
        print(f"  + [{mc}] {b:<6} (s{ser}) {title}{sp_tag}{mv_tag}")

    for w_mc, w_b, title, slots, mlv, _, ssq_files in chart_upgrades:
        sp_tag = f" [SPLIT->{needed_splits[w_b]}]" if w_b in needed_splits else ""
        print(f"  ^ [{w_mc}] {w_b:<6} slots={slots} -> {mlv} | {title}{sp_tag}")

    if needed_splits:
        print("\nSplit SSQ Table additions/updates needed in Spice2x JSON:")
        for b, r in sorted(needed_splits.items()):
            print(f"  * {b:<6} -> {r} (current={active_split_map.get(b)})")

    if skipped and args.verbose:
        for msg in skipped:
            print(f"  [SKIP] {msg}")

    # Optional Zenius-I-vanisher ddrmasterlist.txt check
    if args.masterlist:
        print("\n=== Zenius-I-vanisher ddrmasterlist.txt Cross-Check ===")
        master = fetch_ddrmasterlist()
        if master:
            sel_mcs = {int(m.findtext("mcode")) for m in (x[0] for x in selected)}
            w_mcs_int = {int(k) for k in w_by_mc if k and k.isdigit()}
            gf_mcs_int = {int(m.findtext("mcode")) for m in gf_root.findall("music") if (m.findtext("mcode") or "").isdigit()}
            if selected:
                matched = sum(int(m.findtext("mcode")) in master for m, _, _ in selected)
                print(f"  New delta songs found in ddrmasterlist.txt: {matched}/{len(selected)}")
                for m, _, _ in selected:
                    mc_i = int(m.findtext("mcode"))
                    b = (m.findtext("basename") or "").strip()
                    if mc_i not in master:
                        print(f"    [NOTE] [{mc_i}] {b} not yet in ddrmasterlist.txt")
                    elif master[mc_i][0] != b:
                        print(f"    [NOTE] [{mc_i}] basename GF={b} vs masterlist={master[mc_i][0]} (mcode matches)")
            missing_everywhere = [
                (mc, master[mc][0], master[mc][1])
                for mc in sorted(master)
                if mc >= 38600 and mc not in w_mcs_int and mc not in sel_mcs and mc not in gf_mcs_int
            ]
            print(f"  Official DDR WORLD songs (mcode >= 38600) in masterlist not yet in WORLD or GF: {len(missing_everywhere)}")
            for mc, mb, mt in missing_everywhere[:20]:
                print(f"    - [{mc}] {mb:<6} {mt}")

    if args.dry_run:
        validate_world_install(world_dir, active_split_map, patch_json_path, mp)
        if not getattr(args, "skip_plugin", False) and args.plugin and Path(args.plugin).is_dir():
            sync_asphyxia_plugin(world_dir, Path(args.plugin), dry_run=True, no_backup=args.no_backup)
        return 0

    if not selected and not chart_upgrades and not movie_jobs and not needed_splits:
        print("\nAlready up to date — nothing to sync!")
        ok = validate_world_install(world_dir, active_split_map, patch_json_path, mp)
        if not getattr(args, "skip_plugin", False) and args.plugin and Path(args.plugin).is_dir():
            ok = sync_asphyxia_plugin(world_dir, Path(args.plugin), dry_run=False, no_backup=args.no_backup) and ok
        return 0 if ok else 1

    # 1. Build XML fragments & convert jackets -> 192x192 BC1 thumbnails
    fragments: List[str] = []
    jackets_to_convert: Dict[str, Tuple[str, bytes]] = {}
    series_by_base: Dict[str, int] = {}
    for m, _, mv in selected:
        b = (m.findtext("basename") or "").strip()
        series = int(m.findtext("series") or "21")
        series_by_base[b] = series
        mv_xml = (mv[0], mv[1], mv[2]) if mv else None
        fragments.append(build_world_music_xml(m, movie_info=mv_xml))
        jk_members = read_arc(gf_jk_dir / f"{b}_jk.arc")
        img_member = f"data/jacket/{b}_jk.png"
        if img_member not in jk_members:
            cands = [k for k in jk_members if k.lower().endswith((".png", ".dds"))]
            if not cands:
                raise RuntimeError(f"{b}_jk.arc has no PNG/DDS member")
            img_member = cands[0]
        jackets_to_convert[b] = (os.path.splitext(img_member)[1].lower(), jk_members[img_member])

    dds_map: Dict[str, bytes] = {}
    if jackets_to_convert:
        print(f"\nGenerating {len(jackets_to_convert)} 192x192 DXT1 wheel thumbnail(s)...")
        dds_map = convert_jackets_to_thumbnails_dds(jackets_to_convert)

    # 2. Copy SSQ, XWB/XSB, jacket ARC
    w_ssq_dir = world_dir / "data" / "mdb_apx" / "ssq"
    w_dance_dir = world_dir / "data" / "sound" / "win" / "dance"
    w_jk_dir = world_dir / "data" / "arc" / "jacket"
    for m, ssq_files, _ in selected:
        b = (m.findtext("basename") or "").strip()
        for sp in ssq_files:
            shutil.copy2(sp, w_ssq_dir / sp.name)
        shutil.copy2(gf_dance_dir / f"{b}.xwb", w_dance_dir / f"{b}.xwb")
        shutil.copy2(gf_dance_dir / f"{b}.xsb", w_dance_dir / f"{b}.xsb")
        shutil.copy2(gf_jk_dir / f"{b}_jk.arc", w_jk_dir / f"{b}_jk.arc")

    for _, _, _, _, _, _, ssq_files in chart_upgrades:
        for sp in ssq_files:
            shutil.copy2(sp, w_ssq_dir / sp.name)

    # 3. Copy or auto-HEVC transcode movies
    if movie_jobs:
        print(f"Processing {len(movie_jobs)} movie(s)...")
        for dst_name, src_mp4, codec in movie_jobs:
            dst_path = w_mov_dir / dst_name
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            if codec == "H264" and not args.no_hevc:
                if not ffmpeg_path:
                    raise RuntimeError(
                        f"Cannot auto-transcode H.264 movie {src_mp4.name}: ffmpeg not found "
                        "(install ffmpeg, pass --ffmpeg, or pass --no-hevc)"
                    )
                in_sz, out_sz = transcode_to_hevc(ffmpeg_path, src_mp4, dst_path, crf=args.crf)
                print(f"  [HEVC] {dst_name}: {in_sz/1e6:.1f} -> {out_sz/1e6:.1f} MB (H.264 -> 8-bit hvc1)")
            else:
                shutil.copy2(src_mp4, dst_path)
                print(f"  [COPY] {dst_name}: {src_mp4.stat().st_size/1e6:.1f} MB ({codec})")

    # 4. Repack touched thumbnail ARCs & startup.arc
    by_series: Dict[int, List[str]] = {}
    for b, ser in series_by_base.items():
        by_series.setdefault(ser, []).append(b)
    w_tn_dir = world_dir / "data" / "arc" / "thumbnail"
    for ser, bases in sorted(by_series.items()):
        tn_arc_path = w_tn_dir / f"jacket_thumbnails_ja_{ser}.arc"
        if not args.no_backup:
            backup_once(tn_arc_path)
        tn_members = read_arc(tn_arc_path) if tn_arc_path.is_file() else {}
        for b in bases:
            tn_members[f"data/jacket/thumbnail/{b}_tn.dds"] = dds_map[b]
        sz = write_arc_uncompressed(tn_arc_path, tn_members)
        print(f"  Repacked {tn_arc_path.name}: {len(tn_members)} thumbnails (+{len(bases)}), {sz:,} B")

    if fragments or chart_upgrades:
        updated_xml = w_xml_bytes
        if chart_upgrades:
            up_map = {w_mc: (mlv, mlim) for w_mc, _, _, _, mlv, mlim, _ in chart_upgrades}
            updated_xml, n_patched = patch_existing_music_charts(updated_xml, up_map)
            print(f"  Patched {n_patched}/{len(chart_upgrades)} existing <music> entries")
        new_xml_bytes = insert_music_entries(updated_xml, fragments)
        new_count = len(ET.fromstring(new_xml_bytes).findall("music"))
        if not args.no_backup:
            backup_once(w_startup_path)
        w_members["data/gamedata/musicdb.xml"] = new_xml_bytes
        arc_sz = write_arc_uncompressed(w_startup_path, w_members)
        print(f"  Repacked startup.arc: {new_count} total songs, startup.arc={arc_sz:,} B")

    # 5. Auto-update Split SSQ Table (re-bake gamemdx.dll if baked, else update Spice2x JSON)
    if needed_splits:
        if split_is_baked:
            print(f"\nRe-baking Split SSQ Table into gamemdx.dll (+{len(needed_splits)} entry/entries)...")
            rc = mp.cmd_bake(world_dir, patch_json=patch_json_path, extra_splits=needed_splits)
            if rc != 0:
                raise RuntimeError("Re-baking gamemdx.dll failed verification")
        else:
            if not patch_json_path:
                raise RuntimeError(
                    f"New split-SSQ entries {list(needed_splits)} required, but no Spice2x patch JSON found under {world_dir}"
                )
            print(f"\nUpdating Split SSQ Table in {patch_json_path.name}...")
            if not args.no_backup:
                backup_once(patch_json_path)
            mp.update_split_ssq_in_json(world_dir, patch_json_path, needed_splits)
        active_split_map.update(needed_splits)

    # 6. Full post-sync validation
    ok = validate_world_install(world_dir, active_split_map, patch_json_path, mp)

    # 7. Sync Asphyxia MDX plugin (mdb_limited.xml, mdb_title.xml, data/world.ts)
    if not getattr(args, "skip_plugin", False) and args.plugin and Path(args.plugin).is_dir():
        ok = sync_asphyxia_plugin(world_dir, Path(args.plugin), dry_run=False, no_backup=args.no_backup) and ok
    return 0 if ok else 1


def _parse_ts_song_array(wts_text: str, var_name: str) -> Tuple[Dict[int, List[int]], int]:
    m = re.search(rf"export const {var_name}\s*=\s*\[(.*?)\n\]", wts_text, re.S)
    if not m:
        return {}, 0
    res: Dict[int, List[int]] = {}
    dups = 0
    for line in m.group(1).splitlines():
        mm = re.search(r"mcode:\s*(\d+).*?diffLv:\s*\[([^\]]+)\]", line)
        if mm:
            mc = int(mm.group(1))
            dl = [int(x.strip()) for x in mm.group(2).split(",")]
            if mc in res:
                dups += 1
            else:
                res[mc] = dl
    return res, dups


def _sync_ts_song_array(
    wts_text: str,
    var_name: str,
    live_mdb: Dict[int, Tuple[str, List[int]]],
) -> Tuple[str, int, int]:
    m = re.search(rf"(export const {var_name}\s*=\s*\[)(.*?)(\n\])", wts_text, re.S)
    if not m:
        return wts_text, 0, 0
    seen: Set[int] = set()
    updated = 0
    deduped = 0
    new_lines: List[str] = []
    for line in m.group(2).splitlines():
        mm = re.search(
            r"(mcode:\s*(\d+),\s*limited_ary:\s*\[)([^\]]*)(\],\s*diffLv:\s*\[)([^\]]+)(\])",
            line,
        )
        if not mm:
            new_lines.append(line)
            continue
        mc = int(mm.group(2))
        if mc in seen:
            deduped += 1
            continue
        seen.add(mc)
        if mc in live_mdb:
            _, live_dl = live_mdb[mc]
            if 255 not in live_dl and len(live_dl) == 10:
                lim_inner = mm.group(3).strip()
                old_lim = [int(x.strip()) for x in lim_inner.split(",")] if lim_inner else []
                old_dl = [int(x.strip()) for x in mm.group(5).split(",")]
                if old_dl != live_dl:
                    if old_lim:
                        default_lim = next((v for v in old_lim if v != -1), 0)
                        new_lim = [
                            -1 if live_dl[i] == 0 else (old_lim[i] if i < len(old_lim) and old_lim[i] != -1 else default_lim)
                            for i in range(10)
                        ]
                        lim_str = ", ".join(str(x) for x in new_lim)
                    else:
                        lim_str = ""
                    dl_str = ", ".join(str(x) for x in live_dl)
                    line = (
                        line[: mm.start(1)]
                        + mm.group(1)
                        + lim_str
                        + mm.group(4)
                        + dl_str
                        + mm.group(6)
                        + line[mm.end(6) :]
                    )
                    updated += 1
        new_lines.append(line)
    out_text = wts_text[: m.start(2)] + "\n".join(new_lines) + wts_text[m.end(2) :]
    return out_text, updated, deduped


def _audit_plugin_vs_live(
    live_mdb: Dict[int, Tuple[str, List[int]]],
    lim_path: Path,
    title_path: Path,
    world_ts_path: Path,
) -> Dict[str, Any]:
    def _parse_xml_file(p: Path) -> Dict[int, List[int]]:
        if not p.is_file():
            return {}
        root = ET.fromstring(p.read_bytes())
        return {
            int(m.findtext("mcode")): [int(x) for x in (m.findtext("diffLv") or "").split()]
            for m in root.findall("music")
            if (m.findtext("mcode") or "").isdigit()
        }

    lim_mdb = _parse_xml_file(lim_path)
    title_mdb = _parse_xml_file(title_path)
    wts = world_ts_path.read_text(encoding="utf-8") if world_ts_path.is_file() else ""
    songs_world, sw_dups = _parse_ts_song_array(wts, "SONGS_WORLD")
    songs_override, so_dups = _parse_ts_song_array(wts, "SONGS_OVERRIDE_WORLD")

    missing_load: List[int] = []
    missing_title: List[int] = []
    stale_diff: List[Tuple[int, str, List[int], List[int]]] = []
    for mc, (title, live_dl) in live_mdb.items():
        if mc not in title_mdb:
            missing_title.append(mc)
        if 255 in live_dl:
            continue
        if mc in songs_world:
            eff = songs_world[mc]
        elif mc in lim_mdb:
            eff = songs_override[mc] if mc in songs_override else lim_mdb[mc]
        else:
            missing_load.append(mc)
            continue
        if eff != live_dl:
            stale_diff.append((mc, title, eff, live_dl))

    return {
        "lim_count": len(lim_mdb),
        "title_count": len(title_mdb),
        "missing_load": missing_load,
        "missing_title": missing_title,
        "stale_diff": stale_diff,
        "sw_dups": sw_dups,
        "so_dups": so_dups,
    }


def sync_asphyxia_plugin(
    world_dir: Path,
    plugin_dir: Path,
    dry_run: bool = False,
    no_backup: bool = False,
) -> bool:
    """Sync Asphyxia MDX plugin (mdb_limited.xml, mdb_title.xml, data/world.ts) from live startup.arc."""
    startup_path = world_dir / "data" / "arc" / "startup.arc"
    uploads_dir = plugin_dir / "webui" / "uploads"
    lim_path = uploads_dir / "mdb_limited.xml"
    title_path = uploads_dir / "mdb_title.xml"
    world_ts_path = plugin_dir / "data" / "world.ts"

    print(f"\n=== Asphyxia MDX Plugin Sync ({'DRY RUN' if dry_run else 'LIVE'}) ===")
    print(f"  WORLD source : {startup_path}")
    print(f"  Plugin target: {plugin_dir}")

    if not startup_path.is_file():
        print(f"  [ERROR] Missing {startup_path}")
        return False
    if not world_ts_path.is_file():
        print(f"  [ERROR] Missing {world_ts_path}")
        return False

    w_members = read_arc(startup_path)
    xml_bytes = w_members["data/gamedata/musicdb.xml"]
    w_root = ET.fromstring(xml_bytes)
    live_mdb: Dict[int, Tuple[str, List[int]]] = {}
    for m in w_root.findall("music"):
        mc_txt = (m.findtext("mcode") or "").strip()
        if mc_txt.isdigit():
            live_mdb[int(mc_txt)] = (
                (m.findtext("title") or "").strip(),
                [int(x) for x in (m.findtext("diffLv") or "").split()],
            )

    before = _audit_plugin_vs_live(live_mdb, lim_path, title_path, world_ts_path)
    print(
        f"  Live startup.arc : {len(live_mdb)} songs\n"
        f"  Plugin before    : mdb_limited={before['lim_count']}, mdb_title={before['title_count']}\n"
        f"    Missing from musicdata_load : {len(before['missing_load'])}\n"
        f"    Missing from mdb_title.xml  : {len(before['missing_title'])}\n"
        f"    Stale/mismatched diffLv     : {len(before['stale_diff'])}\n"
        f"    Duplicate world.ts mcodes   : {before['sw_dups'] + before['so_dups']}"
    )

    if dry_run:
        return True

    uploads_dir.mkdir(parents=True, exist_ok=True)
    for target in (lim_path, title_path):
        if target.is_file() and not no_backup:
            bak = backup_once(target)
            if bak:
                print(f"  Backup created: {bak}")
        if not target.is_file() or target.read_bytes() != xml_bytes:
            target.write_bytes(xml_bytes)
            print(f"  Updated {target.name} ({len(xml_bytes):,} bytes, {len(live_mdb)} songs)")

    wts_orig = world_ts_path.read_text(encoding="utf-8")
    wts_new, sw_upd, sw_dedup = _sync_ts_song_array(wts_orig, "SONGS_WORLD", live_mdb)
    wts_new, so_upd, so_dedup = _sync_ts_song_array(wts_new, "SONGS_OVERRIDE_WORLD", live_mdb)
    if wts_new != wts_orig:
        if not no_backup:
            bak = backup_once(world_ts_path)
            if bak:
                print(f"  Backup created: {bak}")
        world_ts_path.write_text(wts_new, encoding="utf-8")
        print(
            f"  Updated data/world.ts: SONGS_WORLD updated={sw_upd} deduped={sw_dedup}, "
            f"SONGS_OVERRIDE_WORLD updated={so_upd} deduped={so_dedup}"
        )

    after = _audit_plugin_vs_live(live_mdb, lim_path, title_path, world_ts_path)
    ok = (
        len(after["missing_load"]) == 0
        and len(after["missing_title"]) == 0
        and len(after["stale_diff"]) == 0
        and (after["sw_dups"] + after["so_dups"]) == 0
    )

    # Optional Node TS syntax check
    node_exe = shutil.which("node")
    if node_exe:
        js_check = (
            "const fs=require('fs'),{stripTypeScriptTypes}=require('module'),cp=require('child_process');"
            f"const js=stripTypeScriptTypes(fs.readFileSync({json.dumps(str(world_ts_path))},'utf8'));"
            "const r=cp.spawnSync(process.execPath,['--input-type=module','--check'],{input:js,encoding:'utf8'});"
            "if(r.status!==0){console.error(r.stderr);process.exit(1);}"
        )
        r = subprocess.run([node_exe, "-e", js_check], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"  [ERROR] data/world.ts syntax check failed:\n{r.stderr}")
            ok = False
        else:
            print("  data/world.ts syntax check: PASS")

    print(
        f"  Plugin after     : missing_load={len(after['missing_load'])}, "
        f"missing_title={len(after['missing_title'])}, "
        f"stale_diff={len(after['stale_diff'])}, "
        f"dup_mcodes={after['sw_dups'] + after['so_dups']}"
    )
    print(f"  Plugin Sync Result: {'PASS' if ok else 'FAIL'}")
    return ok


def cmd_sync_plugin(args: argparse.Namespace) -> int:
    ok = sync_asphyxia_plugin(
        Path(args.world),
        Path(args.plugin),
        dry_run=args.dry_run,
        no_backup=args.no_backup,
    )
    return 0 if ok else 1


def cmd_port(args: argparse.Namespace) -> int:
    gf_dir = Path(args.gf)
    world_dir = Path(args.world)

    w_startup_path = world_dir / "data" / "arc" / "startup.arc"
    gf_startup_path = gf_dir / "data" / "arc" / "startup.arc"

    print(f"Reading startup.arc from GF and WORLD...")
    gf_members = read_arc(gf_startup_path)
    w_members = read_arc(w_startup_path)
    gf_root = ET.fromstring(gf_members["data/gamedata/musicdb.xml"])
    w_xml_bytes = w_members["data/gamedata/musicdb.xml"]
    w_root = ET.fromstring(w_xml_bytes)

    w_by_mc = {m.findtext("mcode"): m for m in w_root.findall("music")}
    w_by_base = {m.findtext("basename"): m for m in w_root.findall("music")}
    w_norm_titles = {
        re.sub(r"\s+", "", (m.findtext("title") or "").lower())
        for m in w_root.findall("music")
    }
    w_mcodes = set(w_by_mc.keys())
    w_bases = set(w_by_base.keys())

    requested: Optional[Set[str]] = None
    if args.songs:
        requested = {s.strip() for s in args.songs.split(",") if s.strip()}

    gf_ssq_dir = gf_dir / "data" / "mdb_apx" / "ssq"
    gf_dance_dir = gf_dir / "data" / "sound" / "win" / "dance"
    gf_jk_dir = gf_dir / "data" / "arc" / "jacket"
    w_mov_dir = world_dir / "data" / "mdb_apx" / "movie"

    selected: List[Tuple[ET.Element, List[Path], Optional[Tuple[int, Optional[str], Optional[str], Path]]]] = []
    chart_upgrades: List[Tuple[str, str, str, List[int], List[int], List[int], List[Path]]] = []
    existing_movies_to_copy: List[Tuple[str, Path]] = []
    skipped: List[str] = []

    for m in gf_root.findall("music"):
        mc = (m.findtext("mcode") or "").strip()
        b = (m.findtext("basename") or "").strip()
        if requested is not None and b not in requested and mc not in requested:
            continue

        # Check if song already exists in WORLD (same mcode, or basename collision)
        wm_mc = w_by_mc.get(mc)
        wm_base = w_by_base.get(b)
        if wm_mc is not None or wm_base is not None:
            wm = wm_mc if wm_mc is not None else wm_base
            assert wm is not None
            w_mc = (wm.findtext("mcode") or "").strip()
            w_b = (wm.findtext("basename") or "").strip()
            if args.update_charts and wm_mc is not None and w_b == b:
                glv = [int(x) for x in (m.findtext("diffLv") or "").split()]
                wlv = [int(x) for x in (wm.findtext("diffLv") or "").split()]
                wlim = [int(x) for x in (wm.findtext("limited_ary") or "").split()]
                if len(glv) == 10 and len(wlv) == 10 and len(wlim) == 10:
                    new_slots = [
                        i for i in range(10)
                        if glv[i] > 0 and glv[i] != 255 and (wlv[i] == 0 or wlv[i] == 255)
                    ]
                    if new_slots:
                        merged_lv = list(wlv)
                        merged_lim = list(wlim)
                        for s in new_slots:
                            merged_lv[s] = glv[s]
                            merged_lim[s] = 0
                        ssq_files, errs = verify_song_ssqs(gf_ssq_dir, b, merged_lv)
                        if errs:
                            skipped.append(f"{w_b} ({w_mc}) chart upgrade failed: {'; '.join(errs)}")
                        else:
                            chart_upgrades.append(
                                (w_mc, w_b, (wm.findtext("title") or w_b).strip(), new_slots, merged_lv, merged_lim, ssq_files)
                            )
            w_mv_txt = (wm.findtext("movie") or "").strip()
            if args.copy_existing_movies and w_mv_txt and w_mv_txt != "0" and w_b == b:
                mv = resolve_movie(gf_dir, m)
                if mv:
                    w_ov = (wm.findtext("movieoverride") or "").strip()
                    w_stem = w_ov if w_ov else w_b
                    dst_name = f"{w_stem}.mp4" if args.keep_mp4_ext else f"{w_stem}.wmv"
                    if not (w_mov_dir / dst_name).is_file():
                        existing_movies_to_copy.append((dst_name, mv[3]))
            if requested is not None and not args.update_charts:
                skipped.append(f"{b} ({mc}): already in WORLD")
            continue

        if args.world_only:
            gflag = int(m.findtext("genreflag") or "0")
            mc_int = int(mc) if mc.isdigit() else 0
            norm_t = re.sub(r"\s+", "", (m.findtext("title") or "").lower())
            if not (gflag & 256) or (gflag & 1024) or mc_int < 38600 or norm_t in w_norm_titles:
                skipped.append(f"{b} ({mc}): non-official-WORLD or duplicate (--world-only)")
                continue

        diff_lv = [int(x) for x in (m.findtext("diffLv") or "").split()]
        ssq_files, errs = verify_song_ssqs(gf_ssq_dir, b, diff_lv)
        if errs:
            skipped.append(f"{b} ({mc}): SSQ validation failed: {'; '.join(errs)}")
            continue

        is_split = any("_" in p.stem for p in ssq_files)
        if is_split and args.skip_splits:
            skipped.append(f"{b} ({mc}): split-SSQ skipped (--skip-splits)")
            continue

        for req_path, desc in [
            (gf_dance_dir / f"{b}.xwb", "XWB"),
            (gf_dance_dir / f"{b}.xsb", "XSB"),
            (gf_jk_dir / f"{b}_jk.arc", "jacket ARC"),
        ]:
            if not req_path.is_file():
                skipped.append(f"{b} ({mc}): missing {desc} ({req_path.name})")
                break
        else:
            mv = resolve_movie(gf_dir, m) if args.copy_movies else None
            selected.append((m, ssq_files, mv))

    if requested is not None:
        found_keys = set()
        for m, _, _ in selected:
            found_keys.add((m.findtext("basename") or "").strip())
            found_keys.add((m.findtext("mcode") or "").strip())
        for w_mc, w_b, *_ in chart_upgrades:
            found_keys.add(w_b)
            found_keys.add(w_mc)
        missing_req = requested - found_keys
        if missing_req:
            print(f"Note: requested items not ported/updated: {sorted(missing_req)}")

    for msg in skipped:
        if requested is not None or args.verbose:
            print(f"  [SKIP] {msg}")

    if not selected and not chart_upgrades and not existing_movies_to_copy:
        print("Nothing to port or update.")
        return 1

    print(
        f"\nPlan for {world_dir}: "
        f"{len(selected)} new song(s), "
        f"{len(chart_upgrades)} existing song chart upgrade(s), "
        f"{len(existing_movies_to_copy)} existing song missing movie(s)"
    )

    fragments: List[str] = []
    jackets_to_convert: Dict[str, Tuple[str, bytes]] = {}
    series_by_base: Dict[str, int] = {}

    for m, ssq_files, mv in selected:
        b = (m.findtext("basename") or "").strip()
        mc = (m.findtext("mcode") or "").strip()
        title = (m.findtext("title") or "").strip()
        series = int(m.findtext("series") or "21")
        series_by_base[b] = series

        mv_xml = (mv[0], mv[1], mv[2]) if mv else None
        frag = build_world_music_xml(m, movie_info=mv_xml)
        fragments.append(frag)

        # Extract jacket image (.png or 32bpp .dds) from GF's <b>_jk.arc
        jk_members = read_arc(gf_jk_dir / f"{b}_jk.arc")
        img_member = f"data/jacket/{b}_jk.png"
        if img_member not in jk_members:
            candidates = [
                k for k in jk_members
                if k.lower().endswith(".png") or k.lower().endswith(".dds")
            ]
            if not candidates:
                raise RuntimeError(f"{b}_jk.arc has no PNG/DDS member (members={list(jk_members)})")
            img_member = candidates[0]
        ext = os.path.splitext(img_member)[1].lower()
        jackets_to_convert[b] = (ext, jk_members[img_member])

        if len(selected) <= 20 or args.verbose:
            ssq_names = [p.name for p in ssq_files]
            mv_desc = f", movie={mv[3].name} (<movie>{mv[0]}</movie>)" if mv else ""
            print(f"  + [{mc}] {b} (series {series}) \"{title}\" | ssq={ssq_names}{mv_desc}")

    if chart_upgrades:
        print(f"\nExisting song chart upgrades ({len(chart_upgrades)}):")
        for w_mc, w_b, title, slots, mlv, mlim, ssq_files in chart_upgrades:
            if len(chart_upgrades) <= 60 or args.verbose:
                print(f"  ^ [{w_mc}] {w_b} slots={slots} -> {mlv} | \"{title}\" ({[p.name for p in ssq_files]})")

    if args.dry_run:
        if len(fragments) <= 10:
            print("\n--- DRY RUN: synthesized musicdb.xml fragments ---")
            print("".join(fragments))
        return 0

    # 1. Convert 512x512 PNG/DDS jackets -> 192x192 DXT1 (BC1) DDS thumbnails (parallel C#)
    dds_map: Dict[str, bytes] = {}
    if jackets_to_convert:
        print(f"\nGenerating {len(jackets_to_convert)} 192x192 DXT1 (BC1) wheel thumbnail(s)...")
        dds_map = convert_jackets_to_thumbnails_dds(jackets_to_convert)
        print(f"  Generated {len(dds_map)} DDS file(s) ({THUMBNAIL_DDS_LEN} bytes each).")

    # 2. Copy per-song loose assets (SSQ, XWB/XSB, jacket ARC, optional movies)
    w_ssq_dir = world_dir / "data" / "mdb_apx" / "ssq"
    w_dance_dir = world_dir / "data" / "sound" / "win" / "dance"
    w_jk_dir = world_dir / "data" / "arc" / "jacket"

    if selected:
        print(f"Copying assets for {len(selected)} new song(s)...")
    for idx, (m, ssq_files, mv) in enumerate(selected, 1):
        b = (m.findtext("basename") or "").strip()
        for sp in ssq_files:
            shutil.copy2(sp, w_ssq_dir / sp.name)
        shutil.copy2(gf_dance_dir / f"{b}.xwb", w_dance_dir / f"{b}.xwb")
        shutil.copy2(gf_dance_dir / f"{b}.xsb", w_dance_dir / f"{b}.xsb")
        shutil.copy2(gf_jk_dir / f"{b}_jk.arc", w_jk_dir / f"{b}_jk.arc")
        if mv:
            mp4_src = mv[3]
            dst_name = mp4_src.name if args.keep_mp4_ext else (mp4_src.stem + ".wmv")
            dst_path = w_mov_dir / dst_name
            if not dst_path.is_file():
                shutil.copy2(mp4_src, dst_path)
        if idx % 250 == 0 or idx == len(selected):
            print(f"  Copied {idx}/{len(selected)} new songs...")

    if chart_upgrades:
        print(f"Copying updated SSQ files for {len(chart_upgrades)} existing song(s)...")
        for w_mc, w_b, title, slots, mlv, mlim, ssq_files in chart_upgrades:
            for sp in ssq_files:
                shutil.copy2(sp, w_ssq_dir / sp.name)

    if existing_movies_to_copy:
        print(f"Copying {len(existing_movies_to_copy)} missing movie(s) for existing WORLD songs...")
        copied_names: Set[str] = set()
        for dst_name, mp4_src in existing_movies_to_copy:
            if dst_name in copied_names:
                continue
            copied_names.add(dst_name)
            dst_path = w_mov_dir / dst_name
            if not dst_path.is_file():
                shutil.copy2(mp4_src, dst_path)

    # 3. Repack touched jacket_thumbnails_ja_<series>.arc archives
    by_series: Dict[int, List[str]] = {}
    for b, ser in series_by_base.items():
        by_series.setdefault(ser, []).append(b)

    w_tn_dir = world_dir / "data" / "arc" / "thumbnail"
    for ser, bases in sorted(by_series.items()):
        tn_arc_path = w_tn_dir / f"jacket_thumbnails_ja_{ser}.arc"
        if not args.no_backup:
            bak = backup_once(tn_arc_path)
            if bak:
                print(f"  Backup created: {bak}")
        tn_members = read_arc(tn_arc_path) if tn_arc_path.is_file() else {}
        for b in bases:
            tn_members[f"data/jacket/thumbnail/{b}_tn.dds"] = dds_map[b]
        sz = write_arc_uncompressed(tn_arc_path, tn_members)
        print(
            f"  Repacked {tn_arc_path.name}: {len(tn_members)} thumbnails "
            f"(+{len(bases)} new), {sz:,} bytes (uncompressed, 64B-aligned)"
        )

    # 4. Update musicdb.xml (patch existing chart upgrades + append new entries) and repack startup.arc
    if fragments or chart_upgrades:
        updated_xml = w_xml_bytes
        if chart_upgrades:
            up_map = {w_mc: (mlv, mlim) for w_mc, _, _, _, mlv, mlim, _ in chart_upgrades}
            updated_xml, n_patched = patch_existing_music_charts(updated_xml, up_map)
            print(f"  Patched {n_patched}/{len(chart_upgrades)} existing <music> entries in musicdb.xml")
        new_xml_bytes = insert_music_entries(updated_xml, fragments)
        new_root = ET.fromstring(new_xml_bytes)
        new_count = len(new_root.findall("music"))

        if not args.no_backup:
            bak = backup_once(w_startup_path)
            if bak:
                print(f"  Backup created: {bak}")

        w_members["data/gamedata/musicdb.xml"] = new_xml_bytes
        arc_sz = write_arc_uncompressed(w_startup_path, w_members)
        print(
            f"  Repacked startup.arc: {new_count} total songs "
            f"(+{len(selected)} new, {len(chart_upgrades)} chart upgrades), "
            f"musicdb.xml={len(new_xml_bytes):,} B, startup.arc={arc_sz:,} B"
        )
    print("\nDone!")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Standalone GF -> DDR WORLD song porter.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="Inspect GF-only songs, splits, and movies")
    p_list.add_argument("--gf", default=DEFAULT_GF_DIR)
    p_list.add_argument("--world", default=DEFAULT_WORLD_DIR)
    p_list.add_argument("--world-only", action="store_true", help="Filter to official DDR WORLD songs only")

    p_sync = sub.add_parser(
        "sync",
        help="Analyze and incrementally sync official DDR WORLD songs, chart upgrades, HEVC movies, and Split-SSQ patches from GF",
    )
    p_sync.add_argument("--gf", default=DEFAULT_GF_DIR)
    p_sync.add_argument("--world", default=DEFAULT_WORLD_DIR)
    p_sync.add_argument("--patch-json", help="Explicit Spice2x patch JSON path (defaults to <world>/patches/MDX-*.json)")
    p_sync.add_argument("--ffmpeg", help="Explicit ffmpeg.exe path for H.264 -> HEVC transcoding")
    p_sync.add_argument("--crf", type=int, default=27, help="libx265 CRF quality for H.264 -> HEVC transcoding (default 27)")
    p_sync.add_argument("--masterlist", action="store_true", help="Cross-check against live Zenius-I-vanisher ddrmasterlist.txt")
    p_sync.add_argument("--no-hevc", action="store_true", help="Copy H.264 movies directly as .wmv instead of auto-transcoding to 8-bit HEVC")
    p_sync.add_argument("--skip-movies", action="store_true", help="Skip copying/converting movies")
    p_sync.add_argument("--all-songs", action="store_true", help="Include legacy/custom GF songs (default is official DDR WORLD only)")
    p_sync.add_argument("--plugin", default=DEFAULT_PLUGIN_DIR, help="Asphyxia MDX plugin directory to keep in sync (default: mdx-3.2.3-fork)")
    p_sync.add_argument("--skip-plugin", action="store_true", help="Skip syncing Asphyxia MDX plugin XMLs & data/world.ts")
    p_sync.add_argument("--dry-run", action="store_true", help="Analyze delta and validate current install without modifying any files")
    p_sync.add_argument("--no-backup", action="store_true", help="Skip .orig.bak creation")
    p_sync.add_argument("-v", "--verbose", action="store_true")

    p_sp = sub.add_parser(
        "sync-plugin",
        help="Sync Asphyxia MDX plugin (mdb_limited.xml, mdb_title.xml, data/world.ts) from live startup.arc",
    )
    p_sp.add_argument("--world", default=DEFAULT_WORLD_DIR)
    p_sp.add_argument("--plugin", default=DEFAULT_PLUGIN_DIR)
    p_sp.add_argument("--dry-run", action="store_true", help="Audit plugin drift without modifying any files")
    p_sp.add_argument("--no-backup", action="store_true", help="Skip .orig.bak creation")

    p_port = sub.add_parser("port", help="Port selected or all eligible songs from GF to WORLD")
    p_port.add_argument("--gf", default=DEFAULT_GF_DIR)
    p_port.add_argument("--world", default=DEFAULT_WORLD_DIR)
    grp = p_port.add_mutually_exclusive_group(required=True)
    grp.add_argument("--songs", help="Comma-separated basenames or mcodes (e.g. gien,bi83)")
    grp.add_argument("--all", action="store_true", help="Port all eligible GF-only songs (including removed legacy & GF customs)")
    grp.add_argument("--world-only", action="store_true", help="Port only official DDR WORLD songs (genreflag & 256, mcode >= 38600, no fan customs or removed legacy songs)")
    p_port.add_argument("--update-charts", action="store_true", help="Also upgrade existing WORLD songs that gained new charts (e.g. Challenge) in GF")
    p_port.add_argument("--copy-movies", action="store_true", help="Copy .mp4 movies for new songs (saved as .wmv for DirectShow/LAV sniffing) and keep <movie> tags")
    p_port.add_argument("--copy-existing-movies", action="store_true", help="Also copy missing GF movies (saved as .wmv) for existing WORLD songs that already have <movie> tags")
    p_port.add_argument("--keep-mp4-ext", action="store_true", help="Keep .mp4 extension instead of saving as .wmv (requires Spice2x 'Force .mp4 movies' patch)")
    p_port.add_argument("--skip-splits", action="store_true", help="Skip split-SSQ songs")
    p_port.add_argument("--dry-run", action="store_true", help="Validate and print XML without writing files")
    p_port.add_argument("--no-backup", action="store_true", help="Skip .orig.bak creation")
    p_port.add_argument("-v", "--verbose", action="store_true")

    args = parser.parse_args()
    if args.cmd == "list":
        return cmd_list(args)
    if args.cmd == "port":
        return cmd_port(args)
    if args.cmd == "sync":
        return cmd_sync(args)
    if args.cmd == "sync-plugin":
        return cmd_sync_plugin(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
