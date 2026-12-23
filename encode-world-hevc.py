#!/usr/bin/env python3
"""
encode-world-hevc.py — Pipelined, resumable full-resolution 8-bit HEVC (hvc1)
batch encoder for DDR WORLD data/mdb_apx/movie/.

Pulls native Konami VC-1 .wmv masters from a source directory (e.g. SMB share
\\ELITEDESK-705\Games\MDX-003-2026022400\data\mdb_apx\movie) using a single
sequential network-read lock to avoid Wi-Fi/SMB thrashing, encodes in parallel
with libx265 (8-bit yuv420p, hvc1, MP4 container saved as .wmv, original
resolution & framerate preserved, audio stripped), and also converts any
remaining local H.264 or large stock VC-1 .wmv files so zero H.264 files remain
(eliminating any need for DirectShow H.264 registry tweaks on any PC).

Resumable via a state JSON file outside the game's movie/ folder.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

DEFAULT_FFMPEG = r"C:\Program Files\HakuNeko Desktop\ffmpeg.exe"
DEFAULT_REMOTE_SRC = r"\\ELITEDESK-705\Games\MDX-003-2026022400\data\mdb_apx\movie"
DEFAULT_LOCAL_DST = r"D:\MDX-003-2026032400\data\mdb_apx\movie"
DEFAULT_STATE_FILE = str(Path(__file__).resolve().parent / "hevc_encode_state.json")

# Keep tiny system background grade clips untouched
SKIP_LOCAL_RELS = {
    "background/ddrw_bg_grade.wmv",
    "background/ddrw_bg_grade_start.wmv",
}


def detect_codec(path: Path) -> str:
    """Fast container/codec sniff without spawning ffprobe."""
    if not path.is_file() or path.stat().st_size == 0:
        return "EMPTY"
    with open(path, "rb") as f:
        head = f.read(65536)
    if head[:4] == b"\x30\x26\xb2\x75":
        return "WMV"
    # Check start + end of MP4 (moov may be at head or tail)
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


def verify_hevc_output(path: Path) -> bool:
    if not path.is_file() or path.stat().st_size < 4096:
        return False
    with open(path, "rb") as f:
        head = f.read(65536)
    return b"ftyp" in head[:32] and (b"hvc1" in head or b"hev1" in head)


def load_state(state_path: Path) -> Dict[str, dict]:
    if state_path.is_file():
        try:
            return json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_state_atomic(state_path: Path, state: Dict[str, dict]) -> None:
    tmp = state_path.with_suffix(state_path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, state_path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Resumable full-res HEVC batch encoder for DDR WORLD movies.")
    parser.add_argument("--ffmpeg", default=DEFAULT_FFMPEG)
    parser.add_argument("--remote-src", default=DEFAULT_REMOTE_SRC)
    parser.add_argument("--dst", default=DEFAULT_LOCAL_DST)
    parser.add_argument("--state", default=DEFAULT_STATE_FILE)
    parser.add_argument("--crf", type=int, default=27)
    parser.add_argument("--preset", default="fast")
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--pools", type=int, default=4, help="x265 thread pool per worker")
    parser.add_argument("--skip-local-wmv", action="store_true", help="Do not re-encode local stock VC-1 files not in remote-src")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    ffmpeg = Path(args.ffmpeg)
    remote_src = Path(args.remote_src)
    dst_root = Path(args.dst)
    state_path = Path(args.state)

    if not ffmpeg.is_file():
        print(f"ERROR: ffmpeg not found at {ffmpeg}", file=sys.stderr)
        return 1
    if not dst_root.is_dir():
        print(f"ERROR: dst movie dir not found at {dst_root}", file=sys.stderr)
        return 1

    state = load_state(state_path)

    # Pre-seed already verified harm.wmv and gien.wmv from our live test if not yet recorded
    for rel, src_hint in [
        ("harm.wmv", str(remote_src / "harm.wmv")),
        ("gien.wmv", str(dst_root / "gien.wmv")),
    ]:
        dp = dst_root / rel
        if rel not in state and dp.is_file() and detect_codec(dp) == "HEVC":
            # Only pre-seed harm.wmv if it's our 720p CRF27 (~13.6 MB, > 11 MB vs GF's 9.3 MB)
            if rel == "harm.wmv" and dp.stat().st_size < 11_000_000:
                continue
            state[rel] = {
                "src": src_hint,
                "dst_size": dp.stat().st_size,
                "codec": "hvc1",
                "crf": args.crf,
                "seeded": True,
            }

    # Build job list: (rel_posix, src_path, is_remote, reason)
    jobs: List[Tuple[str, Path, bool, str]] = []
    remote_rels: set[str] = set()

    if remote_src.is_dir():
        for sp in sorted(remote_src.rglob("*.wmv")):
            # Skip empty files and Konami's 13,186-byte removed-license dummy stubs
            if not sp.is_file() or sp.stat().st_size <= 20_000:
                continue
            rel = sp.relative_to(remote_src).as_posix().lower()
            remote_rels.add(rel)
            dp = dst_root / rel
            prev = state.get(rel)
            if prev and prev.get("codec") == "hvc1" and dp.is_file() and dp.stat().st_size == prev.get("dst_size"):
                continue
            jobs.append((rel, sp, True, "remote-master"))
    else:
        print(f"WARNING: remote_src not accessible: {remote_src}", file=sys.stderr)

    # Local-only files: convert all H.264 (mandatory so no bat needed) + optionally large local stock VC-1
    for dp in sorted(dst_root.rglob("*.wmv")):
        if not dp.is_file():
            continue
        rel = dp.relative_to(dst_root).as_posix().lower()
        if rel in remote_rels or rel in SKIP_LOCAL_RELS:
            continue
        prev = state.get(rel)
        if prev and prev.get("codec") == "hvc1" and dp.stat().st_size == prev.get("dst_size"):
            continue
        codec = detect_codec(dp)
        if codec == "H264":
            jobs.append((rel, dp, False, "local-h264"))
        elif codec == "WMV" and not args.skip_local_wmv:
            jobs.append((rel, dp, False, "local-wmv"))

    n_remote = sum(1 for j in jobs if j[3] == "remote-master")
    n_h264 = sum(1 for j in jobs if j[3] == "local-h264")
    n_lwmv = sum(1 for j in jobs if j[3] == "local-wmv")
    print(
        f"HEVC Batch Plan (libx265 preset={args.preset} crf={args.crf}, workers={args.workers}, pools={args.pools}):\n"
        f"  Already done (skipped via state): {len(state)}\n"
        f"  Pending jobs: {len(jobs)} (remote masters={n_remote}, local H.264={n_h264}, local VC-1={n_lwmv})",
        flush=True,
    )

    if args.dry_run or not jobs:
        if not args.dry_run:
            save_state_atomic(state_path, state)
        return 0

    save_state_atomic(state_path, state)

    smb_lock = threading.Lock()
    state_lock = threading.Lock()
    stats = {
        "done": 0,
        "failed": 0,
        "src_bytes": 0,
        "dst_bytes": 0,
    }
    failures: List[Tuple[str, str]] = []
    t_start = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="world_hevc_") as tmpdir:
        tmp_root = Path(tmpdir)

        def process_one(job: Tuple[str, Path, bool, str]) -> None:
            rel, src_path, is_remote, reason = job
            dst_path = dst_root / rel
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            safe_id = rel.replace("/", "__")
            local_in = tmp_root / f"in_{safe_id}"
            local_out = dst_path.with_suffix(".hevc.tmp")

            try:
                if is_remote:
                    # Single sequential SMB reader to maximize Wi-Fi throughput & avoid thrashing
                    last_err: Optional[Exception] = None
                    for attempt in range(1, 4):
                        try:
                            with smb_lock:
                                shutil.copyfile(src_path, local_in)
                            last_err = None
                            break
                        except Exception as exc:
                            last_err = exc
                            time.sleep(2 * attempt)
                    if last_err is not None:
                        raise RuntimeError(f"SMB copy failed after 3 attempts: {last_err}")
                    enc_in = local_in
                else:
                    enc_in = src_path

                src_sz = enc_in.stat().st_size
                cmd = [
                    str(ffmpeg),
                    "-y",
                    "-hide_banner",
                    "-loglevel", "error",
                    "-i", str(enc_in),
                    "-an",
                    "-vf", "scale=trunc(iw/2)*2:trunc(ih/2)*2",
                    "-c:v", "libx265",
                    "-preset", args.preset,
                    "-crf", str(args.crf),
                    "-x265-params", f"log-level=error:pools={args.pools}",
                    "-pix_fmt", "yuv420p",
                    "-tag:v", "hvc1",
                    "-movflags", "+faststart",
                    "-f", "mp4",
                    str(local_out),
                ]
                res = subprocess.run(cmd, capture_output=True, text=True)
                if res.returncode != 0:
                    raise RuntimeError(f"ffmpeg rc={res.returncode}: {res.stderr.strip()[:300]}")
                if not verify_hevc_output(local_out):
                    raise RuntimeError("Output failed hvc1/ftyp verification")

                dst_sz = local_out.stat().st_size
                os.replace(local_out, dst_path)

                with state_lock:
                    state[rel] = {
                        "src": str(src_path),
                        "src_size": src_sz,
                        "dst_size": dst_sz,
                        "codec": "hvc1",
                        "crf": args.crf,
                        "reason": reason,
                    }
                    stats["done"] += 1
                    stats["src_bytes"] += src_sz
                    stats["dst_bytes"] += dst_sz
                    done_n = stats["done"]
                    if done_n % 5 == 0 or done_n == len(jobs):
                        save_state_atomic(state_path, state)
                    if done_n % 10 == 0 or done_n == 1 or done_n == len(jobs):
                        elapsed = time.perf_counter() - t_start
                        rate = done_n / elapsed if elapsed > 0 else 0
                        eta_m = ((len(jobs) - done_n) / rate / 60.0) if rate > 0 else 0
                        in_gb = stats["src_bytes"] / (1024**3)
                        out_gb = stats["dst_bytes"] / (1024**3)
                        pct = (1.0 - stats["dst_bytes"] / stats["src_bytes"]) * 100 if stats["src_bytes"] else 0
                        print(
                            f"  [{done_n:>3}/{len(jobs)}] {rel:<28} "
                            f"({src_sz/1e6:5.1f} -> {dst_sz/1e6:4.1f} MB) | "
                            f"tot: {in_gb:.2f} -> {out_gb:.2f} GB (-{pct:.0f}%) | "
                            f"elapsed {elapsed/60:.1f}m, ETA {eta_m:.1f}m",
                            flush=True,
                        )
            except Exception as exc:
                with state_lock:
                    stats["failed"] += 1
                    failures.append((rel, str(exc)))
                print(f"  [FAIL] {rel}: {exc}", flush=True)
            finally:
                if local_in.exists():
                    try:
                        local_in.unlink()
                    except OSError:
                        pass
                if local_out.exists():
                    try:
                        local_out.unlink()
                    except OSError:
                        pass

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            futs = [pool.submit(process_one, j) for j in jobs]
            for f in concurrent.futures.as_completed(futs):
                f.result()

    save_state_atomic(state_path, state)
    elapsed = time.perf_counter() - t_start
    print(
        f"\nFinished in {elapsed/60:.1f} min: "
        f"done={stats['done']}/{len(jobs)}, failed={stats['failed']}, "
        f"input={stats['src_bytes']/(1024**3):.2f} GB -> output={stats['dst_bytes']/(1024**3):.2f} GB",
        flush=True,
    )
    if failures:
        print("Failures:")
        for rel, err in failures:
            print(f"  {rel}: {err}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
