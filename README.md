# DDR WORLD (MDX) Tools

Standalone zero-dependency CLI utilities for maintaining a DDR WORLD (`MDX`) installation, Spice2x hex patches, 8-bit HEVC (`hvc1`) background movies, and Asphyxia MDX save databases.

> **Companion plugin fork:** [EzryVilla/asphyxia_plugins_fork](https://github.com/EzryVilla/asphyxia_plugins_fork/tree/mdx) (`mdx` branch)

## Tools

| Script | Runtime | Purpose |
| --- | --- | --- |
| [`gf-port-tool.py`](./gf-port-tool.py) | Python 3 + Windows .NET (`System.Drawing`) | Incremental DDR GRAND FREE (`gf`) â†’ DDR WORLD syncer (official songs, chart upgrades, DXT1/BC1 wheel thumbnails, auto-HEVC movies, dynamic Split-SSQ updates, and Asphyxia plugin sync). |
| [`mdx-patch-tool.py`](./mdx-patch-tool.py) | Python 3 | Inspect PE headers/caves, verify, enrich, bake the 9 always-on patches (incl. Service Menu BPL Loop & Skip Song) into `gamemdx.dll` / `arkmdxp4.dll`, configure live `TEST -> GAME OPTIONS` Service Menu offset XMLs, and port Spice2x patch JSONs across builds. |
| [`mdx-db-tool.js`](./mdx-db-tool.js) | Node.js | Audit, compact, deduplicate, prune invalid/custom `songId`s (`--valid-songs`), strip failed plays (`--strip-failed`), and clean orphaned ghosts in Asphyxia MDX NeDB `.db` files. |
| [`encode-world-hevc.py`](./encode-world-hevc.py) | Python 3 + `ffmpeg` (`libx265`) | Resumable, pipelined full-resolution 8-bit HEVC (`hvc1`) batch encoder for `data/mdb_apx/movie/` (skips Konami dummy stubs `<= 20 KB`; zero DirectShow registry tweaks required). |
| [`set-dshow-h264-lav.bat`](./set-dshow-h264-lav.bat) | Windows Admin Batch/PowerShell | Optional fallback to pin 64-bit DirectShow H.264/AVC1 to `LAV Video Decoder` (not needed when all movies are 8-bit HEVC or VC-1). |
| [`bpl_relay/`](./bpl_relay) | C++ (clang/mingw, `build.bat`) | BPL Online client DLL injected with Spice2x `-k bpl_relay.dll`: reads PAIRING GROUP / SIDE live from the Test Menu, patches ws2_32 (by address, incl. ordinal imports) and relays AVS2 pairing UDP (5854/5924) + LibComm UDP/TCP (5700/6198) through the `asphyxia-core` BPL relay on TCP 5700. |

## Quick Usage

### 1. Incremental GF â†’ DDR WORLD + Plugin Sync
```powershell
# Read-only dry run (with live Zenius-I-vanisher masterlist cross-check)
python gf-port-tool.py sync --dry-run --masterlist

# Apply incremental sync (songs, charts, thumbnails, HEVC movies, Split-SSQ, Asphyxia plugin)
python gf-port-tool.py sync --masterlist

# Refresh Asphyxia plugin XMLs & data/world.ts from live startup.arc only
python gf-port-tool.py sync-plugin --world "D:\MDX-003-2026032400" --plugin "<path-to-mdx-plugin>"
```

### 2. Spice2x Hex Patching & Baking (New `gamemdx.dll` Upgrade Recipe)
```powershell
python mdx-patch-tool.py port <old-MDX-dir> <old.json> <new-MDX-dir> [output.json]
python mdx-patch-tool.py enrich <new-MDX-dir> <patch.json>
python mdx-patch-tool.py bake <new-MDX-dir> --patch-json <patch.json>
python mdx-patch-tool.py setup-service-menu <new-MDX-dir>
python mdx-patch-tool.py verify <patch.json> <new-MDX-dir>
```

### 3. Asphyxia NeDB `.db` Audit & Cleanup
```powershell
# Read-only audit
node mdx-db-tool.js analyze <input.db> --valid-songs "D:\MDX-003-2026032400\data\arc\startup.arc"

# Compact, prune invalid song IDs, and strip failed plays (creates automatic .bak with --in-place)
node mdx-db-tool.js purge <input.db> --in-place --valid-songs "D:\MDX-003-2026032400\data\arc\startup.arc" --strip-failed
```

### 4. Batch-Encode Movies to Full-Res 8-Bit HEVC (`hvc1`)
```powershell
python encode-world-hevc.py --dry-run
python encode-world-hevc.py
```
