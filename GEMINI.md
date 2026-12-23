# Workspace Memory — DDR WORLD (MDX) Tools & Maintenance

This workspace (`d:\code\ddr-world-tools`) holds standalone CLI tools for maintaining DDR WORLD (`MDX`) arcade installations, Spice2x hex patches, 8-bit HEVC (`hvc1`) background movies, and Asphyxia MDX NeDB save databases. The companion Asphyxia MDX plugin fork lives in its own repository (`https://github.com/EzryVilla/asphyxia_plugins_fork`, `mdx` branch).

For detailed procedures and checklists, load **`mdx-fork-maintenance`** (`C:\Users\Ezry Villa\.gemini\config\skills\mdx-fork-maintenance\SKILL.md`) for forks/DBs/hex patches, or **`ddr-world-gf-sync`** (`C:\Users\Ezry Villa\.gemini\config\skills\ddr-world-gf-sync\SKILL.md`) for incremental GF → DDR WORLD syncing and HEVC movie encoding.

## Local CLI Scripts

- **[mdx-db-tool.js](./mdx-db-tool.js)** (Node.js, zero dependencies) — Audit, compact, deduplicate, prune invalid/custom song IDs, strip failed plays, and repair Asphyxia MDX NeDB `.db` files:
  - `node mdx-db-tool.js analyze <input.db> [--valid-songs <startup.arc|musicdb.xml|ddrmasterlist.txt>]`
  - `node mdx-db-tool.js purge <input.db> [output.db] [--in-place] [--valid-songs <file>] [--strip-failed]`
- **[mdx-patch-tool.py](./mdx-patch-tool.py)** (Python 3, zero dependencies) — Inspect PE headers/caves, verify, enrich (universal-modpack + hybrid Service Menu patches), bake always-on patches into `gamemdx.dll`, set up Service Menu XMLs, and port Spice2x hex patch JSONs across `gamemdx.dll` / `arkmdxp4.dll` releases:
  - `python mdx-patch-tool.py inspect <MDX-dir>`
  - `python mdx-patch-tool.py verify <patch.json> <MDX-dir>`
  - `python mdx-patch-tool.py enrich <MDX-dir> <patch.json> [output.json] [--with-spice-offsets] [--with-timing-windows] [--extra-splits <file.json>]`
  - `python mdx-patch-tool.py bake <MDX-dir> [--patch-json <patch.json>] [--extra-splits <file.json>]` *(creates pristine `gamemdx.dll.orig.bak` & `arkmdxp4.dll.orig.bak`, bakes all 8 always-on patches into both DLLs, runs live x64 verification, and removes baked entries from JSON)*
  - `python mdx-patch-tool.py port <old-MDX-dir> <old.json> <new-MDX-dir> [output.json] [--version "YYYY-MM-DD (003)"]` *(auto-uses `gamemdx.dll.orig.bak` when porting from a baked install)*
  - `python mdx-patch-tool.py setup-service-menu <MDX-dir>` *(adds live SOUND/INPUT/RENDER/BOMB offset rows to `TEST -> GAME OPTIONS` XMLs)*
- **[gf-port-tool.py](./gf-port-tool.py)** (Python 3 + built-in Windows .NET `System.Drawing` / C# BC1 encoder, zero external deps) — Standalone DDR GRAND FREE (`gf`) → DDR WORLD incremental syncer & song/chart/thumbnail/movie/plugin porter (no `ddr_world_hook.dll` / LayeredFS required):
  - `python gf-port-tool.py sync [--dry-run] [--masterlist]` *(recommended 1-command incremental sync: detects new official DDR WORLD songs, chart upgrades, missing movies, auto-transcodes new H.264 movies to 8-bit HEVC `hvc1`, auto-updates `Split SSQ Table (GF + Stock)` + live x64 test if new split-SSQ songs appear, auto-syncs Asphyxia plugin `mdb_limited.xml`/`mdb_title.xml`/`data/world.ts`, and runs full validation)*
  - `python gf-port-tool.py sync-plugin [--world <world_dir>] [--plugin <mdx_plugin_dir>] [--dry-run]` *(syncs `webui/uploads/mdb_limited.xml`, `mdb_title.xml`, and `data/world.ts` from live `startup.arc` with zero drift)*
  - `python gf-port-tool.py list [--world-only] [--gf <gf_contents>] [--world <world_dir>]`
  - `python gf-port-tool.py port --world-only --update-charts --copy-movies --copy-existing-movies [--dry-run]`
- **[encode-world-hevc.py](./encode-world-hevc.py)** (Python 3 + `ffmpeg` `libx265`) — Resumable, pipelined full-resolution 8-bit HEVC (`hvc1`) batch encoder for `data/mdb_apx/movie/` (pulls native arcade `.wmv` masters over SMB with single-stream read lock + 3 parallel `libx265` CRF 27 workers, skips `<= 20 KB` Konami dummy stubs, converts local H.264/VC-1 files so 0 H.264 videos remain and no PC needs DirectShow registry tweaks; state tracked in `hevc_encode_state.json`).
- **[set-dshow-h264-lav.bat](./set-dshow-h264-lav.bat)** (Admin batch/PowerShell utility, optional fallback) — Pins 64-bit `HKLM\SOFTWARE\Microsoft\DirectShow\Preferred` H.264/AVC1 GUIDs to `LAV Video Decoder` (with revert option). Not needed when all movies are 8-bit HEVC (`hvc1`) or native VC-1 `.wmv`.

## Key Invariants to Remember

1. **Spice2x patch filenames & offsets**: Named `MDX-<TimeDateStamp:08x>_<AddressOfEntryPoint:x>.json` from `gamemdx.dll`'s PE header. All JSON `offset` fields are **decimal raw file offsets**, not RVAs.
2. **Timing offsets & Spice2x patch catalog (remember when a new `gamemdx.dll` arrives)**:
   - **Always-on baked into `modules\gamemdx.dll` & `modules\arkmdxp4.dll`** (via `mdx-patch-tool.py bake`, built cleanly via cross-version AOBs from pristine `*.orig.bak`, PE ID unchanged — all 8 hidden from Spice2x JSON):
     1. `Increase Song Limit` (all 5 caps / 13 sites)
     2. `Split SSQ Table (GF + Stock)` (dynamic table; auto-re-baked by `gf-port-tool.py sync` if new split songs arrive)
     3. `Service Menu Offset Adjustments` (live `TEST -> GAME OPTIONS` SOUND/INPUT/RENDER/BOMB offsets; pair with `setup-service-menu`)
     4. `"NOW LOADING" Screen Optimization` (2 hooks + 64B/80B `.text` tail caves)
     5. `"Real Speed" Calculations Fix` (1B `[rbx+0x90] -> [rbx+0x88]`)
     6. `Anytime Speedmod Adjustment` (`10000ms -> INT_MAX`)
     7. `0.05x Speed Toggle Increments` (`+/-0.25x -> +/-0.05x`)
     8. `Enable BPL Battle Mode P4IO JFA White Cab` (5 sites in `gamemdx.dll` + 2 sites in `arkmdxp4.dll`)
   - **Active optional toggles in `MDX-*.json`**: `Skip Boot Intro Splashes`, `Timer Freeze`, `Hide Timer Display`, `Fake PFREE`, `Force Logout by Holding Start`, `Skip Results on Stage Failed (Hold Start)`, `Force Platinum Pass Features`, `Center arrows for single player` (+ BPL Battle Scoreboard Fix), `Mute Announcer`, `Hide Bottom Status Text`, `PFC/GFC/MFC Mode`, `Fullscreen FPS Target`, `Force .mp4 movies instead of .wmv`, `Autoplay`, `Skip song start transition`, and `Choose Cabinet Timing Preset` (fallback if NVRAM offset keys are absent).
   - **Omitted from active JSON & NOT baked (preserved in `mdx-patch-tool.py` for future builds)**:
     - `Timing Windows` (stock `17/34/84 ms` kept locked so players can't modify judgment windows; opt-in via `enrich --with-timing-windows`).
     - The 8 Spice2x Global Offset entries (`Use Offset Mods Below` / `Global Sound Offset`, `Use Input/Render/Bomb Offset Mod Below` / `Global Input/Render/Bomb Offset`; opt-in via `enrich --with-spice-offsets`). Reason: enabling them alongside `Service Menu Offset Adjustments` makes the song-start reader (`0x5A3D6`) silently override `TEST -> GAME OPTIONS` with Spice2x's number slot (default `0`). If ever re-enabled, **never overlap** `number` and `memory` patches (4 separate 4-byte `00` slots in `.text` tail, reserving baked `"NOW LOADING"` caves).
   - **New `gamemdx.dll` upgrade recipe**: `port` → `enrich` → `bake` → `setup-service-menu`.
3. **Code cave safety**: Always verify caves against `.pdata` (`RUNTIME_FUNCTION` bounds), `.reloc`, and direct `E8`/`E9` targets before placing shellcode in `.text` tail zero-padding or inter-function `0xCC` alignment gaps. Reserve `4 * num_offset_slots` bytes in `.text` tail for timing-offset slots.
4. **Skip Boot Intros**: Redirect `TransitionSequence::createNextSequence` jump table `table[7]` (`WARNING_SPLASH`) → `table[14]` (`TITLE_SCREEN`), NEVER `table[6]` (`PRE_SPLASH_BLACK_3`, which loads `/gameOptions/...`). Always assert `case[8]` references `"logo_konami"`.
5. **Multi-DLL patches**: `Enable BPL Battle Mode P4IO JFA White Cab` also patches `arkmdxp4.dll` (usually under `<MDX-dir>\modules\arkmdxp4.dll`). Always verify both DLLs.
6. **Asphyxia MDX forks & `.db` files**: Always back up `.db` files before purging. Preserve custom `rivaldataload` packet-limit filtering, `getNextGhostId`, skip-failed-attempts guard (`clearKind <= ClearKind.FAILED || rank === Rank.E`) and valid-song catalog guard (`getValidSongIds()` from `mdb_limited.xml` + `SONGS_WORLD` + `DAN_COURSES_WORLD`) in `saveScores`, global `hiscore3` replacement, cached `getMDB`/`getFlareRankings`, and webui fixes when upgrading upstream forks. Use `mdx-db-tool.js --valid-songs <startup.arc|ddrmasterlist.txt>` and `--strip-failed` to prune non-existent/custom `songId`s and failed plays from `score3`/`hiscore3`/`scorelog`, restore cleared `hiscore3` fallbacks, cascade orphan `ghost3` cleanup, and reset invalid `profile3.lpMcode` to `-1` while always preserving `DAN_COURSES`.
7. **Standalone GF → DDR WORLD porting**:
   - **Official DDR WORLD filter (`--world-only`)**: GF tags official DDR WORLD songs with `(genreflag & 256) != 0` and `mcode >= 38600` (all match Zenius-I-vanisher `ddrmasterlist.txt` `mcode`s). GF fan customs use `genreflag & 1024`; legacy/console/removed tracks use `128`/`2048`/`4096` or `series < 21`. Always deduplicate by normalized title against existing WORLD songs (catches GF `[30476] meik` duplicating stock `[38841] mero` *迷宮のロンド*).
   - **`musicdb.xml` & thumbnails**: `<limited_ary __type="s32" __count="10">` is mandatory in DDR WORLD (`0` where `diffLv > 0`, `-1` where `0`). Wheel thumbnails must be exact `18,560`-byte `192×192` opaque DXT1/BC1 DDS (`data/jacket/thumbnail/<b>_tn.dds`) packed into 64B-aligned uncompressed `jacket_thumbnails_ja_<series>.arc`. Never overwrite pristine `.orig.bak` backups.
   - **Split-SSQ & movies**: `Increase Song Limit` and `Split SSQ Table (GF + Stock)` are **baked directly into `modules\gamemdx.dll`** (via `mdx-patch-tool.py bake`, with pristine `gamemdx.dll.orig.bak` preserved) so the install is plug-and-play on any PC without Spice2x `(Auto apply)` checkboxes. `gf-port-tool.py sync` auto-detects baked DLLs and re-bakes from `gamemdx.dll.orig.bak` + runs live x64 verification if any new split-SSQ songs appear. Keep all videos as **8-bit full-res HEVC (`hvc1`) saved as `.wmv`** (`gf-port-tool.py sync` auto-transcodes any new H.264 GF `.mp4` via `ffmpeg`, and `encode-world-hevc.py` batch-encodes native VC-1 masters ~75% smaller) so every PC with K-Lite/LAV plays all videos out of the box with **zero** DirectShow registry tweaks. In Spice2x keep **`Force .mp4 movies instead of .wmv` = OFF**.
   - **Asphyxia plugin sync**: Run `python gf-port-tool.py sync-plugin` (or automatic during `sync`) after any song/chart update to refresh `mdx-3.2.3-fork/webui/uploads/mdb_limited.xml`, `mdb_title.xml`, and `data/world.ts` (`SONGS_WORLD` / `SONGS_OVERRIDE_WORLD`) directly from live `startup.arc` with zero drift.
