#!/usr/bin/env node
/**
 * mdx-db-tool.js — Audit, compact, deduplicate, and repair Asphyxia MDX (DDR WORLD) NeDB files.
 *
 * Usage:
 *   node mdx-db-tool.js analyze <input.db>
 *   node mdx-db-tool.js purge <input.db> [output.db] [--in-place] [--keep-scorelog-ghosts] [--no-sync-slot2]
 */

'use strict';

const fs = require('fs');
const path = require('path');

const DAN_COURSES = new Set([
  1101, 1102, 1103, 1104, 1105, 1106, 1107, 1108, 1109, 1110, 1111, 1112, 1113, 1114, 1115, 1116,
  2101, 2102, 2103, 2104, 2105, 2106, 2107, 2108, 2109, 2110, 2111, 2112, 2113, 2114, 2115, 2116
]);

function printUsage() {
  console.log(`Asphyxia MDX (DDR WORLD) NeDB Audit & Purge Tool

Usage:
  node mdx-db-tool.js analyze <input.db> [--valid-songs <startup.arc|musicdb.xml|ddrmasterlist.txt>]
  node mdx-db-tool.js purge <input.db> [output.db] [options]

Options for purge:
  --in-place                   Replace <input.db> after saving a timestamped .bak backup
  --valid-songs <file>         Remove score3/hiscore3/scorelog entries (and cascade orphan ghosts)
                               whose songId is not in <file> (always preserves DAN courses)
  --strip-failed               Remove failed plays (clearKind <= 1 or rank === 15) from score3,
                               hiscore3, scorelog (restoring cleared hiscore3 fallbacks & pruning ghosts)
  --keep-scorelog-ghosts       Keep ghost3 blobs referenced only by non-PB scorelog entries
  --no-sync-slot2              Do not update stale slot 2 (Area Best) scores from slot 1

If [output.db] is omitted and --in-place is not set, writes <input>.cleaned.db.`);
}

function lz77Decompress(buf) {
  const out = [];
  const win = new Uint8Array(0x1000);
  let wpos = 0;
  let i = 0;
  while (i < buf.length) {
    const flags = buf[i++];
    for (let bit = 0; bit < 8; bit++) {
      if (i >= buf.length) return Buffer.from(out);
      if ((flags >> bit) & 1) {
        const b = buf[i++];
        out.push(b);
        win[wpos] = b;
        wpos = (wpos + 1) & 0xFFF;
      } else {
        if (i + 1 >= buf.length) return Buffer.from(out);
        const w = (buf[i] << 8) | buf[i + 1];
        i += 2;
        if (w === 0) return Buffer.from(out);
        const dist = w >> 4;
        const len = (w & 0x0F) + 3;
        let src = (wpos - dist) & 0xFFF;
        for (let k = 0; k < len; k++) {
          const b = win[src & 0xFFF];
          out.push(b);
          win[wpos] = b;
          wpos = (wpos + 1) & 0xFFF;
          src++;
        }
      }
    }
  }
  return Buffer.from(out);
}

function loadValidSongs(filePath) {
  const buf = fs.readFileSync(filePath);
  let xmlText = null;

  if (buf.length >= 16 && buf.readUInt32LE(0) === 0x19751120) {
    // Konami ARC v1 archive (e.g. startup.arc) -> extract data/gamedata/musicdb.xml
    const count = buf.readUInt32LE(8);
    for (let idx = 0; idx < count; idx++) {
      const strOff = buf.readUInt32LE(16 + idx * 16);
      const dataOff = buf.readUInt32LE(16 + idx * 16 + 4);
      const unpSz = buf.readUInt32LE(16 + idx * 16 + 8);
      const pkSz = buf.readUInt32LE(16 + idx * 16 + 12);
      const end = buf.indexOf(0, strOff);
      const name = buf.subarray(strOff, end).toString('utf8');
      if (name === 'data/gamedata/musicdb.xml') {
        let blob = buf.subarray(dataOff, dataOff + pkSz);
        if (pkSz !== unpSz) blob = lz77Decompress(blob);
        xmlText = blob.toString('utf8');
        break;
      }
    }
    if (!xmlText) throw new Error(`${filePath}: data/gamedata/musicdb.xml not found in ARC`);
  } else {
    const text = buf.toString('utf8');
    if (text.includes('<mcode')) {
      xmlText = text;
    } else {
      // Plain text / TSV masterlist (e.g. ddrmasterlist.txt: "<mcode>\t<base>\t<title>")
      const ids = new Set();
      for (const line of text.split(/\r?\n/)) {
        const m = line.match(/^\s*(\d+)(?:\s|$|,)/);
        if (m) ids.add(Number(m[1]));
      }
      if (ids.size === 0) throw new Error(`${filePath}: no numeric song IDs found`);
      return ids;
    }
  }

  const ids = new Set();
  const re = /<mcode\b[^>]*>\s*(\d+)\s*<\/mcode>/g;
  let m;
  while ((m = re.exec(xmlText)) !== null) {
    ids.add(Number(m[1]));
  }
  if (ids.size === 0) throw new Error(`${filePath}: no <mcode> entries found`);
  return ids;
}

function isValidSongId(songId, validSongs) {
  if (!validSongs) return true;
  return DAN_COURSES.has(songId) || validSongs.has(songId);
}

function isFailedScore(doc) {
  return (typeof doc.clearKind === 'number' && doc.clearKind <= 1) || doc.rank === 15;
}

function loadNeDB(dbPath) {
  const raw = fs.readFileSync(dbPath, 'utf8');
  const lines = raw.split(/\r?\n/).filter(l => l.trim().length > 0);

  const indexLines = [];
  const docMap = new Map();
  const rawLineSizes = new Map();
  let deletedTombstones = 0;
  let supersededUpdates = 0;
  let parseErrors = 0;

  for (const line of lines) {
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      parseErrors++;
      continue;
    }
    if (obj.$$indexCreated || obj.$$indexRemoved) {
      indexLines.push(obj);
      continue;
    }
    if (obj.$$deleted) {
      deletedTombstones++;
      docMap.delete(obj._id);
      rawLineSizes.delete(obj._id);
      continue;
    }
    if (docMap.has(obj._id)) supersededUpdates++;
    docMap.set(obj._id, obj);
    rawLineSizes.set(obj._id, Buffer.byteLength(line, 'utf8'));
  }

  return {
    fileSize: fs.statSync(dbPath).size,
    totalLines: lines.length,
    indexLines,
    docs: Array.from(docMap.values()),
    rawLineSizes,
    deletedTombstones,
    supersededUpdates,
    parseErrors
  };
}

function hiscoreSlotKey(h) {
  if (h.slot === 1) return `1|${h.songId}|${h.style}|${h.difficulty}`;
  if (h.slot === 2) return `2|${h.locationId}|${h.songId}|${h.style}|${h.difficulty}`;
  if (h.slot === 3) return `3|${h.locationId}|${h.pcbid}|${h.songId}|${h.style}|${h.difficulty}`;
  return `${h.slot}|${h.locationId}|${h.pcbid}|${h.songId}|${h.style}|${h.difficulty}`;
}

function analyze(dbPath, opts = {}) {
  const validSongs = opts.validSongs || null;
  const db = loadNeDB(dbPath);
  const { docs, rawLineSizes } = db;

  let liveBytes = 0;
  for (const b of rawLineSizes.values()) liveBytes += b;

  console.log(`\n=== FILE & COMPACTION SUMMARY (${path.basename(dbPath)}) ===`);
  console.log(`Raw file size:         ${(db.fileSize / 1024 / 1024).toFixed(2)} MB`);
  console.log(`Total lines:           ${db.totalLines} (index lines: ${db.indexLines.length})`);
  console.log(`Deleted tombstones:    ${db.deletedTombstones}`);
  console.log(`Superseded updates:    ${db.supersededUpdates}`);
  console.log(`Parse errors:          ${db.parseErrors}`);
  console.log(`Live compacted docs:   ${docs.length} (~${(liveBytes / 1024 / 1024).toFixed(2)} MB)`);

  const byCol = new Map();
  const bytesByCol = new Map();
  for (const d of docs) {
    const c = d.collection || '(none)';
    if (!byCol.has(c)) { byCol.set(c, []); bytesByCol.set(c, 0); }
    byCol.get(c).push(d);
    bytesByCol.set(c, bytesByCol.get(c) + (rawLineSizes.get(d._id) || 0));
  }

  console.log('\n=== COLLECTIONS ===');
  for (const [c, arr] of Array.from(byCol.entries()).sort((a, b) => bytesByCol.get(b[0]) - bytesByCol.get(a[0]))) {
    console.log(`  ${c.padEnd(16)} count=${String(arr.length).padStart(6)}  size=${(bytesByCol.get(c) / 1024 / 1024).toFixed(2).padStart(6)} MB`);
  }

  const profiles = byCol.get('profile3') || [];
  const profileByRef = new Map(profiles.map(p => [p.__refid, p]));
  const scores = byCol.get('score3') || [];
  const scorelogs = byCol.get('scorelog') || [];
  const hiscores = byCol.get('hiscore3') || [];
  const ghosts = byCol.get('ghost3') || [];
  const rivals = byCol.get('rival3') || [];
  const leagues = byCol.get('league3') || [];

  // Score3
  let dupScore3 = 0, orphanScore3 = 0, corruptScore3 = 0, missingExScore = 0, missingGhostIdScore3 = 0;
  const scoreByRefChart = new Map();
  const trueWorldBest = new Map();
  for (const s of scores) {
    if (!profileByRef.has(s.__refid)) orphanScore3++;
    if (s.songId === undefined || s.style === undefined || s.difficulty === undefined || s.score === undefined) {
      corruptScore3++;
      continue;
    }
    if (s.exScore === undefined) missingExScore++;
    if (s.ghostId === undefined || s.ghostId === null) missingGhostIdScore3++;
    const uKey = `${s.__refid}|${s.songId}|${s.style}|${s.difficulty}`;
    if (scoreByRefChart.has(uKey)) dupScore3++;
    if (!scoreByRefChart.has(uKey) || s.score > scoreByRefChart.get(uKey).score) scoreByRefChart.set(uKey, s);
    if (!DAN_COURSES.has(s.songId)) {
      const cKey = `${s.songId}|${s.style}|${s.difficulty}`;
      const cur = trueWorldBest.get(cKey);
      if (!cur || s.score > cur.score) trueWorldBest.set(cKey, s);
    }
  }

  console.log('\n=== PB SCORES (score3) ===');
  const failedScore3 = scores.filter(isFailedScore).length;
  const failedScorelog = scorelogs.filter(isFailedScore).length;
  console.log(`Total: ${scores.length} | Corrupt: ${corruptScore3} | Duplicates: ${dupScore3} | Orphans: ${orphanScore3} | Failed: ${failedScore3}`);
  console.log(`Missing exScore: ${missingExScore} | Missing ghostId: ${missingGhostIdScore3} | Failed scorelogs: ${failedScorelog}`);

  // Hiscore3
  const hsBySlot = {};
  const hsGroups = new Map();
  const slot1ByLocChart = new Map();
  let hsCorrupt = 0, hsOrphan = 0, hsMissingRank = 0, hsMissingClear = 0, hsDan = 0;
  for (const h of hiscores) {
    hsBySlot[h.slot] = (hsBySlot[h.slot] || 0) + 1;
    if (!profileByRef.has(h.__refid)) hsOrphan++;
    if (h.songId === undefined || h.style === undefined || h.difficulty === undefined || h.score === undefined) {
      hsCorrupt++;
      continue;
    }
    if (h.rank === undefined) hsMissingRank++;
    if (h.clearKind === undefined) hsMissingClear++;
    if (DAN_COURSES.has(h.songId)) hsDan++;
    const k = hiscoreSlotKey(h);
    if (!hsGroups.has(k)) hsGroups.set(k, []);
    hsGroups.get(k).push(h);
    if (h.slot === 1) {
      const lk = `${h.locationId}|${h.songId}|${h.style}|${h.difficulty}`;
      const cur = slot1ByLocChart.get(lk);
      if (!cur || h.score > cur.score) slot1ByLocChart.set(lk, h);
    }
  }

  let hsDupGroups = 0, hsDupExtra = 0, staleSlot2 = 0;
  for (const arr of hsGroups.values()) {
    if (arr.length > 1) { hsDupGroups++; hsDupExtra += arr.length - 1; }
  }
  for (const h of hiscores) {
    if (h.slot === 2 && h.songId !== undefined) {
      const w = slot1ByLocChart.get(`${h.locationId}|${h.songId}|${h.style}|${h.difficulty}`);
      if (w && w.score > h.score) staleSlot2++;
    }
  }

  const slot1Valid = hiscores.filter(h => h.slot === 1 && h.songId !== undefined);
  const slot1Filtered = slot1Valid.filter(h => !DAN_COURSES.has(h.songId) && h.style === 0 && h.difficulty >= 3);
  const slot1BestMap = new Map();
  for (const h of slot1Valid) {
    const ck = `${h.songId}|${h.style}|${h.difficulty}`;
    const cur = slot1BestMap.get(ck);
    if (!cur || h.score > cur.score) slot1BestMap.set(ck, h);
  }
  let slot1Stale = 0, slot1Missing = 0;
  for (const [ck, best] of trueWorldBest.entries()) {
    const hs = slot1BestMap.get(ck);
    if (!hs) slot1Missing++;
    else if (hs.score < best.score) slot1Stale++;
  }

  const failedHiscore3 = hiscores.filter(isFailedScore).length;
  console.log('\n=== HISCORES (hiscore3) ===');
  console.log(`Total: ${hiscores.length} | Failed: ${failedHiscore3} | By slot:`, hsBySlot);
  console.log(`Slot 1 unique charts: ${slot1BestMap.size} (passing Single Expert/Challenge filter: ${new Set(slot1Filtered.map(h => `${h.songId}|${h.style}|${h.difficulty}`)).size})`);
  console.log(`Corrupt: ${hsCorrupt} | Duplicate groups: ${hsDupGroups} (extra docs: ${hsDupExtra}) | Orphans: ${hsOrphan} | DAN: ${hsDan}`);
  console.log(`Missing rank: ${hsMissingRank} | Missing clearKind: ${hsMissingClear}`);
  console.log(`Stale Slot 1 (< score3): ${slot1Stale} | Missing Slot 1: ${slot1Missing} | Stale Slot 2 (< Slot 1 same loc): ${staleSlot2}`);

  // Ghost3
  const ghostById = new Map();
  let dupGhostIdDocs = 0;
  for (const g of ghosts) {
    if (!ghostById.has(g.ghostId)) ghostById.set(g.ghostId, []);
    else dupGhostIdDocs++;
    ghostById.get(g.ghostId).push(g);
  }
  const refByScore3 = new Set(scores.map(s => s.ghostId).filter(x => x !== undefined && x !== 0));
  const refByHiscore3 = new Set(hiscores.map(h => h.ghostId).filter(x => x !== undefined && x !== 0));
  const refByScorelog = new Set(scorelogs.map(l => l.ghostId).filter(x => x !== undefined && x !== 0));

  let gPB = 0, gPBBytes = 0;
  let gHsOnly = 0, gHsOnlyBytes = 0;
  let gLogOnly = 0, gLogOnlyBytes = 0;
  let gOrphan = 0, gOrphanBytes = 0;
  for (const g of ghosts) {
    const b = rawLineSizes.get(g._id) || 0;
    if (refByScore3.has(g.ghostId)) { gPB++; gPBBytes += b; }
    else if (refByHiscore3.has(g.ghostId)) { gHsOnly++; gHsOnlyBytes += b; }
    else if (refByScorelog.has(g.ghostId)) { gLogOnly++; gLogOnlyBytes += b; }
    else { gOrphan++; gOrphanBytes += b; }
  }

  let s3Dangling = 0, hsDangling = 0, hsZeroOrUndef = 0;
  for (const s of scores) if (s.ghostId && !ghostById.has(s.ghostId)) s3Dangling++;
  for (const h of hiscores) {
    if (!h.ghostId) hsZeroOrUndef++;
    else if (!ghostById.has(h.ghostId)) hsDangling++;
  }

  console.log('\n=== GHOSTS (ghost3) ===');
  console.log(`Total: ${ghosts.length} (${((bytesByCol.get('ghost3') || 0) / 1024 / 1024).toFixed(2)} MB) | Duplicate ghostId rows: ${dupGhostIdDocs}`);
  console.log(`  Referenced by score3 (PB):   ${String(gPB).padStart(6)} docs (${(gPBBytes / 1024 / 1024).toFixed(2)} MB)`);
  console.log(`  ONLY referenced by hiscore3: ${String(gHsOnly).padStart(6)} docs (${(gHsOnlyBytes / 1024 / 1024).toFixed(2)} MB)`);
  console.log(`  ONLY referenced by scorelog: ${String(gLogOnly).padStart(6)} docs (${(gLogOnlyBytes / 1024 / 1024).toFixed(2)} MB)`);
  console.log(`  Unreferenced orphans:        ${String(gOrphan).padStart(6)} docs (${(gOrphanBytes / 1024 / 1024).toFixed(2)} MB)`);
  console.log(`Dangling ghostIds -> score3: ${s3Dangling} | hiscore3: ${hsDangling} (ghostId 0/missing: ${hsZeroOrUndef})`);

  // Rivals & League
  const rivalPairs = new Set();
  const rivalSlots = new Set();
  let dupRivals = 0, dupRivalSlots = 0;
  for (const r of rivals) {
    const pk = `${r.__refid}|${r.rivalCode}`;
    if (rivalPairs.has(pk)) dupRivals++; else rivalPairs.add(pk);
    if (r.slot > 0) {
      const sk = `${r.__refid}|${r.slot}`;
      if (rivalSlots.has(sk)) dupRivalSlots++; else rivalSlots.add(sk);
    }
  }
  console.log('\n=== RIVALS & LEAGUE ===');
  console.log(`Profiles: ${profiles.length} | Rivals: ${rivals.length} (dup pairs: ${dupRivals}, dup slots: ${dupRivalSlots})`);
  console.log(`League docs: ${leagues.length} (missing id: ${leagues.filter(l => l.id === undefined).length}, missing current: ${leagues.filter(l => l.current === undefined).length})`);

  if (validSongs) {
    const badS3 = scores.filter(s => s.songId !== undefined && !isValidSongId(s.songId, validSongs));
    const badHs = hiscores.filter(h => h.songId !== undefined && !isValidSongId(h.songId, validSongs));
    const badLog = scorelogs.filter(l => l.songId !== undefined && !isValidSongId(l.songId, validSongs));
    const badProf = profiles.filter(p =>
      (p.lpMcode > 0 && !isValidSongId(p.lpMcode, validSongs)) ||
      (p.dcLastMcodeS > 0 && !isValidSongId(p.dcLastMcodeS, validSongs)) ||
      (p.dcLastMcodeD > 0 && !isValidSongId(p.dcLastMcodeD, validSongs))
    );
    const badIds = new Set([...badS3, ...badHs, ...badLog].map(x => x.songId));
    console.log('\n=== INVALID SONG IDS (vs --valid-songs) ===');
    console.log(`Valid song catalog size: ${validSongs.size} (+ ${DAN_COURSES.size} DAN courses)`);
    console.log(`Unique invalid songIds:  ${badIds.size}`);
    console.log(`Invalid docs -> score3: ${badS3.length} | hiscore3: ${badHs.length} | scorelog: ${badLog.length} | profile last-played: ${badProf.length}`);
  }
}

function purge(inputPath, outputPath, opts) {
  const validSongs = opts.validSongs || null;
  const db = loadNeDB(inputPath);

  const ghosts = [];
  const scores = [];
  const hiscores = [];
  const scorelogs = [];
  const otherDocs = [];

  for (const d of db.docs) {
    if (d.collection === 'ghost3') ghosts.push(d);
    else if (d.collection === 'score3') scores.push(d);
    else if (d.collection === 'hiscore3') hiscores.push(d);
    else if (d.collection === 'scorelog') scorelogs.push(d);
    else otherDocs.push(d);
  }

  const stats = {
    deletedTombstones: db.deletedTombstones,
    supersededUpdates: db.supersededUpdates,
    corruptScore3Removed: 0,
    corruptHiscore3Removed: 0,
    invalidSongScore3Removed: 0,
    invalidSongHiscore3Removed: 0,
    invalidSongScorelogRemoved: 0,
    invalidProfileLastMcodeReset: 0,
    failedScore3Removed: 0,
    failedHiscore3Removed: 0,
    failedScorelogRemoved: 0,
    hiscoreClearedFallbackRestored: 0,
    dupHiscore3Removed: 0,
    staleSlot2Fixed: 0,
    hiscoreRankClearBackfilled: 0,
    score3GhostIdFixedToZero: 0,
    hiscore3GhostIdFixedToZero: 0,
    ghostIdCollisionsResolved: 0,
    hiscoreRepointedToPB: 0,
    ghostsBefore: ghosts.length,
    ghostsAfter: 0
  };

  // 0. Clean scorelog & profile3 last-played mcode if --valid-songs / --strip-failed
  const cleanScorelogs = [];
  for (const l of scorelogs) {
    if (validSongs && l.songId !== undefined && !isValidSongId(l.songId, validSongs)) {
      stats.invalidSongScorelogRemoved++;
      continue;
    }
    if (opts.stripFailed && isFailedScore(l)) {
      stats.failedScorelogRemoved++;
      continue;
    }
    cleanScorelogs.push(l);
  }

  if (validSongs) {
    for (const d of otherDocs) {
      if (d.collection !== 'profile3') continue;
      for (const fld of ['lpMcode', 'dcLastMcodeS', 'dcLastMcodeD']) {
        if (typeof d[fld] === 'number' && d[fld] > 0 && !isValidSongId(d[fld], validSongs)) {
          d[fld] = -1;
          stats.invalidProfileLastMcodeReset++;
        }
      }
    }
  }

  // 1. Clean score3
  const cleanScores = [];
  const scoreByRefChart = new Map();
  for (const s of scores) {
    if (s.songId === undefined || s.style === undefined || s.difficulty === undefined || s.score === undefined) {
      stats.corruptScore3Removed++;
      continue;
    }
    if (validSongs && !isValidSongId(s.songId, validSongs)) {
      stats.invalidSongScore3Removed++;
      continue;
    }
    if (opts.stripFailed && isFailedScore(s)) {
      stats.failedScore3Removed++;
      continue;
    }
    if (s.exScore === undefined) s.exScore = 0;
    cleanScores.push(s);
    const key = `${s.__refid}|${s.songId}|${s.style}|${s.difficulty}`;
    if (!scoreByRefChart.has(key) || s.score > scoreByRefChart.get(key).score) {
      scoreByRefChart.set(key, s);
    }
  }

  // 2. Clean & deduplicate hiscore3
  const profileByRef = new Map();
  for (const d of otherDocs) {
    if (d.collection === 'profile3') profileByRef.set(d.__refid, d);
  }
  const hsMetaByRef = new Map();
  for (const h of hiscores) {
    if (h.__refid && h.locationId && !hsMetaByRef.has(h.__refid)) {
      hsMetaByRef.set(h.__refid, {
        country: h.country || 'AX',
        region: h.region || '1',
        customerCode: h.customerCode || 'AXUSR',
        companyCode: h.companyCode || 'AXCPY',
        locationId: h.locationId,
        pcbid: h.pcbid || '',
        dancerName: h.dancerName || ''
      });
    }
  }

  const hsGroups = new Map();
  const removedFailedHs = [];
  for (const h of hiscores) {
    if (h.songId === undefined || h.style === undefined || h.difficulty === undefined || h.score === undefined) {
      stats.corruptHiscore3Removed++;
      continue;
    }
    if (validSongs && !isValidSongId(h.songId, validSongs)) {
      stats.invalidSongHiscore3Removed++;
      continue;
    }
    if (opts.stripFailed && isFailedScore(h)) {
      stats.failedHiscore3Removed++;
      removedFailedHs.push(h);
      continue;
    }
    const key = hiscoreSlotKey(h);
    const existing = hsGroups.get(key);
    if (!existing) {
      hsGroups.set(key, h);
    } else {
      stats.dupHiscore3Removed++;
      const hUpd = h.updatedAt?.$$date || 0;
      const eUpd = existing.updatedAt?.$$date || 0;
      if (h.score > existing.score || (h.score === existing.score && hUpd > eUpd)) {
        hsGroups.set(key, h);
      }
    }
  }

  // 2b. If failed hiscore3 rows were removed, restore the best cleared score3 fallback for those slots
  if (opts.stripFailed && removedFailedHs.length > 0) {
    const bestClearedByChart = new Map();
    for (const s of cleanScores) {
      if (DAN_COURSES.has(s.songId)) continue;
      const ck = `${s.songId}|${s.style}|${s.difficulty}`;
      const cur = bestClearedByChart.get(ck);
      if (!cur || s.score > cur.score) bestClearedByChart.set(ck, s);
    }
    for (const old of removedFailedHs) {
      const ck = `${old.songId}|${old.style}|${old.difficulty}`;
      const best = bestClearedByChart.get(ck);
      if (!best) continue;
      const k = hiscoreSlotKey(old);
      if (hsGroups.has(k)) continue;
      const meta = hsMetaByRef.get(best.__refid) || old;
      if (old.slot === 2 && meta.locationId !== old.locationId) continue;
      if (old.slot === 3 && (meta.locationId !== old.locationId || meta.pcbid !== old.pcbid)) continue;
      const prof = profileByRef.get(best.__refid);
      const restored = {
        collection: 'hiscore3',
        slot: old.slot,
        country: meta.country || old.country || 'AX',
        region: meta.region || old.region || '1',
        customerCode: meta.customerCode || old.customerCode || 'AXUSR',
        companyCode: meta.companyCode || old.companyCode || 'AXCPY',
        locationId: old.slot === 1 ? (meta.locationId || old.locationId) : old.locationId,
        pcbid: old.slot === 3 ? old.pcbid : (meta.pcbid || old.pcbid),
        songId: best.songId,
        style: best.style,
        difficulty: best.difficulty,
        dancerName: (prof && prof.dancerName) || meta.dancerName || '',
        score: best.score,
        rank: best.rank,
        clearKind: best.clearKind,
        ghostId: best.ghostId || 0,
        __s: old.__s || 'plugins_profile',
        __refid: best.__refid,
        _id: old._id,
        createdAt: best.createdAt || old.createdAt,
        updatedAt: best.updatedAt || old.updatedAt
      };
      hsGroups.set(k, restored);
      stats.hiscoreClearedFallbackRestored++;
    }
  }
  const cleanHiscores = Array.from(hsGroups.values());

  // 3. Sync stale slot 2 (Area Best) from slot 1 (World Best) when same locationId
  if (!opts.noSyncSlot2) {
    const slot1ByLocChart = new Map();
    for (const h of cleanHiscores) {
      if (h.slot === 1) slot1ByLocChart.set(`${h.locationId}|${h.songId}|${h.style}|${h.difficulty}`, h);
    }
    for (const h of cleanHiscores) {
      if (h.slot === 2) {
        const w = slot1ByLocChart.get(`${h.locationId}|${h.songId}|${h.style}|${h.difficulty}`);
        if (w && w.score > h.score) {
          h.__refid = w.__refid;
          h.dancerName = w.dancerName;
          h.country = w.country;
          h.region = w.region;
          h.customerCode = w.customerCode;
          h.companyCode = w.companyCode;
          h.pcbid = w.pcbid;
          h.score = w.score;
          h.rank = w.rank;
          h.clearKind = w.clearKind;
          h.ghostId = w.ghostId;
          h.updatedAt = w.updatedAt;
          stats.staleSlot2Fixed++;
        }
      }
    }
  }

  // 4. Backfill missing rank/clearKind on hiscore3 from holder's matching score3 PB
  for (const h of cleanHiscores) {
    const s = scoreByRefChart.get(`${h.__refid}|${h.songId}|${h.style}|${h.difficulty}`);
    if (s && s.score === h.score) {
      let changed = false;
      if (h.rank === undefined && s.rank !== undefined) { h.rank = s.rank; changed = true; }
      if (h.clearKind === undefined && s.clearKind !== undefined) { h.clearKind = s.clearKind; changed = true; }
      if (changed) stats.hiscoreRankClearBackfilled++;
    }
  }

  // 5. Resolve ghostId collisions & deduplicate ghosts
  const ghostsById = new Map();
  let maxGhostId = 0;
  for (const g of ghosts) {
    if (typeof g.ghostId === 'number' && g.ghostId > maxGhostId) maxGhostId = g.ghostId;
    if (!ghostsById.has(g.ghostId)) ghostsById.set(g.ghostId, []);
    ghostsById.get(g.ghostId).push(g);
  }

  function pickBestGhost(ghostId, refid) {
    const arr = ghostsById.get(ghostId);
    if (!arr || arr.length === 0) return null;
    const own = arr.filter(g => g.__refid === refid);
    const pool = own.length > 0 ? own : arr;
    return pool.slice().sort((a, b) => (b.updatedAt?.$$date || 0) - (a.updatedAt?.$$date || 0))[0];
  }

  const keptGhostsByDocId = new Map();
  const usedGhostIds = new Set();

  function claimGhostDoc(ghostDoc) {
    if (keptGhostsByDocId.has(ghostDoc._id)) {
      return keptGhostsByDocId.get(ghostDoc._id).ghostId;
    }
    let assignedId = ghostDoc.ghostId;
    if (usedGhostIds.has(assignedId)) {
      maxGhostId += 1;
      assignedId = maxGhostId;
      stats.ghostIdCollisionsResolved++;
    }
    usedGhostIds.add(assignedId);
    const finalDoc = { ...ghostDoc, ghostId: assignedId };
    keptGhostsByDocId.set(finalDoc._id, finalDoc);
    return assignedId;
  }

  // 5a. Keep & de-collide all score3 PB ghosts
  for (const s of cleanScores) {
    if (!s.ghostId) {
      s.ghostId = 0;
      stats.score3GhostIdFixedToZero++;
      continue;
    }
    const g = pickBestGhost(s.ghostId, s.__refid);
    if (!g) {
      s.ghostId = 0;
      stats.score3GhostIdFixedToZero++;
      continue;
    }
    s.ghostId = claimGhostDoc(g);
  }

  // 5b. Repoint hiscore3 to holder's score3 PB ghost when score matches
  for (const h of cleanHiscores) {
    const s = scoreByRefChart.get(`${h.__refid}|${h.songId}|${h.style}|${h.difficulty}`);
    if (s && s.score === h.score && s.ghostId > 0) {
      if (h.ghostId !== s.ghostId) stats.hiscoreRepointedToPB++;
      h.ghostId = s.ghostId;
      continue;
    }
    if (!h.ghostId) {
      h.ghostId = 0;
      stats.hiscore3GhostIdFixedToZero++;
      continue;
    }
    const g = pickBestGhost(h.ghostId, h.__refid);
    if (!g) {
      h.ghostId = (s && s.ghostId > 0) ? s.ghostId : 0;
      if (h.ghostId === 0) stats.hiscore3GhostIdFixedToZero++;
      continue;
    }
    h.ghostId = claimGhostDoc(g);
  }

  // 5c. Optionally keep scorelog-only non-PB ghosts
  if (opts.keepScorelogGhosts) {
    for (const l of cleanScorelogs) {
      if (!l.ghostId) continue;
      const g = pickBestGhost(l.ghostId, l.__refid);
      if (g) l.ghostId = claimGhostDoc(g);
    }
  }

  const cleanGhosts = Array.from(keptGhostsByDocId.values());
  stats.ghostsAfter = cleanGhosts.length;

  // Backup if --in-place
  if (opts.inPlace) {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupPath = `${inputPath}.bak.${stamp}`;
    fs.copyFileSync(inputPath, backupPath);
    console.log(`Backup created: ${backupPath}`);
  }

  const outLines = [];
  for (const idx of db.indexLines) outLines.push(JSON.stringify(idx));
  for (const d of otherDocs) outLines.push(JSON.stringify(d));
  for (const l of cleanScorelogs) outLines.push(JSON.stringify(l));
  for (const s of cleanScores) outLines.push(JSON.stringify(s));
  for (const h of cleanHiscores) outLines.push(JSON.stringify(h));
  for (const g of cleanGhosts) outLines.push(JSON.stringify(g));

  fs.writeFileSync(outputPath, outLines.join('\n') + '\n', 'utf8');

  const outSize = fs.statSync(outputPath).size;
  console.log('\n=== PURGE SUMMARY ===');
  console.log(stats);
  console.log(`Input:  ${inputPath} (${(db.fileSize / 1024 / 1024).toFixed(2)} MB)`);
  console.log(`Output: ${outputPath} (${(outSize / 1024 / 1024).toFixed(2)} MB, saved ${((db.fileSize - outSize) / 1024 / 1024).toFixed(2)} MB / ${((1 - outSize / db.fileSize) * 100).toFixed(1)}%)`);

  // Post-purge verification
  analyze(outputPath, { validSongs });
}

// CLI entrypoint
const args = process.argv.slice(2);
if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
  printUsage();
  process.exit(0);
}

const cmd = args[0];
const flags = new Set();
const positional = [];
let validSongsPath = null;

for (let i = 1; i < args.length; i++) {
  const a = args[i];
  if (a === '--valid-songs') {
    validSongsPath = args[++i];
    if (!validSongsPath) {
      console.error('Error: --valid-songs requires a file path');
      process.exit(1);
    }
  } else if (a.startsWith('--valid-songs=')) {
    validSongsPath = a.slice('--valid-songs='.length);
  } else if (a.startsWith('--')) {
    flags.add(a);
  } else {
    positional.push(a);
  }
}

const validSongs = validSongsPath ? loadValidSongs(validSongsPath) : null;

if (cmd === 'analyze') {
  if (!positional[0]) {
    console.error('Error: missing <input.db>');
    process.exit(1);
  }
  analyze(positional[0], { validSongs });
} else if (cmd === 'purge') {
  const inputPath = positional[0];
  if (!inputPath) {
    console.error('Error: missing <input.db>');
    process.exit(1);
  }
  const inPlace = flags.has('--in-place');
  const parsed = path.parse(inputPath);
  const defaultOut = path.join(parsed.dir, `${parsed.name}.cleaned${parsed.ext || '.db'}`);
  const outputPath = inPlace ? inputPath : (positional[1] || defaultOut);

  if (!inPlace && path.resolve(inputPath) === path.resolve(outputPath)) {
    console.error('Error: output path matches input path. Pass --in-place to overwrite (with automatic backup).');
    process.exit(1);
  }

  purge(inputPath, outputPath, {
    inPlace,
    validSongs,
    stripFailed: flags.has('--strip-failed'),
    keepScorelogGhosts: flags.has('--keep-scorelog-ghosts'),
    noSyncSlot2: flags.has('--no-sync-slot2')
  });
} else {
  console.error(`Unknown command: ${cmd}`);
  printUsage();
  process.exit(1);
}
