/*
 * QACyberWatch discovery: no third-party feed required.
 *
 *  1. Direct Certificate Transparency tailing: the browser reads two public CT
 *     logs itself, from the files in which they publish the names of the
 *     certificates, and hands the names to the feed pipeline (keyword match →
 *     engine score → alerts). A certificate is opened, with the ASN.1 reader
 *     below, only for a name that imitates a brand. The logs are found in
 *     Google's public list, or at their known addresses when it cannot be read.
 *
 *  2. Watchtower: a scheduled brand sweep that generates look-alike domains for
 *     the protected brands and resolves them over DNS-over-HTTPS, recording live
 *     ones as sightings and raising alerts, proactive discovery without waiting
 *     for a certificate to appear.
 */
(function () {
  "use strict";
  const A = window.QCW_APP;
  if (!A) return;
  const { esc, setText, db, many } = A;
  const S = A.settings;
  const $ = (id) => document.getElementById(id);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  // ------------------------------------------------------------------ //
  // Minimal DER / X.509 reader (mirrors src/utils/x509.py)
  // ------------------------------------------------------------------ //
  const OID_CN = [0x55, 0x04, 0x03], OID_O = [0x55, 0x04, 0x0a], OID_SAN = [0x55, 0x1d, 0x11];
  const OID_POISON = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x03];
  const eq = (u8, off, len, oid) => len === oid.length && oid.every((b, i) => u8[off + i] === b);
  const utf8 = new TextDecoder("utf-8");
  function readTLV(u8, off) {
    if (off >= u8.length) throw new Error("eod");
    const tag = u8[off];
    if ((tag & 0x1f) === 0x1f) throw new Error("high tag");
    let pos = off + 1, len = u8[pos++];
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n === 0 || n > 4) throw new Error("bad length");
      len = 0;
      for (let i = 0; i < n; i++) len = (len << 8) | u8[pos++];
    }
    if (pos + len > u8.length) throw new Error("overflow");
    return { tag, voff: pos, vlen: len };
  }
  function children(u8, off, len) {
    const out = [];
    let pos = off;
    while (pos < off + len) { const t = readTLV(u8, pos); out.push(t); pos = t.voff + t.vlen; }
    return out;
  }
  function parseName(u8, off, len) {
    const out = {};
    for (const set of children(u8, off, len)) {
      if (set.tag !== 0x31) continue;
      for (const s of children(u8, set.voff, set.vlen)) {
        if (s.tag !== 0x30) continue;
        const p = children(u8, s.voff, s.vlen);
        if (p.length < 2 || p[0].tag !== 0x06) continue;
        const key = eq(u8, p[0].voff, p[0].vlen, OID_CN) ? "CN" : eq(u8, p[0].voff, p[0].vlen, OID_O) ? "O" : null;
        if (key && !(key in out)) out[key] = utf8.decode(u8.subarray(p[1].voff, p[1].voff + p[1].vlen));
      }
    }
    return out;
  }
  function decodeTime(t, u8) {
    const s = String.fromCharCode.apply(null, u8.subarray(t.voff, t.voff + t.vlen));
    try {
      if (t.tag === 0x17) { let y = parseInt(s.slice(0, 2), 10); y += y >= 50 ? 1900 : 2000; return new Date(Date.UTC(y, +s.slice(2, 4) - 1, +s.slice(4, 6), +s.slice(6, 8), +s.slice(8, 10), +s.slice(10, 12))).toISOString(); }
      if (t.tag === 0x18) return new Date(Date.UTC(+s.slice(0, 4), +s.slice(4, 6) - 1, +s.slice(6, 8), +s.slice(8, 10), +s.slice(10, 12), +s.slice(12, 14) || 0)).toISOString();
    } catch (e) { /* fallthrough */ }
    return null;
  }
  function parseTBS(u8, off, len) {
    const parts = children(u8, off, len);
    let i = 0;
    if (parts[i] && parts[i].tag === 0xa0) i++;
    if (!parts[i] || parts[i].tag !== 0x02) throw new Error("no serial");
    const serial = Array.from(u8.subarray(parts[i].voff, parts[i].voff + parts[i].vlen)).map((b) => b.toString(16).padStart(2, "0")).join("");
    i += 2;
    if (i + 3 >= parts.length) throw new Error("short");
    const issuer = parseName(u8, parts[i].voff, parts[i].vlen); i++;
    const v = children(u8, parts[i].voff, parts[i].vlen); i++;
    const subject = parseName(u8, parts[i].voff, parts[i].vlen); i++;
    let dns = [], poison = false;
    for (const ext of parts.slice(i)) {
      if (ext.tag !== 0xa3) continue;
      const seqs = children(u8, ext.voff, ext.vlen);
      if (!seqs.length) continue;
      for (const e of children(u8, seqs[0].voff, seqs[0].vlen)) {
        if (e.tag !== 0x30) continue;
        const f = children(u8, e.voff, e.vlen);
        if (!f.length || f[0].tag !== 0x06) continue;
        if (eq(u8, f[0].voff, f[0].vlen, OID_POISON)) poison = true;
        if (!eq(u8, f[0].voff, f[0].vlen, OID_SAN)) continue;
        const val = f[f.length - 1];
        if (val.tag !== 0x04) continue;
        const gn = readTLV(u8, val.voff);
        if (gn.tag !== 0x30) continue;
        for (const g of children(u8, gn.voff, gn.vlen)) if (g.tag === 0x82) dns.push(String.fromCharCode.apply(null, u8.subarray(g.voff, g.voff + g.vlen)).trim().toLowerCase());
      }
    }
    const cn = (subject.CN || "").trim().toLowerCase();
    const all = [];
    for (const n of (cn ? [cn] : []).concat(dns)) if (n && !all.includes(n)) all.push(n);
    return { serial_number: serial, issuer, subject, not_before: v[0] ? decodeTime(v[0], u8) : null, not_after: v[1] ? decodeTime(v[1], u8) : null, all_domains: all, is_precert: poison };
  }
  function parseCertificate(u8) {
    const outer = readTLV(u8, 0);
    if (outer.tag !== 0x30) throw new Error("not a certificate");
    const inner = children(u8, outer.voff, outer.vlen);
    if (inner.length && inner[0].tag === 0x30) return parseTBS(u8, inner[0].voff, inner[0].vlen);
    return parseTBS(u8, outer.voff, outer.vlen);
  }
  function b64ToBytes(b64) { const bin = atob(b64); const u8 = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i); return u8; }
  function parseLeafInput(b64) {
    const raw = b64ToBytes(b64);
    if (raw.length < 12 || raw[0] !== 0 || raw[1] !== 0) throw new Error("bad leaf");
    let ts = 0;
    for (let i = 2; i < 10; i++) ts = ts * 256 + raw[i];
    const entryType = (raw[10] << 8) | raw[11];
    let pos = 12, kind;
    if (entryType === 1) { pos += 32; kind = "precert"; } else if (entryType === 0) kind = "x509"; else throw new Error("entry type");
    const len = (raw[pos] << 16) | (raw[pos + 1] << 8) | raw[pos + 2];
    pos += 3;
    const parsed = parseCertificate(raw.subarray(pos, pos + len));
    parsed.entry_type = kind; parsed.timestamp = ts;
    return parsed;
  }
  function parseTileLeaf(u8, offset) {
    if (offset + 10 > u8.length) throw new Error("tile leaf too short");
    let ts = 0;
    for (let i = 0; i < 8; i++) ts = ts * 256 + u8[offset + i];
    const entryType = (u8[offset + 8] << 8) | u8[offset + 9];
    let pos = offset + 10;
    const take = (n) => { if (pos + n > u8.length) throw new Error("tile leaf truncated"); let len = 0; for (let i = 0; i < n; i++) len = (len << 8) | u8[pos + i]; pos += n; if (pos + len > u8.length) throw new Error("tile leaf truncated"); const chunk = u8.subarray(pos, pos + len); pos += len; return chunk; };
    let der, kind;
    if (entryType === 0) { der = take(3); kind = "x509"; } else if (entryType === 1) { pos += 32; der = take(3); kind = "precert"; } else throw new Error("entry type");
    take(2);
    if (entryType === 1) take(3);
    take(2);
    const parsed = parseCertificate(der);
    parsed.entry_type = kind; parsed.timestamp = ts;
    return { parsed, next: pos };
  }
  function parseDataTile(u8) {
    const out = [];
    let pos = 0;
    while (pos < u8.length) { const r = parseTileLeaf(u8, pos); out.push(r.parsed); pos = r.next; }
    return out;
  }
  function tilePath(index) {
    let d = String(index);
    d = d.padStart(Math.ceil(d.length / 3) * 3, "0");
    const groups = d.match(/.{3}/g);
    return groups.slice(0, -1).map((g) => "x" + g).concat([groups[groups.length - 1]]).join("/");
  }
  function parseCheckpoint(text) { const lines = text.trim().split("\n"); if (lines.length < 3) throw new Error("malformed checkpoint"); const n = parseInt(lines[1].trim(), 10); if (!Number.isFinite(n)) throw new Error("bad checkpoint size"); return n; }
  // One line of a file of names: {"Timestamp":1798040219293,"Subject":{"CommonName":"a.example"},"DNS":["a.example"]}
  function parseNamesLine(line) {
    const { Timestamp: timestamp, Subject: { CommonName: cn = "" } = {}, DNS: dns = [] } = JSON.parse(line);
    const names = [cn, ...dns].map((n) => n.trim().toLowerCase()).filter(Boolean);
    return { subject: { CN: cn }, issuer: {}, all_domains: [...new Set(names)], not_before: null, not_after: null, serial_number: "", entry_type: "names", timestamp };
  }
  const TILE_WIDTH = 256;
  const toMessage = (p, logName, index) => ({
    message_type: "certificate_update",
    data: { update_type: p.entry_type === "precert" ? "PrecertLogEntry" : "X509LogEntry", leaf_cert: { subject: { CN: p.subject.CN || "" }, issuer: p.issuer, all_domains: p.all_domains, not_before: p.not_before, not_after: p.not_after, serial_number: p.serial_number, fingerprint: "" }, cert_index: index, seen: p.timestamp / 1000, source: { name: logName, url: "" } },
  });

  // ------------------------------------------------------------------ //
  // Direct CT log tailer
  // ------------------------------------------------------------------ //
  const LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json";
  // The logs read here, two at a time. The first two let a page in a browser keep up with them, and together they held 84 of
  // every hundred new certificates on 24 December 2026. The two in reserve want an address in the User-Agent, which a page
  // cannot give, and refuse two requests of three. All four publish the names alone, 256 certificates to a file of about 6 KB,
  // where the file with the certificates has about 160 KB: https://github.com/FiloSottile/sunlight/blob/main/names-tiles.md
  const NAMES_LOGS = [
    ["IPng Networks Gouda", "https://gouda{half}.mon.ct.ipng.ch/"],
    ["Microsec Eszigno", "https://eszigno{half}.mon.ct.e-szigno.hu/"],
    ["Geomys Tuscolo", "https://tuscolo{half}.skylight.geomys.org/"],
    ["Geomys Trastevere", "https://trastevere{half}.skylight.geomys.org/"],
  ];
  const LOGS_READ = 2;

  async function getRaw(url, timeout, asText) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeout || 10000);
    try {
      const r = await fetch(url, { mode: "cors", cache: "no-store", signal: ctrl.signal });
      if (!r.ok) { const e = new Error("HTTP " + r.status); e.status = r.status; throw e; }
      return asText ? await r.text() : new Uint8Array(await r.arrayBuffer());
    } finally { clearTimeout(t); }
  }
  async function getJSON(url, timeout) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeout || 10000);
    try {
      const r = await fetch(url, { mode: "cors", cache: "no-store", signal: ctrl.signal });
      if (!r.ok) { const e = new Error("HTTP " + r.status); e.status = r.status; throw e; }
      return await r.json();
    } finally { clearTimeout(t); }
  }
  // A shard's temporal interval is the range of certificate expiry dates it accepts, so a certificate
  // issued today lands in a shard up to one lifetime ahead. Keep every shard that has not ended and
  // starts within that lifetime (200 days, the CA/Browser Forum cap during 2026).
  const MAX_CERT_LIFETIME_MS = 200 * 864e5;
  function selectLogs(list, now) {
    const out = [];
    for (const op of list.operators || []) {
      for (const [kind, key, urlKey] of [["rfc6962", "logs", "url"], ["static", "tiled_logs", "monitoring_url"]]) {
        for (const log of op[key] || []) {
          const state = log.state || {};
          if (!("usable" in state || "qualified" in state)) continue;
          const iv = log.temporal_interval;
          if (iv) { const s = Date.parse(iv.start_inclusive), e = Date.parse(iv.end_exclusive); if (!(e > now && s < now + MAX_CERT_LIFETIME_MS)) continue; }
          if (!String(log[urlKey] || "").startsWith("https://")) continue;
          const opName = String(op.name || "log").trim();
          let desc = String(log.description || "").trim().replace(/^['"]|['"]$/g, "");
          if (desc.toLowerCase().startsWith(opName.toLowerCase())) desc = desc.slice(opName.length).replace(/^[\s\-'"]+/, "");
          out.push({ name: `${opName} ${desc}`.trim(), url: String(log[urlKey]).replace(/\/+$/, "") + "/", kind });
        }
      }
    }
    return out;
  }

  // The same logs without the list. Each part of a log takes the certificates that end in one half of a year
  function knownLogs(now) {
    const half = (days) => { const d = new Date(now + days * 864e5); return `${d.getUTCFullYear()}h${d.getUTCMonth() < 6 ? 1 : 2}`; };
    const halves = [...new Set([0, 100, 200].map(half))];
    return NAMES_LOGS.flatMap(([name, url]) => halves.map((h) => ({ name: name + h, url: url.replace("{half}", h), kind: "static" })));
  }
  // The parts of one log together, the logs above first. When one does not answer, the next takes its place
  function byLog(logs) {
    const all = new Map(NAMES_LOGS.map(([name]) => [name, []]));
    for (const log of logs) {
      if (log.kind !== "static") continue;
      const name = log.name.replace(/20\d\d\w*$/, "").trim();
      all.set(name, [...(all.get(name) || []), log]);
    }
    return [...all.values()].filter((parts) => parts.length);
  }

  const CT = {
    running: false, feed: null, logs: [], candidates: [], renderTimer: null, generation: 0, seen: new Set(), before: new Set(),
    stats: { entries: 0, skipped: 0, parseErrors: 0, requests: 0, errors: 0, startedAt: null },
    batch: 256, pollMs: 2000, maxLag: 4000,
    // Files of names: a busy log is asked every ten seconds and a quiet one every thirty. A page behind other tabs wakes
    // once a minute, and reads what it missed unless it slept for hours
    namesPollMs: 10000, namesMaxLag: 1000 * TILE_WIDTH,
    async start(feed) {
      this.stop();
      const gen = ++this.generation;
      this.feed = feed; this.running = true; this.stats = { entries: 0, skipped: 0, parseErrors: 0, requests: 0, errors: 0, startedAt: Date.now() };
      this.seen = new Set(); this.before = new Set();
      feed.setState("connecting", "probing CT logs");
      this.renderTimer = setInterval(() => this.render(), 1000);
      let open = 0;
      await this.discover((logs) => { // a log is read as soon as it opens, before the next is tried
        open += S.ctLogs && S.ctLogs.length ? logs.length : 1;
        logs.forEach((log) => this.tail(log, gen));
        feed.retry = 0;
        feed.setState("live", `${many(open, "log", "logs")}, ${many(feed.keywords.length, "watch word", "watch words")}`);
        if (this.logs.length === logs.length) feed.startRate();
      });
      if (gen !== this.generation) return;
      this.render();
      if (!this.logs.length) feed.setState("offline", "no CT log can be reached");
    },
    stop() { this.running = false; this.generation++; clearInterval(this.renderTimer); this.logs.forEach((l) => (l.active = false)); },
    async discover(found) {
      const gen = this.generation;
      const own = (S.ctLogs || []).map((u) => { const [url, kind] = String(u).split(/\s+/); return { name: url.replace(/^https?:\/\//, "").replace(/\/$/, ""), url: url.replace(/\/+$/, "") + "/", kind: kind === "static" ? "static" : "rfc6962" }; });
      let listed = [];
      if (!own.length) {
        try { listed = selectLogs(await getJSON(LOG_LIST_URL, 8000), Date.now()); } catch (e) { /* the known addresses are used */ }
        if (!listed.length) listed = knownLogs(Date.now());
      }
      if (gen !== this.generation) return;
      this.candidates = []; this.logs = [];
      let open = 0;
      for (const group of own.length ? [own] : byLog(listed)) {
        const parts = group.map((c) => Object.assign({ status: "probing", tree_size: 0, cursor: null, entries: 0, skipped: 0, errors: 0, backoff: 0, active: false, readAt: Date.now() }, c));
        this.candidates = this.candidates.concat(parts);
        await Promise.all(parts.map((log) => this.probe(log, own.length > 0)));
        if (gen !== this.generation) return;
        const alive = parts.filter((l) => l.active);
        if (!alive.length) continue;
        // a part that did not answer now is asked again later, for its log does let the page in
        if (!own.length) for (const log of parts) { log.active = true; log.names = true; }
        this.logs = this.candidates.filter((l) => l.active);
        found(own.length ? alive : parts);
        if (++open === LOGS_READ) break;
      }
    },
    // A log is read by its files of names. One that the analyst added is read in full when it has none
    async probe(log, own) {
      try {
        log.tree_size = await this.treeSize(log);
        if (log.kind === "static") {
          try { await getRaw(this.fileUrl(log, "names", this.lastFull(log)), 8000, true); log.names = true; } catch (e) { if (!own) throw e; }
        }
        log.status = "live"; log.active = true;
      } catch (e) { log.status = e.status === 429 ? "rate-limited" : "unreachable"; log.error = e.name === "AbortError" ? "timeout" : e.message; }
    },
    lastFull(log) { return Math.max(0, Math.floor(log.tree_size / TILE_WIDTH) - 1); },
    // A file that is not full yet carries its count at the end of its address
    fileUrl(log, kind, tile) {
      const width = Math.min(TILE_WIDTH, log.tree_size - tile * TILE_WIDTH);
      return `${log.url}tile/${kind}/${tilePath(tile)}${width === TILE_WIDTH ? "" : ".p/" + width}`;
    },
    async treeSize(log) {
      this.stats.requests++;
      if (log.kind === "static") return parseCheckpoint(await getRaw(log.url + "checkpoint", 8000, true));
      const sth = await getJSON(log.url + "ct/v1/get-sth", 8000);
      return Number(sth.tree_size) || 0;
    },
    async fetchEntries(log) {
      // Returns [{index, parsed}] for the next batch; unparsable entries are counted and skipped.
      const out = [];
      this.stats.requests++;
      if (log.kind === "static") {
        const tile = Math.floor(log.cursor / TILE_WIDTH), start = tile * TILE_WIDTH;
        const file = await getRaw(this.fileUrl(log, log.names ? "names" : "data", tile), 15000, log.names);
        let leaves = [];
        try { leaves = log.names ? file.trim().split("\n").map(parseNamesLine) : parseDataTile(file); } catch (e) { this.stats.parseErrors++; }
        leaves.forEach((parsed, i) => { if (start + i >= log.cursor) out.push({ index: start + i, parsed }); });
        if (!out.length) out.push({ index: Math.min(start + TILE_WIDTH, log.tree_size) - 1, parsed: null }); // step past a file that cannot be read
        return out;
      }
      const end = Math.min(log.cursor + this.batch, log.tree_size) - 1;
      const payload = await getJSON(`${log.url}ct/v1/get-entries?start=${log.cursor}&end=${end}`, 15000);
      (payload.entries || []).forEach((e, i) => { let parsed = null; try { parsed = parseLeafInput(e.leaf_input); } catch (err) { this.stats.parseErrors++; } out.push({ index: log.cursor + i, parsed }); });
      return out;
    },
    // Full files are read as they come. A file that is still filling is read once a minute, which is for the quiet logs
    readable(log) {
      return log.names && Date.now() - log.readAt < 60000 ? log.tree_size - (log.tree_size % TILE_WIDTH) : log.tree_size;
    },
    // The same certificate is in several logs, and often twice in each: before it is issued and after
    isNew(names) {
      const key = names.join(" ");
      if (this.seen.has(key) || this.before.has(key)) return false;
      this.seen.add(key);
      if (this.seen.size > 40000) { this.before = this.seen; this.seen = new Set(); }
      return true;
    },
    // Who issued a certificate stands only in the file with the certificates
    async certificate(log, index) {
      this.stats.requests++;
      return parseDataTile(await getRaw(this.fileUrl(log, "data", Math.floor(index / TILE_WIDTH)), 15000))[index % TILE_WIDTH];
    },
    async tail(log, gen) {
      const on = () => this.running && log.active && gen === this.generation;
      while (on()) {
        if (!this.feed.running) { await sleep(1000); continue; } // a paused feed downloads nothing
        let processed = 0;
        try {
          log.tree_size = await this.treeSize(log);
          if (log.cursor === null) log.cursor = log.names ? this.lastFull(log) * TILE_WIDTH : Math.max(0, log.tree_size - this.batch);
          if (log.tree_size - log.cursor > (log.names ? this.namesMaxLag : this.maxLag)) { const skip = log.tree_size - this.batch - log.cursor; log.skipped += skip; this.stats.skipped += skip; log.cursor = log.tree_size - this.batch; }
          while (on() && this.feed.running && log.cursor < this.readable(log)) {
            const entries = await this.fetchEntries(log);
            if (!entries.length) break;
            for (const e of entries) {
              if (!on()) return;
              if (!e.parsed || !this.isNew(e.parsed.all_domains)) continue;
              const message = toMessage(e.parsed, log.name, e.index);
              if (log.names) message.certificate = () => this.certificate(log, e.index);
              try { await this.feed.handle(message); } catch (err) { /* pipeline error */ }
            }
            log.cursor = entries[entries.length - 1].index + 1;
            log.readAt = Date.now();
            processed += entries.length; log.entries += entries.length; this.stats.entries += entries.length;
            await sleep(150);
          }
          log.backoff = 0; log.status = "live";
        } catch (e) {
          log.errors++; this.stats.errors++;
          log.backoff = Math.min(120000, (log.backoff || 2000) * 2);
          log.status = e.status === 429 ? "rate-limited" : "error";
          log.error = e.name === "AbortError" ? "timeout" : e.message;
        }
        await sleep(log.backoff || (!log.names ? this.pollMs : processed ? this.namesPollMs : 3 * this.namesPollMs));
      }
    },
    // The share of the new entries that was read. What a refusing log still holds back is missed, as what was skipped is
    coverage() {
      const waiting = this.logs.reduce((n, l) => n + (l.status === "live" || l.cursor === null ? 0 : Math.max(0, l.tree_size - l.cursor)), 0);
      const all = this.stats.entries + this.stats.skipped + waiting;
      return all ? Math.round((1000 * this.stats.entries) / all) / 10 : 100;
    },
    render() {
      const tb = $("ctLogTable");
      if (tb) {
        const seconds = Math.max(1, (Date.now() - this.stats.startedAt) / 1000);
        tb.innerHTML = this.candidates.length ? this.candidates.map((l) => {
          const rate = Math.round(l.entries / seconds);
          const cls = l.status === "live" ? "low" : l.status === "unreachable" ? "clean" : l.status === "rate-limited" ? "medium" : "high";
          return `<tr><td><strong>${esc(l.name)}</strong> <span class="card-sub">${l.names ? "files of names" : l.kind === "static" ? "Static CT API" : "RFC 6962"}</span><div class="host card-sub">${esc(l.url)}</div></td><td><span class="badge ${cls}">${esc(l.status)}</span>${l.error && l.status !== "live" ? `<div class="card-sub">${esc(l.error)}</div>` : ""}</td><td class="num">${l.tree_size ? l.tree_size.toLocaleString() : ""}</td><td class="num">${l.entries.toLocaleString()}</td><td class="num">${l.active ? rate + "/s" : ""}</td><td class="num">${l.skipped ? l.skipped.toLocaleString() : "0"}</td></tr>`;
        }).join("") : '<tr><td colspan="6" class="hint">Not started</td></tr>';
      }
      setText("ctCoverage", this.logs.length ? this.coverage() + "%" : "none");
      setText("ctLogsLive", `${this.candidates.filter((l) => l.status === "live").length} of ${this.candidates.length}`);
      setText("ctEntries", this.stats.entries.toLocaleString());
      setText("ctErrors", `${this.stats.errors} errors, ${this.stats.parseErrors} unreadable`);
    },
  };

  // ------------------------------------------------------------------ //
  // Relay feed: matches published by the scheduled backend tailer (same origin)
  // ------------------------------------------------------------------ //
  const RELAY = {
    timer: null, feed: null, last: null, generatedAt: null, rows: 0, seen: new Set(), state: "idle", error: null,
    url() { return (S.relayUrl && S.relayUrl.trim()) || "feed/latest.json"; },
    start(feed) {
      this.stop();
      if (location.protocol === "file:" && !S.relayUrl) { this.state = "unavailable"; return; }
      this.feed = feed;
      this.tick();
      this.timer = setInterval(() => this.tick(), 5 * 60000);
    },
    stop() { clearInterval(this.timer); this.timer = null; },
    async tick() {
      try {
        const data = await getJSON(this.url() + (this.url().includes("?") ? "&" : "?") + "t=" + Date.now(), 10000);
        this.state = "live"; this.error = null; this.last = Date.now(); this.generatedAt = data.generated_at;
        const watermark = S.relayWatermark || "";
        let newest = watermark, added = 0;
        for (const m of data.matches || []) {
          const key = m.domain + "|" + m.ts;
          if (this.seen.has(key) || (m.ts || "") <= watermark) continue;
          this.seen.add(key);
          if (m.ts > newest) newest = m.ts;
          added++;
          await this.feed.handle({ message_type: "certificate_update", data: { source: { name: "relay:" + (m.log || "ct") }, leaf_cert: { all_domains: [m.domain], issuer: { O: m.issuer || "" }, not_before: m.not_before } } }, false);
        }
        this.rows = (data.matches || []).length;
        if (newest !== watermark) A.saveSetting("relayWatermark", newest);
        if (added && this.feed.state !== "live") this.feed.setState("live", `relay feed, ${added} new`);
      } catch (e) { this.state = e.status === 404 ? "not published yet" : "unreachable"; this.error = e.message; }
      this.render();
    },
    render() {
      const el = $("relayStatus");
      if (!el) return;
      const age = this.generatedAt ? Math.round((Date.now() - Date.parse(this.generatedAt)) / 60000) : null;
      el.textContent = this.state === "live" ? `relay feed ${many(this.rows, "match", "matches")}${age === null ? "" : `, ${age < 90 ? many(age, "minute", "minutes") : many(Math.round(age / 60), "hour", "hours")} old`}` : this.state === "unavailable" ? "relay feed on the hosted site only" : `relay feed ${this.state}`;
    },
  };
  const origStart = CT.start.bind(CT), origStop = CT.stop.bind(CT);
  CT.start = async function (feed) { RELAY.start(feed); return origStart(feed); };
  CT.stop = function () { RELAY.stop(); return origStop(); };
  const origRender = CT.render.bind(CT);
  CT.render = function () { origRender(); RELAY.render(); };
  window.QCW_RELAY = RELAY;

  // ------------------------------------------------------------------ //
  // Watchtower: scheduled proactive brand sweeps
  // ------------------------------------------------------------------ //
  const WT = {
    timer: null, running: false, cursor: 0, last: null, next: null, lastFound: 0, lastChecked: 0, sweeping: false,
    TLDS: ["com", "net", "org", "qa", "com.qa", "xyz", "top", "online", "site", "icu", "club", "info", "app", "shop", "live"],
    start() {
      this.stop();
      if (!S.watchtowerEnabled) { this.render(); return; }
      this.running = true;
      const first = 45000;
      this.next = Date.now() + first;
      this.timer = setTimeout(() => this.cycle(), first);
      this.render();
    },
    stop() { clearTimeout(this.timer); this.running = false; this.next = null; this.render(); },
    async cycle() {
      if (!this.running) return;
      try { await this.sweep(); } catch (e) { console.warn("watchtower", e); }
      if (!this.running) return;
      const period = Math.max(5, Number(S.watchtowerMinutes) || 20) * 60000;
      this.next = Date.now() + period;
      this.timer = setTimeout(() => this.cycle(), period);
      this.render();
    },
    async sweep(brandsPerCycle) {
      if (this.sweeping) return { checked: 0, found: 0 };
      this.sweeping = true;
      const engine = A.engine();
      const rank = { critical: 0, high: 1, medium: 2, low: 3 };
      const brands = engine.brands.slice().sort((a, b) => (rank[a.priority] ?? 9) - (rank[b.priority] ?? 9));
      const per = brandsPerCycle || Math.max(1, Number(S.watchtowerBrands) || 4);
      const picked = [];
      for (let i = 0; i < per && brands.length; i++) picked.push(brands[(this.cursor + i) % brands.length]);
      this.cursor = (this.cursor + per) % Math.max(1, brands.length);
      let checked = 0, found = 0, newAlerts = 0;
      for (const b of picked) {
        const domain = b.domains[0];
        if (!domain) continue;
        const perms = engine.analyzer.generatePermutationsDetailed(domain, { tlds: this.TLDS, includeCombos: true, includeHomoglyphs: true, maxResults: Math.max(10, Number(S.watchtowerPerBrand) || 60) }).filter((p) => !engine.analyzer.isLegitimate(p.domain) && !engine.isAllowlisted(p.domain));
        for (let i = 0; i < perms.length && this.running !== false; i += 8) {
          await Promise.all(perms.slice(i, i + 8).map(async (p) => {
            checked++;
            const r = await A.resolveQuick(p.domain);
            if (r.resolves !== true) return;
            found++;
            const s = await A.upsertSighting(p.domain, domain, p.technique, r.ips);
            if (s.is_new) {
              const alerts = engine.monitor.checkDomain(p.domain, "watchtower", true);
              if (alerts.length) { await A.persistBrandAlerts(alerts, "watchtower", { ips: r.ips, technique: p.technique, protected_domain: domain }); newAlerts += alerts.length; }
            }
          }));
        }
        this.render(`${b.short_name || b.name}: ${checked} checked`);
      }
      this.last = Date.now(); this.lastFound = found; this.lastChecked = checked;
      this.sweeping = false;
      A.saveSetting("lastWatchtower", new Date(this.last).toISOString());
      if (found) toast(`Watchtower found ${many(found, "look-alike", "look-alikes")} in use, with ${many(newAlerts, "new alert", "new alerts")}`, "crit"); else if (checked) toast(`Watchtower checked ${many(checked, "name", "names")} and none is in use`, "ok");
      A.refreshCounts();
      if ($("page-sightings") && $("page-sightings").classList.contains("active")) A.renderSightings();
      this.render();
      return { checked, found, newAlerts };
    },
    render(progress) {
      const el = $("wtStatus");
      if (!el) return;
      const mins = (ms) => Math.max(0, Math.round(ms / 60000));
      let text;
      if (this.sweeping) text = `Sweeping now. ${progress || ""}`;
      else if (!S.watchtowerEnabled) text = "Off. Turn it on to check the look-alikes of your brands on a schedule";
      else if (this.next) { const left = this.next - Date.now(); text = `Next sweep ${left < 60000 ? "in under a minute" : "in " + many(mins(left), "minute", "minutes")}` + (this.last ? `. The last one checked ${many(this.lastChecked, "name", "names")} and found ${this.lastFound} in use` : ""); }
      else text = "Waiting";
      el.textContent = text;
      const t = $("wtToggle"); if (t) t.checked = !!S.watchtowerEnabled;
      const t2 = $("setWatchtower"); if (t2) t2.checked = !!S.watchtowerEnabled;
    },
  };
  async function setWatchtower(onOff) { await A.saveSetting("watchtowerEnabled", !!onOff); if (onOff) WT.start(); else WT.stop(); }
  async function runWatchtowerNow() { if (WT.sweeping) { toast("A sweep is already running"); return; } toast("Watchtower sweep started"); WT.render("starting"); await WT.sweep(); }

  window.addEventListener("kcw:enter", () => { WT.start(); });
  window.addEventListener("kcw:page", (e) => { if (e.detail && e.detail.id === "sightings") WT.render(); if (e.detail && e.detail.id === "certstream") CT.render(); });
  setInterval(() => { if ($("page-sightings") && $("page-sightings").classList.contains("active")) WT.render(); }, 30000);

  window.QCW_CT = CT;
  window.QCW_WT = WT;
  window.QCW_X509 = { parseCertificate, parseLeafInput, parseTBS, parseTileLeaf, parseDataTile, tilePath, parseCheckpoint, readTLV, selectLogs, parseNamesLine, knownLogs, byLog };
  Object.assign(window, { setWatchtower, runWatchtowerNow });
})();
