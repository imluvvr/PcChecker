// Builds sample reports from src/report/template.html, for tests and for looking at the design.
//   node make-payload.js <kind> <out.html>
// Kinds: empty tiny typical huge hostile, and incomplete settings legacy (see variant()).
// Every name, path and hash is made up. Nothing here is detection data.
'use strict';
const fs = require('fs'), path = require('path'), zlib = require('zlib');

const TEMPLATE = path.join(__dirname, '..', '..', 'src', 'report', 'template.html');
const NOW = Date.UTC(2026, 11, 24, 16, 3, 22), DAY = 864e5;

function rng(seed) {
  return () => { seed = (seed + 0x6D2B79F5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

const RULES = {
  FILE_HASH: { title: 'Exact match with a known cheat file', explain: 'The SHA-256 of this file equals one in the known cheat list. Two different files do not share a SHA-256 by chance.', weight: 100, definitive: true, group: 'identity' },
  FILE_NAME: { title: 'File name resembles a known cheat', explain: 'The name matches a word used by cheat software. Anyone can name a file anything, so this counts for little on its own.', weight: 30, definitive: false, group: 'name' },
  FILE_PACKED: { title: 'Packed or encrypted code', explain: 'The code section looks compressed or encrypted. Cheats do this to hide, and so do some games and installers.', weight: 25, definitive: false, group: 'structure' },
  FILE_UNSIGNED_TEMP: { title: 'Unsigned program in a temporary folder', explain: 'Programs rarely live here. Installers do leave files behind in the same place.', weight: 20, definitive: false, group: 'location' },
  FILE_RANDOM_NAME: { title: 'Random-looking file name', explain: 'The name looks generated. Loaders often rename themselves on each start.', weight: 15, definitive: false, group: 'name' },
  FILE_TRUSTED: { title: 'Signed by a well-known publisher', explain: 'The signature is valid and belongs to a publisher on the trusted list. This lowers the score.', weight: -20, definitive: false, group: 'trust' },
  FILE_DUALUSE: { title: 'Legitimate tool that can also be used to cheat', explain: 'Memory editors and debuggers have many ordinary uses. Finding one is normal on a developer PC.', weight: 20, definitive: false, group: 'identity' },
  ART_DELETED_RAN: { title: 'Ran, then was deleted', explain: 'Windows recorded this program running, but the file is gone. Uninstalling a program does the same.', weight: 25, definitive: false, group: 'behaviour' },
  EVT_LOG_CLEARED: { title: 'Event log was cleared', explain: 'Someone or something cleared this log. Cleaning tools do this too.', weight: 30, definitive: false, group: 'tamper' },
  URL_CHEAT_SITE: { title: 'Downloaded from a site that offers cheats', explain: 'The download address belongs to a site on the cheat site list.', weight: 45, definitive: false, group: 'origin' },
  EVT_ALLOWED: { title: 'Defender was told to allow a threat', explain: 'Defender found something and a user chose to keep it.', weight: 45, definitive: false, group: 'behaviour' },
  FILE_DOWNLOADED: { title: 'Downloaded from the internet', explain: 'Windows marked the file as downloaded. The detail shows the stored address.', weight: 0, definitive: false, group: 'origin' },
  SYS_TESTSIGN: { title: 'Test signing is on', explain: 'Windows accepts drivers without a normal signature in this mode. Driver developers use it.', weight: 45, definitive: false, group: 'tamper' },
  DEV_DMA_DEFAULT: { title: 'Default identity of a published DMA firmware', explain: 'Vendor, device and serial values equal the defaults shipped with a public DMA firmware project.', weight: 100, definitive: true, group: 'device' },
  DEV_NO_DRIVER: { title: 'PCIe device without a driver', explain: 'The device answers on the PCIe bus but nothing drives it. A missing driver install looks the same.', weight: 25, definitive: false, group: 'device' }
};
const COLS = ['name', 'dir', 'tier', 'score', 'ext', 'size', 'sig', 'pub', 'created', 'modified', 'lastRun', 'lastRunSource', 'runs', 'exists', 'sha256', 'company', 'product', 'description', 'original', 'version', 'zone', 'hidden', 'findings', 'evidence'];
const WORDS = 'audio backup bridge cache capture client codec config console control core crash dbg device display driver edge engine export file font frame game gpu graph helper host image index input install launch layer legacy link loader local log media memory mesh migrate monitor net notify overlay package patch photo pipe player plugin policy print process proxy query queue reader render repair report runtime sample scan sched script search secure server service setup shader shell signal sound splash stream sync system table task telemetry text thread tool trace tray tune update user vault video view voice watch web window worker'.split(' ');

function files(n, r, opt) {
  const pick = a => a[Math.floor(r() * a.length)], hex = k => { let s = ''; while (s.length < k) s += Math.floor(r() * 16).toString(16); return s; };
  const dirs = [], pubs = ['Microsoft Windows', 'Microsoft Corporation', 'Northwind Games Ltd', 'Contoso Hardware GmbH', 'Fabrikam Software'];
  const roots = ['C:\\Windows\\System32', 'C:\\Windows\\WinSxS', 'C:\\Program Files', 'C:\\Program Files (x86)', 'C:\\Users\\Sam\\AppData\\Local', 'D:\\Games'];
  const nd = Math.max(8, Math.min(40000, n >> 3));
  for (let i = 0; i < nd; i++) dirs.push(pick(roots) + '\\' + pick(WORDS) + '-' + pick(WORDS) + (i % 3 ? '\\' + pick(WORDS) + '_' + hex(6) : ''));
  dirs.push('C:\\Users\\Sam\\Downloads', 'C:\\Users\\Sam\\AppData\\Local\\Temp');
  const DL = nd, TMP = nd + 1, rows = [];
  const add = o => {
    const d = Object.assign({ dir: Math.floor(r() * nd), tier: 0, score: 0, size: Math.floor(Math.pow(r(), 4) * 9e7) + 900, sig: 1, pub: Math.floor(r() * 5), created: NOW - Math.floor(r() * 900 * DAY), lastRun: null, lastRunSource: null, runs: 0, exists: true, sha256: null, company: null, product: null, description: null, original: null, version: null, zone: null, hidden: false, findings: [], evidence: [] }, o);
    d.ext = d.ext || d.name.slice(d.name.lastIndexOf('.')).toLowerCase(); d.modified = d.modified || d.created + Math.floor(r() * 40 * DAY);
    rows.push(COLS.map(c => d[c]));
  };
  const ev = (src, k, t, det) => [src, k, t, k === 1 ? 'Sam' : null, det];
  const flagged = Math.min(opt.flagged, n);
  for (let i = 0; i < flagged; i++) {
    const t = i === 0 ? 4 : i < 3 ? 3 : i < 9 ? 2 : 1, run = NOW - Math.floor((0.05 + r() * 20) * DAY), gone = i % 4 === 1;
    const base = { dir: i % 2 ? TMP : DL, sig: i % 5 === 2 ? 4 : 3, pub: -1, tier: t, sha256: gone ? null : hex(64), exists: !gone };
    if (t === 4) add(Object.assign(base, { name: 'sample-loader.exe', score: 175, runs: 7, lastRun: run, lastRunSource: 'Prefetch', company: 'Sample Vendor', product: 'Sample Loader', description: 'Loader', original: 'ldr.exe', version: '1.4.0.0', zone: 'https://files.sample-cheats.example/get/loader?id=4431',
      findings: [['FILE_HASH', 'Listed as: Sample Loader 1.4'], ['FILE_NAME', 'Matched the word "loader" next to a listed name'], ['FILE_PACKED', 'Section .text has entropy 7.94 of 8.00'], ['FILE_UNSIGNED_TEMP', 'C:\\Users\\Sam\\Downloads'], ['FILE_DOWNLOADED', 'files.sample-cheats.example']],
      evidence: [ev('Prefetch', 1, run, 'SAMPLE-LOADER.EXE-3F09A1C2.pf, 7 runs'), ev('BAM', 1, run + 4000, 'Background activity record'), ev('Download', 4, run - DAY, 'Edge, from files.sample-cheats.example'), ev('Amcache', 2, run - DAY / 2, 'File registered'), ev('Defender', 7, run - 3600e3, 'Allowed by the user')] }));
    else if (t === 3) add(Object.assign(base, { name: i === 1 ? 'kx82hq0v.exe' : 'spoof-helper.exe', score: 85, runs: 2, lastRun: run, lastRunSource: 'BAM',
      findings: [['FILE_PACKED', 'Section .vmp0 has entropy 7.98 of 8.00'], ['FILE_RANDOM_NAME', 'kx82hq0v'], ['FILE_UNSIGNED_TEMP', 'C:\\Users\\Sam\\AppData\\Local\\Temp'], ['ART_DELETED_RAN', 'BAM names this path; the file is not on disk']],
      evidence: [ev('BAM', 1, run, 'S-1-5-21-1000'), ev('ShimCache', 2, run - 5 * DAY, 'Position 12')] }));
    else if (t === 2) add(Object.assign(base, { name: pick(WORDS) + '_' + hex(4) + '.exe', score: 45, lastRun: i % 2 ? run : null, lastRunSource: i % 2 ? 'UserAssist' : null, runs: i % 2 ? 3 : 0, findings: [['FILE_PACKED', 'Entropy 7.71 of 8.00'], ['FILE_UNSIGNED_TEMP', 'Temporary folder']], evidence: i % 2 ? [ev('UserAssist', 1, run, '3 runs')] : [] }));
    else add(Object.assign(base, { name: pick(WORDS) + '-' + pick(WORDS) + pick(['.exe', '.dll', '.bat']), score: 20, findings: [i % 3 ? ['FILE_DUALUSE', 'Memory editor'] : ['FILE_UNSIGNED_TEMP', 'Downloads folder']], exists: true, sha256: hex(64) }));
  }
  if (opt.extra) opt.extra(add, ev);
  const exts = ['.dll', '.dll', '.dll', '.exe', '.exe', '.msi', '.bat', '.cmd'], many = n > 50000;
  while (rows.length < n) {
    const ran = r() < 0.04, t = NOW - Math.floor(r() * 60 * DAY), w = pick(WORDS), pub = Math.floor(r() * 5);
    add({ name: w + pick(['', '32', '64', '-x64', '.' + pick(WORDS), '_' + pick(WORDS)]) + pick(exts), pub: pub, sig: r() < 0.5 ? 2 : r() < 0.85 ? 1 : 3, lastRun: ran ? t : null, lastRunSource: ran ? 'Prefetch' : null, runs: ran ? 1 + Math.floor(r() * 90) : 0,
      company: many && r() < 0.5 ? null : pubs[pub], description: w + ' component', version: Math.floor(r() * 12) + '.' + Math.floor(r() * 9) + '.0', findings: rows.length % 5 ? [] : [['FILE_DOWNLOADED', 'downloads.fabrikam.example']], evidence: ran ? [ev('Prefetch', 1, t, w.toUpperCase() + '.EXE-' + hex(8).toUpperCase() + '.pf')] : [] });
  }
  rows.sort((a, b) => { if (a[2] !== b[2]) return b[2] - a[2]; const x = a[0].toUpperCase(), y = b[0].toUpperCase(); return x < y ? -1 : x > y ? 1 : 0; });
  return { dirs, pubs, rows };
}

const H = '<img src=x onerror="window.__pwned=1">', RTL = 'invoice_\u202Efdp.exe', LONG = 'very-long-name-'.repeat(400) + '.exe';
const NASTY = [H, '</script><script>window.__pwned=1</script>', '<!--<script>', RTL, LONG, 'lone\uD800surrogate.exe', '\uDC00.dll', 'zero\u200Bwidth\u2066.exe', '=HYPERLINK("http://x.example","go").exe', '@SUM(1+1).bat', '+1-1.cmd', '-2+3.exe', 'nul\u0000byte\u0007.exe', 'z\u0351\u036B\u0343\u036A\u0302'.repeat(20) + '.exe', '__proto__', 'constructor.dll', "'; alert(1);//.exe", '\u05D0\u05D1\u05D2 \u0627\u0628\u062C.exe', '{{7*7}}.exe', 'javascript:window.__pwned=1', 'a;=1+1.exe', 'line\nbreak\r\n=cmd.exe'];

// Reports that a full scan would not give, made from a normal one.
function variant(kind) {
  if (kind === 'incomplete') {   // nothing found, but important parts did not run
    const p = build('tiny'); p.meta.admin = false; p.meta.verdict = { tier: 0, headline: 'Nothing suspicious was found, but the check is incomplete', reasons: ['A script cannot rule out a carefully hidden cheat'], notChecked: ['program files on the disks (Access is denied)', 'detection data (cheats.json is missing)', 'anything that needs administrator rights'] };
    Object.assign(p.collectors[0], { status: 'failed', errors: ['Access is denied'] }); return p;
  }
  if (kind === 'settings') {     // only a setting and an event count, no file, download or device
    const p = build('tiny'), f = p.facts.find(x => x.name === 'Driver test signing'); Object.assign(f, { value: 'On', state: 'bad', tier: 2, score: 45, findings: [['SYS_TESTSIGN', 'Test signing is on for this boot']] });
    p.events.push({ source: 'Defender', path: null, time: NOW - DAY, kind: 7, user: 'Sam', detail: 'Threat allowed by the user', tier: 2, tierFrom: null, findings: [['EVT_ALLOWED', 'Event 5007']] });
    p.meta.verdict = { tier: 2, headline: 'Suspicious items were found and need a closer look', reasons: ['System, Driver test signing: Test signing is on'], notChecked: [] }; return p;
  }
  if (kind === 'legacy') {       // without the fields added later: notChecked, tierFrom, and tier and score on facts
    const p = variant('settings'); delete p.meta.verdict.notChecked; for (const f of p.facts) { delete f.tier; delete f.score; } for (const l of [p.prefetch, p.registry, p.events]) for (const x of l) delete x.tierFrom;
    p.events.push({ source: 'Event4688', path: 'C:\\Tools\\' + p.files.rows[0][0], time: NOW, kind: 1, user: 'Sam', detail: null, tier: 3, findings: [] }); return p;
  }
  return null;
}

function build(kind) {
  const other = variant(kind); if (other) return other;
  const r = rng(7), n = { empty: 0, tiny: 6, typical: 3000, huge: 300000, hostile: 60 }[kind];
  if (n === undefined) throw new Error('Unknown kind: ' + kind);
  const hostile = kind === 'hostile', empty = kind === 'empty';
  const f = files(n, r, { flagged: kind === 'tiny' ? 0 : 24, extra: hostile ? (add, ev) => NASTY.forEach((s, i) => add({ name: s, ext: '.exe', tier: i % 5, score: i * 5, company: s, product: s, description: s, zone: s, sha256: s, lastRunSource: s, lastRun: NOW, version: s, original: s, findings: [['FILE_NAME', s], [s, s]], evidence: [ev(s, 1, NOW, s), ev(s, 99, null, s)] })) : null });
  if (hostile) { f.dirs.push('C:\\' + H, 'C:\\' + LONG); f.pubs.push(H); f.rows.forEach((x, i) => { if (i % 3 === 0) { x[1] = f.dirs.length - 1 - (i % 2); x[7] = f.pubs.length - 1; } }); }
  const tierCount = (a, get) => a.reduce((c, x) => { c[get(x)]++; return c; }, [0, 0, 0, 0, 0]);
  const sort = a => a.sort((x, y) => y.tier - x.tier || ((x.name || x.target || '').toUpperCase() < (y.name || y.target || '').toUpperCase() ? -1 : 1));
  const calm = kind === 'tiny' || empty, FROM = 'Rated Confirmed because of the file: Exact match with a known cheat file';

  const devices = empty ? [] : sort([
    ...(calm ? [] : [{ name: 'Ethernet Controller', id: 'PCI\\VEN_10EE&DEV_0666&SUBSYS_000710EE&REV_02\\01000A35', bus: 'PCI', class: 'Net', vendor: 'Xilinx', status: 'OK', present: true, driver: null, lastSeen: NOW, tier: 4, score: 125, props: [['Vendor ID', '10EE'], ['Device ID', '0666'], ['Link speed', '5.0 GT/s'], ['Link width', 'x1'], ['Location', 'PCI bus 4, device 0, function 0'], ['Problem code', '28 (no driver installed)']], findings: [['DEV_DMA_DEFAULT', 'VEN_10EE DEV_0666 with the default serial number'], ['DEV_NO_DRIVER', 'Problem code 28']] },
      { name: 'PCI Device', id: 'PCI\\VEN_1912&DEV_0014\\4&2A', bus: 'PCI', class: 'Unknown', vendor: 'Renesas', status: 'Problem 28', present: true, driver: null, lastSeen: NOW, tier: 1, score: 25, props: [['Link width', 'x1']], findings: [['DEV_NO_DRIVER', 'Problem code 28']] }]),
    ...['Graphics Adapter 16 GB', 'NVMe Controller', 'USB 3.2 Host Controller', 'High Definition Audio', 'Wireless Network Adapter', 'PCI Express Root Port', 'HID Keyboard', 'HID Mouse', 'Monitor 27 inch', 'USB Storage Device'].map((x, i) => ({ name: x, id: (i > 5 ? 'USB\\VID_046D&PID_C5' : 'PCI\\VEN_8086&DEV_1A') + (10 + i) + '\\3&11583659&0&' + i, bus: i > 5 ? 'USB' : 'PCI', class: x.split(' ')[0], vendor: 'Contoso Hardware', status: 'OK', present: i !== 9, driver: 'contoso' + i + '.sys', lastSeen: NOW - i * DAY, tier: 0, score: 0, props: [['Driver version', '10.0.' + i]], findings: [] }))
  ]);
  const downloads = empty ? [] : sort([
    ...(calm ? [] : [{ browser: 'Edge', profile: 'Default', user: 'Sam', target: 'C:\\Users\\Sam\\Downloads\\sample-loader.exe', url: 'https://files.sample-cheats.example/get/loader?id=4431', referrer: 'https://sample-cheats.example/download', tab: 'https://sample-cheats.example/', time: NOW - 2 * DAY, bytes: 4812345, state: 'Complete', chain: ['https://sample-cheats.example/r/4431', 'https://files.sample-cheats.example/get/loader?id=4431'], tier: 3, score: 75, findings: [['URL_CHEAT_SITE', 'sample-cheats.example'], ['FILE_NAME', 'loader']] }]),
    ...Array.from({ length: kind === 'tiny' ? 2 : 140 }, (_, i) => ({ browser: ['Chrome', 'Firefox', 'Edge'][i % 3], profile: 'Default', user: 'Sam', target: 'C:\\Users\\Sam\\Downloads\\' + WORDS[i % WORDS.length] + '-setup-' + i + '.exe', url: 'https://downloads.fabrikam.example/' + WORDS[i % WORDS.length] + '/' + i, referrer: null, tab: 'https://fabrikam.example/', time: NOW - i * 0.7 * DAY, bytes: 1e6 + i * 77777, state: i % 9 ? 'Complete' : 'Cancelled', chain: [], tier: 0, score: 0, findings: [] }))
  ]);
  const prefetch = empty ? [] : sort(Array.from({ length: kind === 'tiny' ? 3 : 220 }, (_, i) => { const nm = !calm && i === 0 ? 'sample-loader.exe' : WORDS[(i * 7) % WORDS.length] + (i > 90 ? i : '') + '.exe'; return { name: nm, path: i % 17 === 3 ? null : 'C:\\Program Files\\' + nm.slice(0, -4) + '\\' + nm, runs: 1 + (i * 13) % 80, times: Array.from({ length: 1 + i % 8 }, (_, k) => NOW - (i * 0.3 + k * 1.7) * DAY), file: nm.toUpperCase() + '-1F2E3D4C.pf', detail: i % 30 === 4 ? 'The file has a newer format version than expected; times may be incomplete' : null, tier: !calm && i === 0 ? 4 : 0, tierFrom: !calm && i === 0 ? FROM : null }; }));
  const registry = empty ? [] : Array.from({ length: kind === 'tiny' ? 3 : 340 }, (_, i) => { const w = WORDS[(i * 5) % WORDS.length], s = ['UserAssist', 'BAM', 'ShimCache', 'Amcache', 'MuiCache', 'RunMRU'][i % 6]; return { source: s, location: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\' + s, raw: s === 'UserAssist' ? 'P:\\Hfref\\Fnz\\' + w + '.rkr' : w + '.exe', decoded: s === 'UserAssist' ? 'C:\\Users\\Sam\\' + w + '.exe' : null, path: i % 6 === 5 ? null : 'C:\\Users\\Sam\\' + w + '.exe', time: i % 5 === 2 ? null : NOW - i * 0.4 * DAY, kind: i % 6 < 2 ? 1 : 2, runs: s === 'UserAssist' ? i % 30 : null, user: 'Sam', detail: null, tier: !calm && i < 2 ? 2 : 0, tierFrom: !calm && i < 2 ? 'Rated Medium because of the file: Packed or encrypted code' : null }; });
  const events = calm ? [] : [
    { source: 'Event4688', path: 'C:\\Users\\Sam\\Downloads\\sample-loader.exe', time: NOW - 2 * DAY, kind: 1, user: 'Sam', detail: 'Started by explorer.exe', tier: 4, tierFrom: FROM, findings: [] },
    { source: 'Defender', path: null, time: NOW - 3 * DAY, kind: 7, user: 'Sam', detail: 'Threat allowed by the user', tier: 2, tierFrom: null, findings: [['EVT_ALLOWED', 'Event 5007']] },
    ...Array.from({ length: 80 }, (_, i) => ({ source: i ? (i % 4 ? 'Event4688' : 'ServiceInstall') : 'LogCleared', path: i ? 'C:\\Program Files\\' + WORDS[i] + '\\' + WORDS[i] + '.exe' : null, time: NOW - i * 0.21 * DAY, kind: i ? (i % 4 ? 1 : 5) : 7, user: 'Sam', detail: i ? 'Started by explorer.exe' : 'The Security log was cleared', tier: i ? 0 : 1, tierFrom: null, findings: i ? [] : [['EVT_LOG_CLEARED', 'Security log, event 1102']] }))];
  const fact = (g, n, v, s, d, x) => ({ group: g, name: n, value: v, state: s, detail: d || null, tier: x && x.length ? 2 : 0, score: x && x.length ? 45 : 0, findings: x || [] });
  const facts = empty ? [] : [
    fact('Security', 'Secure Boot', 'On', 'good', 'Read from the firmware variable SecureBoot'),
    fact('Security', 'Driver test signing', calm ? 'Off' : 'On', calm ? 'good' : 'bad', 'Read from the running kernel\'s code integrity state', calm ? [] : [['SYS_TESTSIGN', 'Test signing is on for this boot']]),
    fact('Security', 'Memory integrity (HVCI)', 'Off', 'warn', 'Device Guard reports the service as not running'),
    fact('Security', 'Virtualization-based security', 'Running', 'good'), fact('Security', 'Kernel DMA Protection', 'Unknown', 'unknown', 'The firmware table could not be read: access denied'),
    fact('Security', 'Defender real-time protection', 'On', 'good'), fact('Security', 'Vulnerable driver blocklist', 'On', 'good'),
    fact('Firmware', 'TPM', '2.0, ready', 'good'), fact('Firmware', 'IOMMU (VT-d or AMD-Vi)', 'On', 'good', 'DMAR table present'), fact('Firmware', 'BIOS version', 'F21, 2026-03-02', 'info'),
    fact('Virtualization', 'CPU virtualization (VT-x or SVM)', 'On', 'good'), fact('Virtualization', 'Running in a virtual machine', 'No', 'info'),
    fact('Hardware', 'Processor', '16-core desktop processor', 'info'), fact('Hardware', 'Memory', '32 GB', 'info'), fact('Hardware', 'Mainboard', 'Contoso Z9', 'info'),
    fact('OS', 'Windows', 'Windows 11 Pro 24H2, build 26100', 'info'), fact('OS', 'Installed', '2025-04-02', 'info'), fact('OS', 'Last start', '2026-12-24 09:12', 'info'),
    fact('Tamper', 'Prefetch', 'On', 'good'), fact('Tamper', 'USN journal', 'Recreated 3 days ago', 'warn', 'Created later than the volume. Disk tools can cause this.')];
  const tables = empty ? [] : [
    { id: 'ports', tab: 'activity', title: 'Listening ports', note: 'Programs waiting for network connections when the scan ran.', columns: ['Port', 'Protocol', 'Program', 'Address'], rows: Array.from({ length: calm ? 4 : 310 }, (_, i) => [String(135 + i * 7), i % 3 ? 'TCP' : 'UDP', WORDS[i % WORDS.length] + '.exe', i % 2 ? '0.0.0.0' : '127.0.0.1']) },
    { id: 'adapters', tab: 'hardware', title: 'Network adapters', note: null, columns: ['Name', 'MAC', 'Traffic'], rows: [['Ethernet', '00-00-5E-00-53-01', '1.2 GB'], ['Wi-Fi', '00-00-5E-00-53-02', '0 B']] },
    { id: 'accounts', tab: 'system', title: 'Game accounts on this PC', note: 'Read from local files only.', columns: ['Service', 'Account', 'Last used'], rows: [['Sample Launcher', 'sam_plays', '2026-12-23']] }];
  const collectors = [
    { name: 'Files', status: 'ok', ms: 48211, errors: [] },
    { name: 'Artifacts', status: calm ? 'ok' : 'partial', ms: 9120, errors: calm ? [] : ['Amcache.hve: the file is locked and the copy failed: Access to the path is denied.', 'USN journal on E: not available: the volume is FAT32'] },
    { name: 'Events', status: calm ? 'ok' : 'failed', ms: 310, errors: calm ? [] : ['Security log: Attempted to perform an unauthorized operation.'] },
    { name: 'Browsers', status: 'ok', ms: 2204, errors: [] }, { name: 'System', status: 'ok', ms: 3050, errors: [] }, { name: 'Devices', status: 'ok', ms: 1504, errors: [] },
    { name: 'Network', status: 'ok', ms: 220, errors: [] }, { name: 'Games', status: calm ? 'skipped' : 'ok', ms: 90, errors: [] }];
  const p = {
    schema: 2,
    meta: { tool: 'PcCheck', version: '2.0.0', scanId: '7f3a91c2', computer: 'SAM-DESKTOP', user: 'Sam', game: 'None', os: 'Windows 11 Pro 24H2 (26100)', started: NOW - 71000, finished: NOW, admin: !hostile, tzOffsetMin: 120,
      verdict: calm ? { tier: 0, headline: 'Nothing notable found', reasons: ['No file, download or device scored above Clean.'], notChecked: [] }
        : { tier: 4, headline: 'Exact match with a known cheat, and a DMA board identity', reasons: ['sample-loader.exe has the hash of a known cheat and ran 7 times, most recently on 24 December.', 'A PCIe device uses the default identity of a published DMA firmware.', 'Driver test signing is on.'], notChecked: ['Windows event logs (Attempted to perform an unauthorized operation)'] } },
    counts: { files: tierCount(f.rows, x => x[2]), devices: tierCount(devices, x => x.tier), downloads: tierCount(downloads, x => x.tier) },
    rules: RULES, dirs: f.dirs, pubs: f.pubs, files: { cols: COLS, rows: f.rows }, devices, downloads, prefetch, registry, events, facts, tables, collectors
  };
  if (hostile) NASTY.forEach((s, i) => {
    p.devices.push({ name: s, id: s, bus: s, class: s, vendor: s, status: s, present: true, driver: s, lastSeen: NOW, tier: 0, score: 0, props: [[s, s]], findings: [[s, s]] });
    p.downloads.push({ browser: s, profile: s, user: s, target: s, url: s, referrer: s, tab: s, time: NOW, bytes: 1, state: s, chain: [s, s], tier: 0, score: 0, findings: [[s, s]] });
    p.prefetch.push({ name: s, path: s, runs: 1, times: [NOW], file: s, detail: s, tier: i % 5, tierFrom: s });
    p.registry.push({ source: s, location: s, raw: s, decoded: s, path: s, time: NOW, kind: 1, runs: 1, user: s, detail: s, tier: i % 5, tierFrom: s });
    p.events.push({ source: s, path: s, time: NOW, kind: 1, user: s, detail: s, tier: i % 5, tierFrom: i % 2 ? s : null, findings: [[s, s]] });
    p.facts.push({ group: i % 2 ? 'Security' : s, name: s, value: s, state: i % 3 ? 'bad' : s, detail: s, tier: i % 5, score: s, findings: [[s, s]] });
    p.tables.push({ id: s, tab: i % 2 ? 'system' : s, title: s, note: s, columns: [s, s], rows: [[s, s], [s]] });
    p.collectors.push({ name: s, status: i % 2 ? 'failed' : s, ms: 1, errors: [s] });
    p.meta.verdict.reasons.push(s); p.meta.verdict.notChecked.push(s); p.rules['X' + i] = { title: s, explain: s, weight: s, definitive: false, group: s };
  });
  if (hostile) Object.assign(p.meta, { computer: H, user: RTL, os: H, scanId: LONG }, { verdict: Object.assign(p.meta.verdict, { headline: H }) });
  return p;
}

// JSON.stringify writes lone surrogates as escapes, which is what a careful .NET writer must do as well.
function html(payload) {
  const t = fs.readFileSync(TEMPLATE, 'utf8').split('__PAYLOAD__');
  if (t.length !== 2) throw new Error('The template must contain the payload marker exactly once, found ' + (t.length - 1));
  return t[0] + zlib.gzipSync(JSON.stringify(payload), { level: 6 }).toString('base64') + t[1];
}

module.exports = { build, html, NASTY, COLS, NOW };
if (require.main === module) {
  const [kind, out] = process.argv.slice(2);
  if (!kind || !out) { console.error('usage: node make-payload.js <empty|tiny|typical|huge|hostile|incomplete|settings|legacy> <out.html>'); process.exit(2); }
  const s = html(build(kind)); fs.writeFileSync(out, s); console.log(out + ' ' + (s.length / 1048576).toFixed(1) + ' MB');
}
