// Browser test for the report. Needs playwright with chromium:
//   NODE_PATH=<dir>/node_modules node tests/report/report.test.js [group ...] [--shots dir]
// Groups: safety verdict lists csv nav print fail contrast layout huge shots. Default: all except shots.
// contrast:dark and contrast:light run one theme.
'use strict';
const fs = require('fs'), os = require('os'), path = require('path'), assert = require('assert');
const { chromium } = require('playwright');
const { build, html, NASTY } = require('./make-payload.js');

const argv = process.argv.slice(2), si = argv.indexOf('--shots'), shotDir = si >= 0 ? argv.splice(si, 2)[1] : null;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pccheck-report-')), pages = {}, TABS = ['overview', 'executables', 'downloads', 'prefetch', 'registry', 'events', 'devices', 'system', 'details'];
const file = kind => { if (!pages[kind]) { const payload = build(kind), p = path.join(tmp, kind + '.html'); fs.writeFileSync(p, html(payload)); pages[kind] = { p, payload }; } return pages[kind]; };
let browser, passed = 0;
const failed = [];
async function check(name, fn) { const t = Date.now(); try { const note = await fn(); passed++; console.log('  ok   ' + name + (note ? '  [' + note + ']' : '') + '  ' + (Date.now() - t) + ' ms'); } catch (e) { failed.push(name); console.log('  FAIL ' + name + '\n       ' + String(e.message || e).split('\n').slice(0, 12).join('\n       ')); } }

async function open(kind, o = {}) {
  const ctx = await browser.newContext(Object.assign({ viewport: { width: 1440, height: 900 }, colorScheme: 'dark', acceptDownloads: true }, o.ctx));
  const page = await ctx.newPage(); page.problems = []; page.requests = [];
  page.on('pageerror', e => page.problems.push('error: ' + e.message)); page.on('console', m => { if (m.type() === 'error' || m.type() === 'warning') page.problems.push(m.text()); });
  page.on('request', r => { if (!/^(file|data|blob):/.test(r.url())) page.requests.push(r.url()); });
  if (o.init) await page.addInitScript(o.init);
  await page.goto('file://' + (o.path || file(kind).p) + '#' + (o.tab || 'overview'));
  if (!o.path) await page.waitForFunction(() => document.documentElement.dataset.ready, null, { timeout: 40000 });
  return page;
}
const tab = async (page, id) => { await page.click('#t-' + id); await page.waitForSelector('#p-' + id + ':not([hidden])'); };
const frame = page => page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))));
// Rows as drawn: order, position, tier and set position.
const drawn = page => page.evaluate(() => { const p = document.querySelector('.panel:not([hidden])'), sc = p.querySelector('.scroll').getBoundingClientRect(); return { top: sc.top, bottom: sc.bottom, head: p.querySelector('.head').getBoundingClientRect().bottom, items: [...p.querySelectorAll('.list > *')].map(e => { const r = e.getBoundingClientRect(); return { top: r.top, bottom: r.bottom, group: e.classList.contains('ghead'), text: e.innerText.split('\n')[0], pos: +e.getAttribute('aria-posinset'), name: (e.querySelector('.c-name > :first-child') || {}).textContent }; }) }; });
function contiguous(d, where) {
  assert(d.items.length > 0, where + ': nothing drawn');
  const it = d.items.slice().sort((a, b) => a.top - b.top);
  for (let i = 1; i < it.length; i++) { const gap = it[i].top - it[i - 1].bottom; assert(gap > -1 && gap < 10, where + ': gap of ' + gap + ' px before "' + it[i].text + '"'); if (it[i].pos && it[i - 1].pos) assert.strictEqual(it[i].pos, it[i - 1].pos + 1, where + ': rows out of sequence'); }
  assert(it[it.length - 1].bottom >= d.bottom - 70, where + ': empty space at the bottom, ' + (d.bottom - it[it.length - 1].bottom)); assert(it[0].top <= d.head + 2 || it[0].group, where + ': empty space at the top');
}
function parseCsv(s) {
  const rows = []; let row = [], cur = '', q = false;
  for (let i = 0; i < s.length; i++) { const c = s[i]; if (q) { if (c === '"') { if (s[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; } else if (c === '"') q = true; else if (c === ',') { row.push(cur); cur = ''; } else if (c === '\n') { row.push(cur.replace(/\r$/, '')); rows.push(row); row = []; cur = ''; } else cur += c; }
  return rows;
}
async function csv(page) { const [d] = await Promise.all([page.waitForEvent('download'), page.click('.panel:not([hidden]) .bar1 .csv')]); return { name: d.suggestedFilename(), text: fs.readFileSync(await d.path(), 'utf8') }; }

const groups = {
  async safety() {
    const page = await open('hostile');
    await check('hostile text never becomes markup, in any tab, with rows open', async () => {
      for (const t of TABS) {
        await tab(page, t);
        const n = await page.evaluate(async () => {
          const p = document.querySelector('.panel:not([hidden])'), sc = p.querySelector('.scroll'); p.querySelectorAll('details').forEach(d => { d.open = true; }); let opened = 0;
          for (let y = 0; y < 60 && p.querySelector('.rowhead'); y++) { const b = p.querySelector('.rowhead[aria-expanded=false]'); if (b) { b.click(); opened++; await new Promise(r => setTimeout(r, 20)); const d = b.parentNode.querySelector('.detail'); sc.scrollTop += d ? d.offsetHeight : 0; } sc.scrollTop += 150; await new Promise(r => requestAnimationFrame(r)); }
          p.querySelectorAll('button').forEach(b => { if (/^Show all/.test(b.textContent)) b.click(); });
          return opened;
        });
        const bad = await page.evaluate(() => ({ el: document.querySelectorAll('#app img, #app a, #app iframe, #app script, #app object, #app form').length, pwned: window.__pwned, odd: /[\u202a-\u202e\u2066-\u2069\u200b\u0000]/.test(document.getElementById('app').textContent) }));
        assert.deepStrictEqual(bad, { el: 0, pwned: undefined, odd: false }, t); if (['executables', 'downloads'].includes(t)) assert(n > 10, t + ' opened only ' + n);
      }
    });
    await check('no script error, no CSP report, no network request', async () => { assert.deepStrictEqual(page.problems, []); assert.deepStrictEqual(page.requests, []); });
    await check('text direction codes are shown as visible codes', async () => { await tab(page, 'executables'); await page.fill('#p-executables input[type=search]', 'fdp'); await page.waitForTimeout(150); assert.match(await page.locator('#p-executables .c-name > :first-child').first().innerText(), /U\+202E/); });
    await check('CSP blocks a network fetch and an outside image', async () => {
      const r = await page.evaluate(async () => { let f = 'allowed'; try { await fetch('https://example.invalid/'); } catch (e) { f = 'blocked'; } const v = await new Promise(res => { document.addEventListener('securitypolicyviolation', e => res(e.violatedDirective)); const i = new Image(); i.src = 'https://example.invalid/x.png'; setTimeout(() => res('none'), 1500); }); return [f, v]; });
      assert.strictEqual(r[0], 'blocked'); assert.match(r[1], /img-src|connect-src/);
    });
    await check('template: one payload marker, ASCII only, no outside address, no innerHTML', async () => {
      const t = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'report', 'template.html'), 'utf8');
      assert.strictEqual(t.split('__PAYLOAD__').length, 2); assert(!/[^\x00-\x7f]/.test(t)); assert(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(/.test(t)); assert(!/<(link|iframe|img|a)\b/i.test(t));
      assert.deepStrictEqual([...new Set(t.match(/https?:\/\/[^\s'"<)]+/g))], ['http://www.w3.org/2000/svg']);
    });
    await page.context().close();
    for (const kind of ['empty', 'tiny', 'typical', 'incomplete', 'settings', 'legacy']) await check(kind + ' report: every tab opens without errors', async () => { const p = await open(kind); for (const t of TABS) { await tab(p, t); const len = (await p.innerText('#p-' + t)).length; assert(len > 40, t + ' looks empty'); } assert.deepStrictEqual(p.problems, []); await p.context().close(); });
  },

  // The result, the list under it, each row and the printout must tell the same story.
  async verdict() {
    const hero = page => page.evaluate(() => ({ lvl: document.querySelector('.hero .lvl').textContent, mark: document.querySelector('.emblem .tm').className })), printed = async page => { await page.evaluate(() => dispatchEvent(new Event('beforeprint'))); return page.evaluate(() => document.getElementById('print').textContent); };
    const top = page => page.$$eval('.topitem', a => a.map(x => [x.querySelector('.nm').textContent, x.querySelector('.kind').textContent, x.querySelector('.why').textContent]));
    const custom = async (name, change, kind) => { const p = build(kind || 'tiny'); change(p); const f = path.join(tmp, name + '.html'); fs.writeFileSync(f, html(p)); pages[name] = { p: f, payload: p }; return open(name); };
    await check('an incomplete scan with nothing found reads Incomplete, on the page and in print', async () => {
      const page = await open('incomplete'), h = await hero(page); assert.deepStrictEqual(h, { lvl: 'Result: Incomplete', mark: 'tm s-unknown' });
      const g = await page.innerText('.gaps'); assert(/cheats\.json is missing/.test(g), g); assert(!/Nothing scored/.test(await page.innerText('.top')));
      const p = await printed(page); assert(/Result: Incomplete\. /.test(p) && !/Result: Clean/.test(p), p.slice(0, 200)); assert(/cheats\.json is missing/.test(p)); await page.context().close();
    });
    await check('other tiers keep their name and add "incomplete"', async () => {
      const page = await open('typical'); assert.deepStrictEqual(await hero(page), { lvl: 'Result: Confirmed, incomplete', mark: 'tm t4' }); assert.match(await printed(page), /Result: Confirmed, incomplete\. /); await page.context().close();
      const b = await custom('low', p => { p.meta.verdict.tier = 1; p.meta.verdict.notChecked = ['connected hardware (turned off)']; }); assert.deepStrictEqual(await hero(b), { lvl: 'Result: Low, incomplete', mark: 'tm t1' }); await b.context().close();
      const c = await open('tiny'); assert.deepStrictEqual(await hero(c), { lvl: 'Result: Clean', mark: 'tm t0' }); await c.context().close();
    });
    await check('without notChecked the page works it out; without a verdict it is not Clean', async () => {
      for (const [n, ch, want] of [['old1', p => { delete p.meta.verdict.notChecked; }, 'Clean'], ['old2', p => { delete p.meta.verdict.notChecked; p.meta.admin = false; }, 'Incomplete'], ['old3', p => { delete p.meta.verdict.notChecked; p.collectors[4].status = 'failed'; }, 'Incomplete'], ['old4', p => { delete p.meta.verdict; }, 'Incomplete']]) { const page = await custom(n, ch); assert.strictEqual((await hero(page)).lvl, 'Result: ' + want, n); assert.deepStrictEqual(page.problems, []); await page.context().close(); }
    });
    for (const kind of ['settings', 'legacy']) await check('a setting and an event that count are listed and lead to their tab, ' + kind, async () => {
      const page = await open(kind), t = await top(page); assert.deepStrictEqual(t, [['Driver test signing: On', 'System setting, Medium', 'Test signing is on'], ['Threat allowed by the user', 'Event, Medium', 'Defender was told to allow a threat']]);
      assert.match(await page.innerText('.counts'), /1 event and 1 system setting/); const p = await printed(page); assert(/Medium: Driver test signing/.test(p) && /Medium: Threat allowed by the user/.test(p) && !/None\./.test(p), p.slice(0, 900)); await page.evaluate(() => dispatchEvent(new Event('afterprint')));
      await page.locator('.topitem', { hasText: 'Threat allowed' }).click(); assert.match(await page.locator('#p-events .row.open').innerText(), /chose to keep it/);
      await tab(page, 'overview'); await page.locator('.topitem', { hasText: 'Driver test signing' }).click(); await page.waitForSelector('#p-system:not([hidden])'); const f = await page.evaluate(() => { const e = document.activeElement, r = e.getBoundingClientRect(); return { cls: e.className, text: e.innerText, seen: r.top >= 0 && r.bottom <= innerHeight }; }); assert(f.cls === 'fact' && f.seen && /Driver test signing/.test(f.text) && /Medium, 45 points/.test(f.text), JSON.stringify(f));
      assert.match(await page.textContent('#t-system'), /1 at Medium or higher/); await page.context().close();
    });
    await check('a result with no listed item never says that nothing scored', async () => {
      const page = await custom('gone', p => { p.meta.verdict.tier = 3; }); const t = await page.innerText('.top'); assert(!/Nothing/.test(t) && /High/.test(t), t); assert(!/None\./.test(await printed(page))); await page.context().close();
      const b = await custom('raised', p => { p.facts[1].tier = 3; p.facts[1].score = 80; }); assert.strictEqual((await hero(b)).lvl, 'Result: High'); assert(!/Nothing notable/.test(await b.innerText('.hero h2'))); await b.context().close();
    });
    await check('rows with the tier of their file say so instead of "No rule matched"', async () => {
      const page = await open('typical'); for (const [t, why] of [['prefetch', /Rated Confirmed because of the file: Exact match/], ['registry', /Rated Medium because of the file: Packed/], ['events', /Rated Confirmed because of the file: Exact match/]]) { await tab(page, t); await page.locator('#p-' + t + ' .rowhead').first().click(); const d = await page.innerText('#p-' + t + ' .detail'); assert.match(d, why); assert(!/No rule/.test(d), t); assert.match((await csv(page)).text, why); }
      await tab(page, 'overview'); assert.strictEqual((await top(page)).filter(x => /^Event/.test(x[1])).length, 1, 'the row of a listed file must not be listed again'); await page.context().close();
      const b = await open('legacy', { tab: 'events' }); await b.locator('#p-events .rowhead').first().click(); assert(!/No rule/.test(await b.innerText('#p-events .detail'))); await b.context().close();
    });
    await check('a prefetch or registry row with a tier of its own shows its detail as the reason', async () => {
      const page = await custom('ownrow', p => { p.meta.verdict.tier = 2; Object.assign(p.prefetch[0], { tier: 2, tierFrom: null, detail: 'Finding: a reason of its own' }); Object.assign(p.registry[0], { tier: 1, tierFrom: null, detail: 'Finding: a weak reason' }); });
      const t = await top(page); assert.strictEqual(t.length, 1); assert.deepStrictEqual(t[0].slice(1), ['Prefetch entry, Medium', 'Finding: a reason of its own']); assert(/Medium: [^]*Finding: a reason of its own/.test(await printed(page))); await page.evaluate(() => dispatchEvent(new Event('afterprint')));
      await page.locator('.topitem').click(); const d = await page.locator('#p-prefetch .detail').innerText(); assert(/Why it is in this group\s+Finding: a reason of its own/.test(d) && !/gives no reason|No rule/.test(d) && d.split('a reason of its own').length === 2, d); await page.context().close();
    });
    await check('rules worth 0 points are notes: not the main finding, not counted, shown apart', async () => {
      const page = await custom('notes', p => { const c = p.files.cols, r = p.files.rows; r[0][c.indexOf('findings')] = [['FILE_DOWNLOADED', 'x.example'], ['FILE_PACKED', 'a'], ['FILE_HASH', 'b'], ['FILE_TRUSTED', 'c']]; r[0][c.indexOf('tier')] = 4; r[1][c.indexOf('findings')] = [['FILE_DOWNLOADED', 'x.example']]; r[2][c.indexOf('findings')] = []; });
      assert.deepStrictEqual((await top(page))[0][2], 'Exact match with a known cheat file and 1 more');
      await tab(page, 'executables'); const w = await page.$$eval('#p-executables .row .c-why', a => a.map(x => [...x.children].map(y => y.textContent))); assert.deepStrictEqual(w.slice(0, 3), [['Exact match with a known cheat file', 'and 1 more finding'], ['No findings', 'Note: Downloaded from the internet'], ['No findings']]);
      await page.locator('#p-executables .rowhead').nth(0).click(); let d = await page.locator('#p-executables .detail').innerText(); assert(d.indexOf('Exact match') < d.indexOf('Packed') && d.indexOf('Packed') < d.indexOf('Notes') && d.indexOf('Notes') < d.indexOf('Downloaded from the internet'), d); assert(!/\b0 points/.test(d.replace('worth 0 points', '')));
      await page.locator('#p-executables .rowhead').nth(0).click(); await page.locator('#p-executables .rowhead').nth(1).click(); d = await page.locator('#p-executables .detail').innerText(); assert(/No rule counts against/.test(d) && !/Why it is in this group/.test(d), d);
      assert.match((await csv(page)).text, /Note: Downloaded from the internet: x\.example/); await page.context().close();
    });
    await check('scoring is explained once, with the caps of the engine', async () => {
      const page = await open('typical', { tab: 'details' }), t = await page.innerText('#p-details'); assert.match(t, /at most 30 points/); assert(/tweak/.test(t) && !/\b35\b/.test(t));
      await tab(page, 'executables'); await page.locator('#p-executables .rowhead').first().click(); const d = page.locator('#p-executables .detail').first(); assert(!/starts at|Medium at/.test(await d.innerText())); await d.locator('button', { hasText: 'How scoring works' }).click(); await page.waitForSelector('#p-details:not([hidden])'); assert.match(await page.evaluate(() => document.activeElement.textContent), /How scoring works/); await page.context().close();
    });
  },

  async lists() {
    const page = await open('typical', { tab: 'executables' }), pl = file('typical').payload, C = {}; pl.files.cols.forEach((c, i) => { C[c] = i; }); const rows = pl.files.rows;
    const count = async () => (await page.innerText('#p-executables .count')).replace(/,/g, '');
    const pick = async (label, v) => { await page.locator('#p-executables .bar2 .pick', { hasText: label }).locator('select').selectOption(v); };
    await check('default order: tier from Confirmed to Clean, then A to Z', async () => { const d = await drawn(page); assert.deepStrictEqual(d.items.filter(x => !x.group).slice(0, 9).map(x => x.name), rows.slice(0, 9).map(r => r[C.name])); assert.deepStrictEqual(await page.$$eval('#p-executables .chip', c => c.map(x => x.textContent)), ['Confirmed1', 'High2', 'Medium6', 'Low15', 'Clean2,976']); });
    await check('filters agree with the payload', async () => {
      for (const [label, v, f] of [['Type', '.dll', r => r[C.ext] === '.dll'], ['Signature', 'signed', r => r[C.sig] === 1 || r[C.sig] === 2], ['Signature', 'unsigned', r => r[C.sig] === 3], ['Signature', 'bad', r => r[C.sig] === 4 || r[C.sig] === 5], ['File', 'no', r => !r[C.exists]], ['Last run', 'yes', r => r[C.lastRun] != null], ['Last run', 'no', r => r[C.lastRun] == null]]) { await pick(label, v); assert.strictEqual(await count(), rows.filter(f).length + ' of ' + rows.length, label + ' ' + v); await pick(label, ''); }
    });
    await check('search: name, folder, publisher, hash, full path, special characters', async () => {
      const s = async q => { await page.fill('#p-executables input[type=search]', q); await page.waitForTimeout(160); return count(); }, has = (r, q) => [r[C.name], pl.dirs[r[C.dir]], pl.pubs[r[C.pub]], r[C.company], r[C.product], r[C.description], r[C.original], r[C.sha256], r[C.zone]].some(x => x && x.toLowerCase().includes(q));
      for (const q of ['northwind', 'telemetry', 'temp']) assert.strictEqual(await s(q.toUpperCase()), rows.filter(r => has(r, q)).length + ' of ' + rows.length, q);
      assert.match(await s(rows[0][C.sha256]), /^1 of/); assert.match(await s('Downloads\\sample-loader.exe'), /^1 of/); assert.match(await s('[.*(+'), /^0 of/); assert.match(await page.innerText('#p-executables .empty'), /Nothing matches/);
      await page.click('#p-executables .empty button'); assert.strictEqual(await count(), String(rows.length));
    });
    await check('sorting stays inside tiers, unknown values go last, groups can be mixed', async () => {
      await page.click('#p-executables .colhead button[data-k=lastRun]'); let d = await drawn(page); assert.strictEqual(d.items[1].name, 'sample-loader.exe');
      const med = d.items.slice(d.items.findIndex(x => /Medium/.test(x.text) && x.group) + 1).slice(0, 6).map(x => x.name), want = rows.filter(r => r[C.tier] === 2).sort((a, b) => (b[C.lastRun] || -1) - (a[C.lastRun] || -1)).map(r => r[C.name]); assert.deepStrictEqual(med.slice(0, 3), want.slice(0, 3));
      await page.locator('#p-executables .sort select').selectOption('a:size:d'); await frame(page); d = await drawn(page); assert.deepStrictEqual(d.items.filter(x => !x.group).slice(0, 5).map(x => x.name), rows.slice().sort((a, b) => b[C.size] - a[C.size]).slice(0, 5).map(r => r[C.name]));
      await page.locator('#p-executables .sort select').selectOption('g:');
    });
    await check('rows open to different heights without gaps or overlaps', async () => {
      await page.evaluate(() => { const b = [...document.querySelectorAll('#p-executables .rowhead')]; for (let i = 0; i < 12; i += 2) b[i].click(); }); await frame(page);
      for (let y = 0; y < 5000; y += 430) { await page.evaluate(v => { document.querySelector('#p-executables .scroll').scrollTop = v; }, y); await frame(page); const d = await drawn(page); if (y) contiguous(d, 'y=' + y); }
      await page.evaluate(() => { document.querySelector('#p-executables .scroll').scrollTop = 0; }); await frame(page);
    });
    await check('details show findings with weights, evidence, last run, hash, signature and version', async () => {
      await page.waitForTimeout(50); const t = await page.locator('#p-executables .detail').first().innerText();
      for (const w of ['Exact match with a known cheat file', 'Definitive', '+30 points', 'Two different files do not share', 'Listed as: Sample Loader 1.4', 'Evidence', 'Defender', 'Prefetch', 'Run count', rows[0][C.sha256], 'Unsigned', 'Sample Vendor', 'Downloaded from']) assert(t.includes(w), 'missing: ' + w);
    });
    await check('unknown last run reads "No record", and the word Never is not used', async () => { const t = await page.innerText('#p-executables'); assert(/No record/.test(t)); assert(!/\bnever\b/i.test(t)); });
    await check('times use the offset of the PC, with UTC on hover', async () => { const e = page.locator('#p-executables .detail .kv time').first(), ms = rows[0][C.lastRun]; assert.strictEqual(await e.innerText(), new Date(ms + 120 * 60000).toISOString().slice(0, 19).replace('T', ' ')); assert.strictEqual(await e.getAttribute('title'), new Date(ms).toISOString().slice(0, 19).replace('T', ' ') + ' UTC'); });
    await check('group headers collapse and open', async () => { await page.locator('#p-executables .list .ghead').first().click(); await frame(page); assert(!(await drawn(page)).items.some(x => x.name === 'sample-loader.exe')); await page.locator('#p-executables .list .ghead').first().click(); await frame(page); assert((await drawn(page)).items.some(x => x.name === 'sample-loader.exe')); });
    await check('copy gives the raw path', async () => { await page.context().grantPermissions(['clipboard-read', 'clipboard-write']); await page.locator('#p-executables .detail button', { hasText: 'Copy path' }).first().click(); await page.waitForFunction(() => /Path copied/.test(document.getElementById('toast').textContent)); assert.strictEqual(await page.evaluate(() => navigator.clipboard.readText()), 'C:\\Users\\Sam\\Downloads\\sample-loader.exe'); });
    assert.deepStrictEqual(page.problems, []); await page.context().close();
  },

  async csv() {
    const page = await open('hostile', { tab: 'executables' }), risky = /^[\s\u0000-\u001f]*[=+\-@\uff1d\uff0b\uff0d\uff20]/;
    await check('CSV of hostile names has no cell a spreadsheet would run', async () => {
      for (const t of ['executables', 'downloads', 'prefetch', 'registry', 'events', 'devices']) {
        await tab(page, t); const c = await csv(page), rows = parseCsv(c.text.slice(1)), w = rows[0].length; assert.strictEqual(c.text[0], '\ufeff'); assert.match(c.name, /^PcCheck-[\w-]+\.csv$/);
        assert.strictEqual(rows.length - 1, +(await page.innerText('#p-' + t + ' .count')).replace(/,/g, ''), t + ' row count');
        for (const r of rows) { assert.strictEqual(r.length, w, t + ' column count'); for (const x of r) { assert(!risky.test(x) || /^-?\d+(\.\d+)?$/.test(x), t + ': ' + JSON.stringify(x.slice(0, 80))); for (const y of x.split(/[;\t\n]/).slice(1)) assert(!risky.test(y), t + ' split cell: ' + JSON.stringify(y.slice(0, 80))); } }
      }
      const all = NASTY.filter(s => /^[=+\-@]/.test(s)); assert(all.length >= 4);
    });
    await check('CSV follows the current filter', async () => { await tab(page, 'executables'); await page.locator('#p-executables .chip', { hasText: 'High' }).click(); const rows = parseCsv((await csv(page)).text.slice(1)); assert(rows.length > 1); assert(rows.slice(1).every(r => r[0] === 'High')); });
    await page.context().close();
  },

  async nav() {
    const page = await open('typical');
    await check('tabs: roles, arrow keys, hash and Back', async () => {
      assert.strictEqual(await page.locator('[role=tab]').count(), 9); await page.focus('#t-overview'); await page.keyboard.press('ArrowDown'); assert.strictEqual(new URL(page.url()).hash, '#executables');
      const s = await page.evaluate(() => ({ sel: document.activeElement.id, on: document.querySelectorAll('[role=tab][aria-selected=true]').length, stops: document.querySelectorAll('[role=tab][tabindex="0"]').length, panels: [...document.querySelectorAll('[role=tabpanel]')].filter(p => !p.hidden).length })); assert.deepStrictEqual(s, { sel: 't-executables', on: 1, stops: 1, panels: 1 });
      await page.keyboard.press('End'); assert.strictEqual(new URL(page.url()).hash, '#details'); await page.click('#t-system'); await page.click('#t-events'); await page.goBack(); await page.waitForSelector('#p-system:not([hidden])');
    });
    await check('list: arrow keys, Enter, End, Home keep focus in view', async () => {
      await tab(page, 'executables'); await page.locator('#p-executables .ghead').first().focus(); await page.keyboard.press('ArrowDown'); await page.keyboard.press('Enter'); assert.strictEqual(await page.evaluate(() => document.activeElement.getAttribute('aria-expanded')), 'true');
      const vis = () => page.evaluate(() => { const r = document.activeElement.getBoundingClientRect(), p = document.querySelector('#p-executables'), a = p.querySelector('.head').getBoundingClientRect(), b = p.getBoundingClientRect(); return { cls: document.activeElement.className, ok: r.top >= a.bottom - 1 && r.bottom <= b.bottom + 1, name: document.activeElement.textContent }; });
      for (const k of ['End', 'ArrowUp', 'PageUp', 'PageDown', 'PageDown', 'Home', 'PageDown', 'PageDown']) { await page.keyboard.press(k); await frame(page); const v = await vis(); assert(v.ok && /rowhead|ghead/.test(v.cls), k + ' ' + JSON.stringify(v)); }
      await page.keyboard.press('End'); const last = file('typical').payload.files.rows; assert((await vis()).name.includes(last[last.length - 1][0]));
    });
    await check('overview: an item opens its row, a count opens the filtered list', async () => {
      await tab(page, 'overview'); await page.locator('.topitem', { hasText: 'Ethernet Controller' }).click(); assert.match(await page.locator('#p-devices .row.open').innerText(), /Default identity of a published DMA firmware/);
      await tab(page, 'overview'); await page.locator('.matrix button', { hasText: '15' }).click(); assert.match(await page.innerText('#p-executables .count'), /^15 of/);
      await tab(page, 'overview'); await page.locator('.topitem', { hasText: 'kx82hq0v.exe' }).click(); assert.match(await page.locator('#p-executables .row.open', { hasText: 'kx82hq0v' }).innerText(), /Not on disk/);
    });
    await check('overview names every incomplete check', async () => { await tab(page, 'overview'); const t = await page.innerText('.gaps'); assert(/Prefetch and registry, partial/.test(t) && /Event logs, failed/.test(t) && /unauthorized operation/.test(t)); });
    await check('devices page says a full clone cannot be ruled out', async () => { await tab(page, 'devices'); assert.match(await page.innerText('#p-devices .before'), /cannot rule out a careful full clone/); });
    // Not by reloading: headless Chromium on a busy machine drops localStorage of file:// pages, even for a bare page.
    await check('theme button switches and is remembered', async () => {
      await page.click('.sidefoot .btn');
      assert.deepStrictEqual(await page.evaluate(() => [document.documentElement.dataset.theme, localStorage.getItem('pccheck-theme')]), ['light', 'light']);
      const p = await open('typical', { init: () => localStorage.setItem('pccheck-theme', 'light') });      // on a system set to dark
      assert.strictEqual(await p.evaluate(() => document.documentElement.dataset.theme), 'light'); await p.context().close();
    });
    await check('focus is visible', async () => { await page.focus('#t-devices'); await page.keyboard.press('ArrowUp'); assert.match(await page.evaluate(() => { const s = getComputedStyle(document.activeElement); return s.outlineStyle + ' ' + s.outlineWidth; }), /solid 2px/); });
    await page.context().close();
    await check('reduced motion stops the background, reduced transparency removes the blur', async () => {
      const p = await open('typical', { ctx: { reducedMotion: 'reduce' } }); assert.strictEqual(await p.evaluate(() => getComputedStyle(document.querySelector('.field i')).animationName), 'none');
      const c = await p.context().newCDPSession(p); await c.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-transparency', value: 'reduce' }] }); assert.strictEqual(await p.evaluate(() => getComputedStyle(document.querySelector('.hero'), '::before').backdropFilter), 'none'); await p.context().close();
    });
  },

  async print() {
    await check('print shows the verdict, gaps, flagged items and the current view on white', async () => {
      const page = await open('typical', { tab: 'executables' }); await page.emulateMedia({ media: 'print' }); await page.evaluate(() => dispatchEvent(new Event('beforeprint')));
      const t = await page.innerText('#print'); for (const w of ['PcCheck report', 'SAM-DESKTOP', 'Exact match with a known cheat', 'Incomplete parts', 'kx82hq0v.exe', 'first 1,000 of 3,000']) assert(t.includes(w), 'missing: ' + w); assert(!(await page.isVisible('#app')));
      const pdf = await page.pdf({ format: 'A4', printBackground: false }); assert(pdf.length > 20000); if (shotDir) { fs.writeFileSync(path.join(shotDir, 'print.pdf'), pdf); await page.evaluate(() => dispatchEvent(new Event('beforeprint'))); await page.setViewportSize({ width: 760, height: 1075 }); await page.screenshot({ path: path.join(shotDir, 'print.png') }); }
      await page.evaluate(() => dispatchEvent(new Event('afterprint'))); assert.strictEqual(await page.evaluate(() => document.getElementById('print').childNodes.length), 0); await page.context().close();
    });
  },

  async fail() {
    const tpl = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'report', 'template.html'), 'utf8'), zlib = require('zlib'), gz = o => zlib.gzipSync(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64');
    const says = async (name, body, re, init) => check(name, async () => { const p = path.join(tmp, 'f' + Math.random() + '.html'); fs.writeFileSync(p, body == null ? tpl : tpl.replace('__PAYLOAD__', () => body)); const page = await open(null, { path: p, init }); await page.waitForFunction(() => document.getElementById('bootTitle').textContent !== 'Opening report' || document.documentElement.dataset.ready); assert.match(await page.innerText('body'), re); assert.deepStrictEqual(page.problems, []); await page.context().close(); });
    const good = gz(build('tiny'));
    await says('old browser gets a clear message', good, /too old for the report/, () => { delete window.DecompressionStream; });
    await says('template without data', null, /empty report template/);
    await says('not base64', '@@@@', /damaged/); await says('cut short', good.slice(0, 4000), /damaged/); await says('not JSON', gz('{"a":'), /damaged/); await says('null', gz('null'), /damaged/); await says('other schema', gz({ schema: 9 }), /different format/);
    await says('almost empty payload still opens', gz({ schema: 2 }), /Unknown PC/);
    await says('line breaks in the base64 are fine', good.replace(/.{76}/g, '$&\r\n'), /SAM-DESKTOP/);
    await says('atob path, for browsers without Uint8Array.fromBase64', good, /SAM-DESKTOP/, () => { delete Uint8Array.fromBase64; });
  },

  // Compares each visible text run with the pixels really drawn behind it, at both ends of the background drift.
  async contrast(themes = ['dark', 'light']) {
    const probe = await browser.newPage();
    for (const theme of themes) for (const [w, hh] of [[1440, 900], [2560, 1080], [390, 844]]) await check('contrast of at least 4.5 on glass, ' + theme + ' ' + w + 'x' + hh, async () => {
      let worst = 99, where = '', n = 0, page; const low = [];
      for (const [kind, t] of [...TABS.map(t => ['typical', t]), ['incomplete', 'overview'], ['settings', 'system']]) for (const phase of [0, 90000]) {
        if (!page || page.kind !== kind) { if (page) await page.context().close(); page = await open(kind, { ctx: { viewport: { width: w, height: hh }, colorScheme: theme } }); page.kind = kind; }
        await page.evaluate(id => document.getElementById('t-' + id).click(), t);
        const runs = await page.evaluate(async ([ph, y]) => {
          const p = document.querySelector('.panel:not([hidden])'), sc = p.querySelector('.scroll'), first = p.querySelector('.rowhead[aria-expanded=false]'); if (first && ph) first.click(); sc.scrollTop = ph ? y : 0;
          document.getAnimations().forEach(a => { a.pause(); a.currentTime = ph; }); await new Promise(r => setTimeout(r, 150)); for (let k = 0; k < 3; k++) await new Promise(r => requestAnimationFrame(r));
          const out = [], tw = document.createTreeWalker(document.getElementById('app'), NodeFilter.SHOW_TEXT);
          while (tw.nextNode()) { const nd = tw.currentNode, el = nd.parentElement; if (!nd.data.trim() || el.closest('.sr, option')) continue; const g = document.createRange(); g.selectNodeContents(nd); let r = g.getClientRects()[0]; if (!r) continue; if (el.closest('.scroll')) { const b = sc.getBoundingClientRect(), top = Math.max(r.top, b.top + 3), bottom = Math.min(r.bottom, b.bottom - 3); if (bottom - top < 6) continue; r = new DOMRect(r.left, top, r.width, bottom - top); } if ( r.width < 3 || r.left < 0 || r.right > innerWidth || r.top < 0 || r.bottom > innerHeight) continue; const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2); if (!hit || !(el === hit || el.contains(hit) || hit.contains(el) && hit.closest('button, .chip, .pick, .row, li, p, div') )) continue; if (document.elementsFromPoint(r.left + 2, r.top + r.height / 2).some(x => (x.closest('.head') && !el.closest('.head')) || (x.closest('.tabs') && !el.closest('.tabs')))) continue; out.push({ x: r.left, y: r.top, w: r.width, h: r.height, c: getComputedStyle(el).color, t: nd.data.trim().slice(0, 40), k: el.className || el.tagName }); }
          const s = document.createElement('style'); s.id = 'hide'; s.textContent = '*,*::placeholder{color:transparent!important;text-shadow:none!important}'; document.head.append(s); return out;
        }, [phase, 260]);
        const png = (await page.screenshot({ animations: 'allow' })).toString('base64'); await page.evaluate(() => document.getElementById('hide').remove());
        const res = await probe.evaluate(async ([png, runs]) => {
          const i = new Image(); i.src = 'data:image/png;base64,' + png; await i.decode(); const c = document.createElement('canvas'); c.width = i.width; c.height = i.height; const g = c.getContext('2d', { willReadFrequently: true }); g.drawImage(i, 0, 0); const d = g.getImageData(0, 0, c.width, c.height).data;
          const lin = v => { v /= 255; return v <= .04045 ? v / 12.92 : Math.pow((v + .055) / 1.055, 2.4); }, lum = (r, g, b) => .2126 * lin(r) + .7152 * lin(g) + .0722 * lin(b);
          return runs.map(r => { let at = ''; const m = r.c.match(/[\d.]+/g).map(Number), L = lum(m[0], m[1], m[2]); let lo = 99; for (let y = Math.ceil(r.y + 2); y < r.y + r.h - 2; y += 3) for (let x = Math.ceil(r.x); x < r.x + r.w; x += 5) { const o = (y * c.width + x) * 4, B = lum(d[o], d[o + 1], d[o + 2]), k = (Math.max(L, B) + .05) / (Math.min(L, B) + .05); if (k < lo) { lo = k; at = x + ',' + y + ' rgb ' + d[o] + ' ' + d[o + 1] + ' ' + d[o + 2]; } } return [lo, at]; });
        }, [png, runs]);
        res.forEach(([k, at], i) => { n++; if (k < worst) { worst = k; where = t + ': "' + runs[i].t + '" (' + runs[i].k + ')'; } if (k < 4.5) low.push(k.toFixed(2) + ' ' + t + ' "' + runs[i].t + '" (' + runs[i].k + ') at ' + at + ' phase ' + phase); });
      }
      await page.context().close(); assert(n > 300, 'only ' + n + ' text runs'); assert.deepStrictEqual([...new Set(low)].slice(0, 10), []); return n + ' runs, lowest ' + worst.toFixed(2) + ' at ' + where;
    });
    await probe.close();
  },

  async layout() {
    for (const kind of ['typical', 'hostile']) for (const [w, hh] of [[380, 700], [844, 390], [768, 1024], [1100, 700], [1920, 1080], [3440, 1440]]) await check('no sideways overflow, ' + kind + ' ' + w + 'x' + hh, async () => {
      const page = await open(kind, { ctx: { viewport: { width: w, height: hh } } });
      for (const t of TABS) {
        await page.evaluate(id => document.getElementById('t-' + id).click(), t); await page.evaluate(() => { const b = document.querySelector('.panel:not([hidden]) .rowhead'); if (b) b.click(); }); await frame(page);
        const r = await page.evaluate(() => { const p = document.querySelector('.panel:not([hidden])'), sc = p.querySelector('.scroll'), b = p.getBoundingClientRect(), wide = [...p.querySelectorAll('*')].filter(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.right > b.right + 1 && !e.closest('.blur, .scrollx, .ell, .cell, .sr'); }).slice(0, 3).map(e => e.tagName + '.' + e.className); return { page: document.documentElement.scrollWidth <= innerWidth, sc: sc.scrollWidth <= sc.clientWidth + 1, wide, fill: Math.abs(b.right - innerWidth) < 24 && innerHeight - b.bottom < 24 }; });
        const want = { page: true, sc: true, wide: [], fill: true }; assert(JSON.stringify(r) === JSON.stringify(want), t + ': ' + JSON.stringify(r));
      }
      await page.context().close();
    });
  },

  async huge() {
    file('huge'); const n = file('huge').payload.files.rows.length, mb = (fs.statSync(file('huge').p).size / 1048576).toFixed(1); let page;
    await check('300,000 files load', async () => { const t = Date.now(); page = await open('huge', { tab: 'executables' }); const ms = Date.now() - t; assert(ms < 20000, ms + ' ms'); assert.strictEqual((await page.innerText('#p-executables .count')).replace(/,/g, ''), String(n)); return mb + ' MB file, ready in ' + ms + ' ms, heap ' + await page.evaluate(() => Math.round(performance.memory.usedJSHeapSize / 1048576)) + ' MB, ' + await page.evaluate(() => document.querySelectorAll('*').length) + ' elements'; });
    if (!page) return;
    await check('every part of the list can be reached: jumps, wheel, last row', async () => {
      for (const f of [0.0007, 0.13, 0.5, 0.77, 0.9999, 0.31]) { await page.evaluate(f => { const s = document.querySelector('#p-executables .scroll'); s.scrollTop = f * (s.scrollHeight - s.clientHeight); }, f); await page.waitForTimeout(400); await frame(page); contiguous(await drawn(page), 'jump ' + f); }
      const a = (await drawn(page)).items.find(x => x.pos).pos; await page.mouse.move(900, 600); for (let i = 0; i < 12; i++) { await page.mouse.wheel(0, 540); await page.waitForTimeout(30); } await page.waitForTimeout(400); const d = await drawn(page); contiguous(d, 'wheel'); const moved = d.items.find(x => x.pos).pos - a; assert(Math.abs(moved - 120) <= 2, 'the wheel moved ' + moved + ' rows instead of 120');
      await page.evaluate(() => { const s = document.querySelector('#p-executables .scroll'); s.scrollTop = s.scrollHeight; }); await page.waitForTimeout(400); await frame(page); const rows = file('huge').payload.files.rows, end = await drawn(page); assert.strictEqual(end.items[end.items.length - 1].name, rows[n - 1][0]);
      await page.evaluate(() => { document.querySelector('#p-executables .scroll').scrollTop = 0; }); await page.waitForTimeout(260); assert((await drawn(page)).items.some(x => x.name === 'sample-loader.exe'));
    });
    await check('scrolling: script time per frame, and frame time with software drawing', async () => {
      const r = await page.evaluate(async () => { const s = document.querySelector('#p-executables .scroll'), run = async step => { const ft = [], sc = []; let last = performance.now(); for (let i = 0; i < 90; i++) { const t0 = performance.now(); s.scrollTop += step; s.dispatchEvent(new Event('scroll')); s.offsetHeight; sc.push(performance.now() - t0); await new Promise(r => requestAnimationFrame(r)); const now = performance.now(); ft.push(now - last); last = now; } const q = (a, p) => a.slice().sort((x, y) => x - y)[Math.floor(a.length * p)].toFixed(1); return q(sc, .5) + '/' + q(sc, .95) + ' ms script, ' + q(ft, .5) + '/' + q(ft, .95) + ' ms frame'; }; const a = await run(300), lite = document.documentElement.classList.contains('lite'); document.documentElement.classList.add('lite'); const b = await run(300), c = await run(6000); document.documentElement.classList.toggle('lite', lite); return { a, lite, b, c }; });
      assert(parseFloat(r.b.split('/')[1]) < 16, 'script p95 over one frame: ' + r.b); return 'p50/p95 glass: ' + r.a + (r.lite ? ' (switched to solid panels)' : '') + '; solid: ' + r.b + '; flinging: ' + r.c;
    });
    await check('search, sort and filter on 300,000 files', async () => {
      const time = (f, a) => page.evaluate(([f, a]) => { const t = performance.now(), p = document.querySelector('#p-executables'); if (f === 'q') { const i = p.querySelector('input[type=search]'); i.value = a; i.dispatchEvent(new Event('input')); return new Promise(r => { const c = p.querySelector('.count'); new MutationObserver((_, o) => { o.disconnect(); r(Math.round(performance.now() - t)); }).observe(c, { childList: true }); }); } const s = p.querySelector('.sort select'); s.value = a; s.dispatchEvent(new Event('change')); return Math.round(performance.now() - t); }, [f, a]);
      const o = { search: await time('q', 'overlay_index'), clear: await time('q', ''), 'sort by size': await time('s', 'g:size:d'), 'mixed by name': await time('s', 'a:'), default: await time('s', 'g:') }; for (const k in o) assert(o[k] < 3000, k + ' ' + o[k]); return JSON.stringify(o);
    });
    await check('CSV export of 300,000 rows', async () => { const c = await csv(page); assert.strictEqual(c.text.split('\r\n').length - 2, n); return (c.text.length / 1048576).toFixed(0) + ' MB'; });
    assert.deepStrictEqual(page.problems, []); await page.context().close();
  },

  async shots() {
    if (!shotDir) throw new Error('shots needs --shots <dir>');
    for (const theme of ['dark', 'light']) for (const [w, hh] of [[1440, 900], [2560, 1080], [390, 844]]) await check('screenshots ' + theme + ' ' + w + 'x' + hh, async () => {
      const phone = w < 500, page = await open('typical', { ctx: { viewport: { width: w, height: hh }, colorScheme: theme, deviceScaleFactor: phone ? 2 : 1, isMobile: phone, hasTouch: phone } });
      for (const t of TABS) { await page.evaluate(id => document.getElementById('t-' + id).click(), t); await page.evaluate(() => document.activeElement.blur()); if (t === 'executables') { await page.waitForTimeout(250); await page.screenshot({ path: path.join(shotDir, `${t}-list-${theme}-${w}x${hh}.png`) }); } if (t === 'executables' || t === 'devices') await page.evaluate(() => document.querySelector('.panel:not([hidden]) .rowhead').click()); await page.waitForTimeout(250); await page.screenshot({ path: path.join(shotDir, `${t}-${theme}-${w}x${hh}.png`) }); }
      await page.context().close();
    });
  }
};

(async () => {
  browser = await chromium.launch({ args: ['--enable-precise-memory-info'] });
  for (const g of argv.length ? argv : Object.keys(groups).filter(x => x !== 'shots')) { console.log(g); const [name, arg] = g.split(':'); if (!groups[name]) { failed.push(g); console.log('  FAIL unknown group'); continue; } try { await groups[name](arg ? [arg] : undefined); } catch (e) { failed.push(g); console.log('  FAIL ' + g + ' stopped: ' + e.message); } }
  await browser.close(); fs.rmSync(tmp, { recursive: true, force: true });
  console.log('\n' + passed + ' passed, ' + failed.length + ' failed'); process.exit(failed.length ? 1 : 0);
})();
