// Cross-checks the Overview, Detections and Timeline views, and full-text search through the index,
// on an unpacked package from file:// in each browser (browsers.mjs). A bare word's count is checked
// against a scan of every field that @duckdb/node-api runs on the package's own Parquet.
// Usage: npm run views -- <unpacked package dir>
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { DuckDBInstance } from '@duckdb/node-api';
import { forEachBrowser } from './browsers.mjs';

const directory = process.argv[2];
if (!directory) {
  console.error('usage: npm run views -- <unpacked package directory>');
  process.exit(2);
}
const url = pathToFileURL(path.resolve(directory, 'index.html')).href;
const WORD = 'powershell';

function readManifest() {
  const text = fs.readFileSync(path.join(directory, 'data/manifest.js'), 'utf8');
  return JSON.parse(text.slice(text.indexOf('(') + 1, text.lastIndexOf(')')));
}

const manifest = readManifest();
// A wildcard between letters of the text field most events have: the general matcher, on nearly every event.
const busiest = manifest.columns.filter((column) => column.type === 'VARCHAR').sort((a, b) => b.count - a.count)[0];
const SLOW = `"${busiest.name.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}":*a*e*i*`;

function reassemble(name) {
  const file = manifest.files.find((entry) => entry.name === name);
  if (!file) throw new Error(`the package lists no ${name}`);
  return Buffer.concat(file.chunks.map((chunk) => {
    const match = /,"([A-Za-z0-9+/=]*)"\);\s*$/.exec(fs.readFileSync(path.join(directory, chunk), 'utf8'));
    if (!match) throw new Error(`${chunk} is not a chunk script`);
    return Buffer.from(match[1], 'base64');
  }));
}

/** Writes the package's events.parquet to a temp directory and runs `fn(connection, file)` on it in node DuckDB. */
async function withEvents(fn, extra = []) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zl-views-'));
  const file = path.join(dir, 'events.parquet');
  fs.writeFileSync(file, reassemble('events.parquet'));
  for (const name of extra) fs.writeFileSync(path.join(dir, name), reassemble(name));
  const instance = await DuckDBInstance.create(':memory:');
  const conn = await instance.connect();
  try {
    return await fn(conn, file, dir);
  } finally {
    conn.closeSync();
    instance.closeSync();
    fs.rmSync(path.dirname(file), { recursive: true, force: true });
  }
}

/** How many events a scan of every field finds: the ground truth the index must agree with. */
function scanCount(word) {
  return withEvents(async (conn, file) => {
    const columns = manifest.columns.map((c) => `"${c.name.replaceAll('"', '""')}"`).join(', ');
    const sql = `SELECT count(*)::DOUBLE AS n FROM read_parquet('${file.replaceAll("'", "''")}') ` +
      `WHERE concat_ws(chr(31), ${columns}) ILIKE '%${word.replaceAll("'", "''")}%'`;
    return Number((await conn.runAndReadAll(sql)).getRowObjectsJS()[0].n);
  });
}

/** Hit events whose rule carries a tactic, and a technique: what the ATT&CK matrix must be able to show. */
function taggedHits() {
  return withEvents(async (conn, _file, dir) => {
    const read = (name) => `read_parquet('${path.join(dir, name).replaceAll("'", "''")}')`;
    const row = (await conn.runAndReadAll(
      `SELECT count(*) FILTER (WHERE len(r.tactics) > 0)::DOUBLE AS tactics, count(*) FILTER (WHERE len(r.techniques) > 0)::DOUBLE AS techniques ` +
      `FROM ${read('hits.parquet')} h JOIN ${read('rules.parquet')} r ON r.rule_idx = h.rule_idx`,
    )).getRowObjectsJS()[0];
    return { tactics: Number(row.tactics), techniques: Number(row.techniques) };
  }, ['hits.parquet', 'rules.parquet']);
}

/** Process starts in the package, counted on its own Parquet: what the tree must count with no filter. */
async function processStarts() {
  const names = new Map(manifest.columns.map((c) => [c.key, c.name]));
  const channel = names.get('channel');
  const eventid = names.get('eventid');
  if (!channel || !eventid) return 0;
  const c = `lower(CAST("${channel.replaceAll('"', '""')}" AS VARCHAR))`;
  const e = `CAST("${eventid.replaceAll('"', '""')}" AS VARCHAR)`;
  return withEvents(async (conn, file) => Number((await conn.runAndReadAll(
    `SELECT count(*)::DOUBLE AS n FROM read_parquet('${file.replaceAll("'", "''")}') WHERE ` +
    `(${c} IN ('microsoft-windows-sysmon/operational', 'linux-sysmon/operational') AND ${e} = '1') OR (${c} = 'security' AND ${e} = '4688')`,
  )).getRowObjectsJS()[0].n));
}

function check(condition, message) {
  if (!condition) throw new Error(message);
}

// The page's CSP forbids the eval that waitForFunction needs, so state is polled from outside.
async function poll(page, read, what, timeout = 120_000) {
  const started = Date.now();
  for (;;) {
    const value = await read();
    if (value !== null && value !== undefined && value !== false) return value;
    if (Date.now() - started > timeout) throw new Error(`timed out waiting for ${what}`);
    await page.waitForTimeout(100);
  }
}

async function results(page, state) {
  const out = page.locator('#result-count');
  const next = await poll(page, async () => {
    const [build, busy, count, detected] = await Promise.all(
      ['data-build', 'data-busy', 'data-count', 'data-detected'].map((name) => out.getAttribute(name)),
    );
    if (busy !== 'false' || Number(build) <= state.build) return null;
    return { build: Number(build), count: Number(count), detected: Number(detected) };
  }, 'the results');
  state.build = next.build;
  return next;
}

// The result list's build counter belongs to the Explore component, so it restarts every time Explore opens.
const reopened = (page, state) => {
  state.build = 0;
  return results(page, state);
};

async function search(page, state, text) {
  const input = page.locator('#search-input');
  await input.fill(text);
  await input.press('Enter');
  return results(page, state);
}

const nav = (page, name) => page.locator('nav[aria-label="Views"] button', { hasText: name }).click();
const number = async (locator, attribute) => {
  const value = await locator.getAttribute(attribute);
  return value === null || value === '' ? null : Number(value);
};

// Expands rules until two list alerts (or every rule is tried), then opens an alert in each within one
// task, so neither request has run when the other is made: each evidence list must hold the events
// its alert counted, or say how many it cut off.
async function correlationAlerts(page, state, steps) {
  await nav(page, 'Detections');
  await poll(page, () => number(page.locator('#detections-summary'), 'data-rules'), 'the detections');
  const rows = page.locator('button[data-key]');
  const total = await rows.count();
  const listing = [];
  for (let i = 0; i < total && listing.length < 2; i++) {
    const row = rows.nth(i);
    const item = row.locator('xpath=..');
    await row.click();
    const section = item.locator('section[aria-label="Correlation alerts"]');
    if ((await section.count()) === 0) {
      await row.click();
      continue;
    }
    await poll(page, async () => (await section.locator('p.note', { hasText: 'Reading the alerts' }).count()) === 0, 'the alerts');
    if ((await section.locator('button.alert').count()) > 0) listing.push(item);
    else await row.click();
  }
  check(listing.length > 0, `the package counts ${manifest.totals.alerts} alerts but no rule in Detections lists one`);
  const opened = [];
  for (const item of listing) {
    const alert = item.locator('button.alert').first();
    opened.push({ item, claimed: Number((await alert.locator('.n').textContent()).replace(/\D/g, '')) });
  }
  await page.locator('button[data-key][aria-expanded="true"]').first().evaluate(() => {
    for (const section of document.querySelectorAll('section[aria-label="Correlation alerts"]')) section.querySelector('button.alert')?.click();
  });
  await poll(page, async () => (await page.locator('p.note', { hasText: 'Reading the evidence' }).count()) === 0, 'the evidence', 15_000);
  for (const { item, claimed } of opened) {
    const items = item.locator('ol.evidence li');
    const cut = item.locator('p.note', { hasText: /^First [\d,. ]+ of / });
    if (claimed > 500) {
      check((await cut.count()) === 1, `the alert counts ${claimed} events and its evidence does not say it was cut off`);
    } else {
      check((await items.count()) === claimed, `the alert counts ${claimed} events; its evidence lists ${await items.count()}`);
    }
  }
  steps.push(`correlation alerts of ${opened.length} rules open at once, with ${opened.map((o) => o.claimed).join(' and ')} events of evidence`);
}

async function phase4(page, state, steps, expectedStarts) {
  const route = (hash) => page.goto(`${url}#/${hash}`);
  const clickAndCount = async (target, what) => {
    const expected = Number(await target.getAttribute('data-events'));
    await target.click();
    const listed = await reopened(page, state);
    check(listed.count === expected, `${what} counts ${expected}; Explore lists ${listed.count}`);
  };

  // ATT&CK: a technique, a tactic and an hour each list exactly their events. Each target is picked only
  // once its own panel has answered, and a check may skip only when the package holds nothing for it.
  const checks = [
    {
      what: 'a technique', expected: tagged.techniques,
      wait: async () => (await page.locator('#attack-matrix button[data-technique]').count()) > 0 || null,
      pick: '#attack-matrix button[data-technique]:not([data-events="0"]):not([data-events=""])',
    },
    {
      what: 'a tactic', expected: tagged.tactics,
      wait: async () => {
        const counts = await page.locator('#attack-matrix button[data-tactic]').evaluateAll((all) => all.map((b) => b.getAttribute('data-events')));
        return counts.length > 0 && counts.every((c) => c !== null && c !== '') || null;
      },
      pick: '#attack-matrix button[data-tactic]:not([data-events="0"]):not([data-events=""])',
    },
    {
      what: 'an hour of the heatmap', expected: manifest.totals.hits,
      wait: async () => (await page.locator('table.heatmap button[data-day]').count()) > 0 || null,
      pick: 'table.heatmap button[data-day]:not([disabled]):not([data-events=""])',
    },
  ];
  for (const { what, expected, wait, pick } of checks) {
    await route('attack');
    await poll(page, () => number(page.locator('#attack-matrix'), 'data-techniques'), 'the ATT&CK matrix');
    // An empty package part never renders the panel, so the wait is only for a package that has something to show.
    if (expected > 0) await poll(page, wait, `the panel for ${what}`);
    const target = page.locator(pick).first();
    if ((await target.count()) === 0) {
      check(expected === 0, `ATT&CK shows nothing to check for ${what}, but the package holds ${expected} matching detections`);
      steps.push(`ATT&CK: nothing to check for ${what}`);
      continue;
    }
    await clickAndCount(target, what);
  }
  steps.push('ATT&CK checks ran: each technique, tactic and hour listed exactly its events, or the package held none');

  // Entities: the first host and the first user list exactly their events.
  for (const label of ['Hosts', 'Users']) {
    await route('entities');
    await page.getByRole('button', { name: label, exact: true }).click();
    const table = page.locator('#entities-table');
    if ((await table.count()) === 0) {
      steps.push(`entities: this package has no field for ${label.toLowerCase()}`);
      continue;
    }
    const rows = await poll(page, () => number(table, 'data-rows'), `the ${label.toLowerCase()}`);
    if (!rows) {
      steps.push(`entities: the ${label.toLowerCase()} table is empty`);
      continue;
    }
    await clickAndCount(page.locator('#entities-table button.value').first(), `the first of the ${label.toLowerCase()}`);
  }
  steps.push('entities list exactly their events');

  // Entities' own column filters: a count floor keeps exactly the values at or above it, and the order turns.
  await route('entities');
  await page.getByRole('button', { name: 'Hosts', exact: true }).click();
  const hostTable = page.locator('#entities-table');
  if ((await hostTable.count()) > 0 && ((await poll(page, () => number(hostTable, 'data-rows'), 'the hosts')) ?? 0) > 1) {
    const counts = () => page.locator('#entities-table button.value').evaluateAll((buttons) => buttons.map((b) => Number(b.getAttribute('data-events'))));
    const all = await counts();
    const floor = all[1];
    const eventsCell = page.getByLabel('Filter Events', { exact: true });
    await eventsCell.fill(`>=${floor}`);
    await eventsCell.press('Enter');
    const kept = all.filter((count) => count >= floor).length;
    await poll(page, async () => (await number(hostTable, 'data-rows')) === kept, `the ${kept} hosts with at least ${floor} events`);
    check((await counts()).every((count) => count >= floor), 'the Events filter kept hosts with fewer events');
    await page.locator('#entities-table th button.sort', { hasText: 'Events' }).click();
    await poll(page, async () => {
      const shown = await counts();
      return shown.length === kept && shown.every((count, i) => i === 0 || shown[i - 1] <= count);
    }, 'the hosts in ascending order of events');
    await eventsCell.fill('');
    await eventsCell.press('Enter');
    steps.push('entities filter and sort by their own columns');
  }

  // Stacking: the rarest combination of each preset, and of a stack with its missing values, lists exactly its events.
  await route('stacking');
  const stackTable = page.locator('#stacking-table');
  const presets = page.locator('[aria-label="Stack"] button');
  const presetCount = await presets.count();
  for (let i = 0; i < Math.min(presetCount, 3); i++) {
    if (i > 0) {
      await route('stacking');
      await presets.nth(i).click();
    }
    const name = await presets.nth(i).textContent();
    const rows = await poll(page, async () => (await presets.nth(i).getAttribute('aria-pressed')) === 'true' && number(stackTable, 'data-rows'), `the ${name} stack`);
    if (!rows) {
      steps.push(`stacking: no event has ${name}`);
      continue;
    }
    await clickAndCount(page.locator('#stacking-table button.value').first(), `the rarest ${name}`);
  }
  if (presetCount > 0) {
    await route('stacking');
    await page.getByRole('button', { name: 'Include missing values' }).click();
    await poll(page, () => number(stackTable, 'data-rows'), 'the stack with missing values');
    const missing = page.locator('#stacking-table td.missing button.value').first();
    if ((await missing.count()) > 0) await clickAndCount(missing, 'the events without the stacked field');
    await route('stacking');
    await page.getByRole('button', { name: 'Include missing values' }).click();
  }
  steps.push(presetCount > 0 ? 'stacking: the rarest rows list exactly their events' : 'stacking: no preset fits this package');

  // A route changes on a hash change, after goto returns: a table looked for before the view is drawn is not there yet.
  // The tables then fill in one after the other, each pushing those below it down, so a row is clicked only once
  // every table has answered: a click aimed before the sessions fill in lands on whatever moved under it.
  const logons = async (hash) => {
    await route(hash);
    await page.locator('main.logons').waitFor();
    await poll(page, async () => {
      for (const table of await page.locator('main.logons table').all()) {
        if ((await table.getAttribute('data-rows')) === '') return null;
      }
      return true;
    }, 'every logons table');
  };

  // Logons: the first row of each table lists exactly its events, successes and failures together.
  for (const [id, what] of [
    ['lateral-table', 'lateral movement'], ['logons-table', 'logons'], ['explicit-table', 'explicit credentials'], ['rdp-table', 'Remote Desktop events'],
  ]) {
    await logons('logons');
    const table = page.locator(`#${id}`);
    if ((await table.count()) === 0) {
      steps.push(`logons: this package has no ${what}`);
      continue;
    }
    const rows = await poll(page, () => number(table, 'data-rows'), what);
    if (!rows) {
      steps.push(`logons: no ${what}`);
      continue;
    }
    await clickAndCount(page.locator(`#${id} button.value`).first(), `the first row of ${what}`);
    steps.push(`logons: the first row of ${what} lists exactly its events`);
  }

  // Lateral movement: a link of the graph lists exactly its events, as its row in the table does.
  await logons('logons');
  const lateralTable = page.locator('#lateral-table');
  if ((await lateralTable.count()) > 0 && await poll(page, () => number(lateralTable, 'data-rows'), 'the lateral movement links')) {
    const links = page.locator('#lateral-graph g.link');
    check((await links.count()) > 0, 'the lateral movement table has links but the graph draws none');
    await clickAndCount(links.last(), 'the last link of the graph');
    steps.push('logons: a link of the lateral movement graph lists exactly its events');
  } else {
    steps.push('logons: no lateral movement');
  }

  // Sessions: a session's activity opens with its logon id and its time range, holds at least the logon itself,
  // and replaces the search that found the session: that search would cut the activity down to the logons.
  await logons(`logons?q=${encodeURIComponent('EventID:4624')}&d=1`);
  const sessionTable = page.locator('#sessions-table');
  if ((await sessionTable.count()) > 0 && await poll(page, () => number(sessionTable, 'data-rows'), 'the sessions')) {
    const logonId = await sessionTable.locator('tbody tr').first().locator('td').nth(4).textContent();
    await sessionTable.locator('button.value').first().click();
    const listed = await reopened(page, state);
    const hash = decodeURIComponent(new URL(page.url()).hash);
    check(hash.includes(logonId) && hash.includes('t='), `a session's activity opened as ${hash}`);
    check(!hash.includes('EventID:4624') && !hash.includes('d=1'), `a session's activity kept the search that found it: ${hash}`);
    check(listed.count >= 1, 'a session\'s activity lists not even its logon');
    steps.push('logons: a session opens its activity');
    await route('explore?q=');
  }

  // Privileged sessions: the activity of a session given special privileges holds the 4672 that gave them,
  // written just before the logon.
  await logons('logons');
  if ((await sessionTable.count()) > 0 && await poll(page, () => number(sessionTable, 'data-rows'), 'the sessions')) {
    const headers = await sessionTable.locator('thead th').allTextContents();
    const column = headers.findIndex((text) => text.includes('Special privileges'));
    check(column >= 0, `the sessions have no special privileges column: ${headers.join(' | ')}`);
    const row = await sessionTable.locator('tbody tr').evaluateAll((rows, at) => rows.findIndex((r) => (r.children[at]?.textContent ?? '').trim() !== ''), column);
    if (row < 0) {
      steps.push('logons: no session was given special privileges');
    } else {
      await sessionTable.locator('tbody tr').nth(row).locator('button.value').click();
      await reopened(page, state);
      const q = await page.locator('#search-input').inputValue();
      const granted = await search(page, state, `${q} EventID:4672`);
      check(granted.count >= 1, `a privileged session's activity holds no 4672: ${q}`);
      steps.push('logons: a privileged session\'s activity holds its special privileges');
    }
    await route('explore?q=');
  }

  // Process activity: a Sysmon event's process lists exactly the events each of its counts counts.
  await route(`explore?q=${encodeURIComponent('Channel:"Microsoft-Windows-Sysmon/Operational" EventID:3 ProcessGuid:*')}`);
  const withActivity = await reopened(page, state);
  if (withActivity.count > 0) {
    await page.locator('#result-grid').focus();
    await page.keyboard.press('Enter');
    const drawer = page.getByRole('complementary', { name: 'Event details' });
    const counted = drawer.locator('.activity button:not([disabled])').first();
    await counted.waitFor();
    await clickAndCount(counted, 'a process\'s activity');
    await page.keyboard.press('Escape');
    steps.push('process activity lists exactly its events');
  } else {
    steps.push('process activity: no Sysmon network event with a ProcessGuid');
  }

  // Processes: the tree counts every process start, and a start opens as its event.
  await route('processes');
  const tree = page.locator('#process-tree');
  if ((await tree.count()) > 0) {
    const starts = await poll(page, async () => {
      const value = await tree.getAttribute('data-starts');
      return value === null || value === '' ? null : Number(value);
    }, 'the process tree');
    check(starts === expectedStarts, `the tree counts ${starts} process starts; the package holds ${expectedStarts}`);
    if (starts > 0) {
      await page.locator('[role="treeitem"]').first().click();
      // Until the event itself has been read, the heading says "Event", or still names the event of a
      // drawer that was sliding away: the busy mark around it tells, so both are read at once.
      const title = await poll(page, () => page.evaluate(() => {
        const heading = document.querySelector('aside[aria-label="Event details"] h2');
        return heading?.closest('[aria-busy="false"]') ? heading.textContent.trim() : null;
      }), 'the event to open');
      check(/^(Microsoft-Windows-Sysmon\/Operational|Linux-Sysmon\/Operational) 1$|^Security 4688$/i.test(title), `a process start opens as "${title}"`);
      await page.keyboard.press('Escape');
    }
  }
  steps.push('the process tree counts every process start');

  // SQL: it counts the events, and refuses to drop them.
  await route('sql');
  const editor = page.locator('#sql-editor');
  const runSql = async (text) => {
    await editor.fill(text);
    await page.getByRole('button', { name: 'Run', exact: true }).click();
  };
  const firstCell = async () => {
    await poll(page, () => number(page.locator('#sql-result'), 'data-rows'), 'the SQL result');
    return Number(await page.locator('#sql-result [role="cell"]').first().textContent());
  };
  await runSql('SELECT count(*) AS n FROM events');
  check((await firstCell()) === manifest.totals.events, 'the SQL console does not count the package\'s events');
  await runSql('DROP TABLE events');
  await page.locator('p[role="alert"]', { hasText: 'The query did not run' }).waitFor();
  await runSql('SELECT count(*) AS n FROM events');
  check((await firstCell()) === manifest.totals.events, 'the events changed after the console refused a DROP');
  steps.push('the SQL console counts the events and refuses to change them');

  // The result columns filter and sort in the engine, over every row of the query, not the 10,000 shown.
  await runSql('SELECT range AS n FROM range(20000)');
  await firstCell();
  const nCell = page.getByLabel('Filter n', { exact: true });
  await nCell.fill('>=15000');
  await nCell.press('Enter');
  await poll(page, async () => (await number(page.locator('#sql-result'), 'data-rows')) === 5000, '5,000 filtered rows');
  const firstN = () => page.locator('#sql-result [role="cell"]').first().textContent();
  await page.getByRole('button', { name: 'Sort by n' }).click();
  await poll(page, async () => (await firstN()) === '15000', 'the smallest n first');
  await page.getByRole('button', { name: 'Sort by n' }).click();
  await poll(page, async () => (await firstN()) === '19999', 'the largest n first');
  check((await number(page.locator('#sql-result'), 'data-rows')) === 5000, 'sorting changed how many rows the filter keeps');
  steps.push('the SQL results filter and sort in the engine');

  // A result with _zl_uid opens its events: one in the event view, all of them in Explore.
  await runSql('SELECT _zl_uid, "EventID" FROM events ORDER BY _zl_uid LIMIT 7');
  await firstCell();
  const firstUid = await page.locator('#sql-result [role="cell"] button').first().textContent();
  await page.locator('#sql-result [role="cell"] button').first().click();
  await page.getByRole('complementary', { name: 'Event details' }).waitFor();
  check(page.url().includes(`uid=${firstUid}`), `opening a result's event left ${page.url()}`);
  await page.keyboard.press('Escape');
  await page.getByRole('complementary', { name: 'Event details' }).waitFor({ state: 'detached' });
  await page.getByRole('button', { name: 'Open in Explore' }).click();
  const opened = await reopened(page, state);
  check(opened.count === 7 && decodeURIComponent(page.url()).includes('q=uids:'), `Open in Explore lists ${opened.count} events at ${page.url()}`);
  steps.push('the SQL console opens the events of its results');

  // Timeline: a lane holds exactly the events of its tactic in the window drawn.
  await route('timeline');
  const marks = page.locator('#timeline-marks');
  await poll(page, async () => ((await number(marks, 'data-count')) ?? 0) > 0, 'timeline marks');
  const from = await number(marks, 'data-from');
  const to = await number(marks, 'data-to');
  check(from !== null && to !== null, 'the timeline marks do not report the window they were drawn for');
  await page.getByRole('button', { name: 'List the marks' }).click();
  const lane = page.locator('h2[data-lane]:not([data-lane=""])').first();
  let laneChecked = false;
  if ((await lane.count()) > 0) {
    const tactic = await lane.getAttribute('data-lane');
    const events = Number(await lane.getAttribute('data-events'));
    await page.goto(`${url}#/explore?q=${encodeURIComponent(`tactic:${tactic}`)}&t=${from}~${to}`);
    const listed = await reopened(page, state);
    check(listed.count === events, `the ${tactic} lane holds ${events} events; Explore lists ${listed.count} in its window`);
    laneChecked = true;
  } else {
    check(tagged.tactics === 0, `the timeline lists no named lane, but ${tagged.tactics} detections carry a tactic`);
  }
  steps.push(laneChecked ? 'a timeline lane holds exactly its tactic\'s events in the window' : 'timeline lane skipped: no named tactic');
  await page.goto(`${url}#/explore`);
  await reopened(page, state);
}

async function scenario(page, open, steps, expectedText, expectedStarts) {
  const state = { build: 0 };
  await page.goto(`${url}#/overview`);
  await poll(page, async () => /ready|error/.test(await page.title()), 'the viewer', 240_000);
  check((await page.title()) === 'Zircolite — ready', `the viewer reports: ${await page.title()}`);

  const tiles = await poll(page, () => number(page.locator('#overview-tiles'), 'data-events'), 'the overview');
  await nav(page, 'Explore');
  const all = await reopened(page, state);
  check(tiles === all.detected, `the overview tiles hold ${tiles} events; Explore says ${all.detected} have detections`);
  steps.push('overview tiles add up to the events with detections');

  await nav(page, 'Overview');
  const cells = page.locator('section.tactics button.cell');
  await poll(page, async () => (await cells.count()) === manifest.tactics.length, 'the tactic cells');
  const cell = page.locator('section.tactics button.cell:not(.none)').first();
  if ((await cell.count()) > 0) {
    const tactic = await cell.getAttribute('data-tactic');
    const claimed = Number((await cell.locator('.count').textContent()).replace(/\D/g, ''));
    await cell.click();
    const byTactic = await reopened(page, state);
    check(byTactic.count === claimed, `the ${tactic} cell counts ${claimed} events; Explore lists ${byTactic.count}`);
    await search(page, state, '');
    steps.push(`a tactic cell lists exactly its events (${tactic}, ${claimed})`);
  } else {
    // A skip is honest only when no detection carries a tactic; otherwise the cells lost their counts.
    check(tagged.tactics === 0, `no tactic cell has events, but ${tagged.tactics} detections carry a tactic`);
    steps.push('tactic cell skipped: no tactic has events in this package');
  }

  await nav(page, 'Detections');
  const summary = page.locator('#detections-summary');
  const rules = await poll(page, () => number(summary, 'data-rules'), 'the detections');
  check(rules === manifest.totals.rules_matched, `Detections lists ${rules} rules; the run matched ${manifest.totals.rules_matched}`);
  const row = page.locator('button[data-key]').first();
  const expected = Number(await row.getAttribute('data-events'));
  await row.click();
  await page.getByRole('button', { name: 'Show events' }).first().click();
  const shown = await reopened(page, state);
  check(shown.count === expected, `the rule lists ${expected} events; Explore shows ${shown.count}`);
  steps.push('detections match the run, and a rule shows exactly its events');

  await search(page, state, '');
  await nav(page, 'Timeline');
  await poll(page, async () => ((await number(page.locator('#timeline-marks'), 'data-count')) ?? 0) > 0, 'timeline marks');
  await page.locator('#timeline-canvas').focus();
  await page.keyboard.press('+');
  await page.keyboard.press('+');
  await poll(page, async () => page.url().includes('#/timeline') && page.url().includes('t='), 'the zoom to reach the URL');
  await page.goBack();
  await poll(page, async () => page.url().includes('#/explore'), 'one Back to leave the timeline');
  steps.push('timeline draws, zooms, and keeps its zoom out of the history');

  // Leaving Explore while its search runs drops that search's queries, and Overview counts without them.
  // On a small package every query takes milliseconds, so this checks the answer, not the wait;
  // perf times the wait on a large one.
  await nav(page, 'Explore');
  await reopened(page, state);
  const input = page.locator('#search-input');
  await input.fill(SLOW);
  await input.press('Enter');
  await page.goto(`${url}#/overview`);
  const after = await poll(page, () => number(page.locator('#overview-tiles'), 'data-events'), 'the overview after leaving a search');
  check(after === tiles, `after leaving a search on Explore, the overview tiles hold ${after} events, not ${tiles}`);
  steps.push('leaving a search midway leaves the overview counts whole');

  await phase4(page, state, steps, expectedStarts);

  if (manifest.totals.alerts > 0) await correlationAlerts(page, state, steps);
  else steps.push('correlation alerts skipped: this package has none');

  if (manifest.files.some((file) => file.kind === 'index')) {
    // A link opened before the index has loaded: the word goes onto the index from the first query.
    const fresh = await open();
    await fresh.goto(`${url}#/overview?q=${WORD}`);
    await poll(fresh, async () => /ready|error/.test(await fresh.title()), 'the viewer', 240_000);
    const linked = await poll(fresh, () => number(fresh.locator('#overview-tiles'), 'data-events'), 'the overview of a linked word');
    await nav(fresh, 'Explore');
    const listed = await reopened(fresh, { build: 0 });
    check(linked === listed.detected, `a link to "${WORD}" counts ${linked} events with detections on Overview; Explore says ${listed.detected}`);
    await fresh.close();
    steps.push('a linked word reads the index from the first query');

    await nav(page, 'Explore');
    await reopened(page, state);
    const found = await search(page, state, WORD);
    await poll(page, async () => (await page.locator('#engine-check').getAttribute('data-text-index')) === 'ready', 'the full-text index', 240_000);
    check(found.count === expectedText, `"${WORD}" finds ${found.count} events through the index; a scan finds ${expectedText}`);
    steps.push('full text through the index equals a scan');
  } else {
    steps.push('full text skipped: this package has no index');
  }

  // Every view has answered by now: an activity bar still up would say the page works when it does not.
  await poll(page, async () => (await page.locator('#page-busy').count()) === 0, 'the activity bar to go');
  steps.push('the activity bar goes once the page is idle');
}

const expectedText = await scanCount(WORD);
const expectedStarts = await processStarts();
const tagged = await taggedHits();
let failed = false;
await forEachBrowser(async (name, type) => {
  const browser = await type.launch();
  const started = Date.now();
  const steps = [];
  const errors = [];
  const requests = [];
  const open = async () => {
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    page.on('pageerror', (error) => errors.push(String(error)));
    page.on('console', (message) => {
      if (message.type() === 'error') errors.push(message.text());
    });
    page.on('request', (request) => {
      if (!/^(file|data|blob):/.test(request.url())) requests.push(request.url());
    });
    return page;
  };
  try {
    await scenario(await open(), open, steps, expectedText, expectedStarts);
    check(errors.length === 0, `the page reported errors: ${errors.join(' | ')}`);
    check(requests.length === 0, `the page made network requests: ${requests.join(' ')}`);
    console.log(JSON.stringify({ browser: name, ok: true, seconds: (Date.now() - started) / 1000, steps }));
  } catch (error) {
    failed = true;
    console.log(JSON.stringify({ browser: name, ok: false, seconds: (Date.now() - started) / 1000, steps, error: String(error), errors, requests }));
  } finally {
    await browser.close();
  }
});
process.exit(failed ? 1 : 0);
