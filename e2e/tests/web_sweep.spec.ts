// Retention sweep at start: finished sessions go after a day, unfinished
// ones nobody resumed after a month, and a private directory without a
// record only once nothing in it changed for a month — recent data without
// a record (a crash before the first save) is never touched. The clock is
// shifted through the page's `days` parameter; file times stay real.
import { test, expect, type Page } from '@playwright/test';
import { idbKeys, idbPut, opfsEntries } from './helpers';
import { UNIT, openUnit, unit, unitWrite, waitUnitReady } from './unit';

const DAY = 24 * 60 * 60 * 1000;
const hex = (c: string) => c.repeat(32);
const A = hex('a1'); // unfinished, saved yesterday
const B = hex('b2'); // finished yesterday
const C = hex('c3'); // no record, written yesterday (a crash before the first save)
const D = hex('d4'); // unfinished, last saved 31 days ago
const F = hex('f6'); // a record predating the wrapper: no date
const G = hex('g7'); // empty, no record

async function seed(page: Page): Promise<void> {
  await openUnit(page);
  const now = Date.now();
  for (const sid of [A, B, C, D, F]) await unitWrite(page, `filejaunt-${sid}/data.bin`, new Uint8Array([1]));
  await unit(page, (u, name) => u.path(name), `filejaunt-${G}`);
  await idbPut(page, A, JSON.stringify({ savedAt: now, completed: false, snapshot: '{}' }));
  await idbPut(page, B, JSON.stringify({ savedAt: now, completed: true, snapshot: '{}' }));
  await idbPut(page, D, JSON.stringify({ savedAt: now - 31 * DAY, completed: false, snapshot: '{}' }));
  await idbPut(page, F, JSON.stringify({ snapshot: '{}' }));
}

/** Boot the host with the wall clock moved `days` ahead (the sweep runs at create). */
async function bootShifted(page: Page, days: number): Promise<void> {
  await page.addInitScript(() => {
    const shift = Number(new URLSearchParams(location.search).get('days') ?? '0') * 24 * 60 * 60 * 1000;
    const real = Date.now.bind(Date);
    Date.now = () => real() + shift;
  });
  await page.goto(`${UNIT}?e2e=1&days=${days}`);
  await waitUnitReady(page);
}

test('two days later: the finished session is swept, everything recent or undated stays', async ({ browser }) => {
  const page = await (await browser.newContext()).newPage();
  await seed(page);
  await bootShifted(page, 2);
  const kept = [`filejaunt-${A}/`, `filejaunt-${C}/`, `filejaunt-${F}/`, `filejaunt-${G}/`].sort();
  await expect.poll(() => opfsEntries(page), { timeout: 15_000 }).toEqual(kept);
  expect((await idbKeys(page)).sort()).toEqual([A, F].sort());
});

test('a month later: unfinished and record-less sessions are swept too; undated and empty ones stay', async ({ browser }) => {
  const page = await (await browser.newContext()).newPage();
  await seed(page);
  await bootShifted(page, 31);
  await expect.poll(() => opfsEntries(page), { timeout: 15_000 }).toEqual([`filejaunt-${F}/`, `filejaunt-${G}/`].sort());
  expect(await idbKeys(page)).toEqual([F]);
});
