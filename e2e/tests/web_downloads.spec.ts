// W5 — download links must survive re-renders. renderFiles() clears #files on
// every progress tick, which used to take the <a download> links with it from
// the second file on: private-storage (OPFS) users could not retrieve their
// files. The links live in their own #downloads list now; a new session in the
// tab drops them (with their object URLs).
import { test, expect, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import {
  attachRandomFiles,
  fj,
  receiverProcess,
  senderAccept,
  sha256Hex,
  startReceiver,
  startSender,
  waitForBlob1,
  watchConsole,
} from './helpers';

const SPECS = [
  { name: 'one.bin', size: 300 * 1024, seed: 1 },
  { name: 'two.bin', size: 1024 * 1024, seed: 2 },
  { name: 'zero.bin', size: 0, seed: 3 },
];

/** Click one download link: the suggested name and the file's sha256. */
async function download(receiver: Page, index: number): Promise<{ name: string; sha: string }> {
  const [dl] = await Promise.all([receiver.waitForEvent('download'), receiver.locator('#downloads a').nth(index).click()]);
  const path = await dl.path();
  if (!path) throw new Error('download produced no file');
  return { name: dl.suggestedFilename(), sha: sha256Hex(new Uint8Array(await readFile(path))) };
}

async function expectVerified(page: Page, index: number, sha: string): Promise<void> {
  await expect
    .poll(async () => {
      const f = (await fj(page)).files[index];
      return f ? `${f.verified}|${f.sha256}` : 'missing';
    })
    .toBe(`true|${sha}`);
}

test('three files in private storage leave three working download links', async ({ browser }) => {
  const senderCtx = await browser.newContext();
  const recvCtx = await browser.newContext();
  const sender = await senderCtx.newPage();
  const receiver = await recvCtx.newPage();
  const problems = watchConsole(sender);
  watchConsole(receiver);

  await startSender(sender);
  await startReceiver(receiver);

  const shas = await attachRandomFiles(sender, SPECS);
  const blob1 = await waitForBlob1(sender);
  const blobOut = await receiverProcess(receiver, blob1, (await fj(sender)).passphrase);
  await senderAccept(sender, blobOut);
  for (let i = 0; i < SPECS.length; i++) await expectVerified(receiver, i, shas[i]);
  await expect
    .poll(async () => (await fj(receiver)).state, { timeout: 30_000 })
    .toBe('done');

  // every file kept its link through all the re-renders, in #downloads —
  // not inside the list renderFiles() clears
  await expect(receiver.locator('#downloads a')).toHaveCount(3);
  expect(await receiver.locator('#files a').count()).toBe(0);
  const names = await receiver.locator('#downloads a').evaluateAll((as) => as.map((a) => (a as HTMLAnchorElement).download));
  expect([...names].sort()).toEqual(SPECS.map((s) => s.name).sort());
  for (let i = 0; i < SPECS.length; i++) {
    const got = await download(receiver, i);
    expect(got.sha, got.name).toBe(shas[SPECS.findIndex((s) => s.name === got.name)]);
  }
  // a new session in the tab clears the previous session's links (the
  // receiver takes a fresh blob-1 after picking its role again)
  const [sha2] = await attachRandomFiles(sender, [{ name: 'again.bin', size: 128 * 1024, seed: 4 }]);
  const blob1b = await waitForBlob1(sender);
  expect(blob1b).not.toBe(blob1);
  await receiver.click('#btn-recv');
  const blobOut2 = await receiverProcess(receiver, blob1b, (await fj(sender)).passphrase);
  await senderAccept(sender, blobOut2);
  await expectVerified(receiver, 0, sha2);
  await expect(receiver.locator('#downloads a')).toHaveCount(1);
  expect((await download(receiver, 0)).sha).toBe(sha2);

  expect(problems, problems.join('\n')).toEqual([]);
  await senderCtx.close();
  await recvCtx.close();
});
