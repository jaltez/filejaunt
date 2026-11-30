// Folder mode (a picked directory): the host's consent gates the first byte
// — the sender streams only once the receiver's HELO is out, and that HELO
// waits for consent — and the folder never holds a partial or wrong file
// under a final name. The "picked folder" is a private directory handed to
// setDir() through the unit host, optionally proxied (unit.ts) to hold or
// fail writes.
import { test, expect, type Browser, type Page } from '@playwright/test';
import { attachRandomFiles, fj, idbGet, prngFill, senderAccept, sha256Hex, startSender, waitForBlob1, waitForState } from './helpers';
import { openUnit, unit, unitDirNames, unitJoin, unitRead, unitWrite } from './unit';

const MiB = 1 << 20;
const PART = '.fjpart';

/** Receiver unit page whose picked folder is `picked/`, consent scripted. */
async function folderReceiver(browser: Browser, init = ''): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await openUnit(page, `await u.pick('picked');\n${init}`);
  return page;
}

/** Blob-1 of the sender's next session (different from `previous`). */
async function nextBlob1(sender: Page, previous: string): Promise<string> {
  // a new session clears blob-1 before its hashing replaces it: wait for
  // the replacement, not for the gap
  const fresh = async () => {
    const blob = (await fj(sender)).blob1 as string;
    return blob.startsWith('FJ1.') && blob !== previous;
  };
  await expect.poll(fresh, { timeout: 90_000 }).toBe(true);
  return (await fj(sender)).blob1 as string;
}

test('folder mode: nothing streams before consent; a refusal writes nothing and fails both sides', async ({ browser }) => {
  const sender = await (await browser.newContext()).newPage();
  await startSender(sender);
  const receiver = await folderReceiver(browser, `u.consent = 'defer';`);
  await attachRandomFiles(sender, [{ name: 'doc.bin', size: 3 * MiB, seed: 7 }]);
  const blob1 = await waitForBlob1(sender);
  const passphrase = (await fj(sender)).passphrase as string;
  const blobOut = await unitJoin(receiver, blob1, passphrase);
  await senderAccept(sender, blobOut);

  // the manifest is in and the host is being asked — nothing has streamed
  await expect.poll(() => unit(receiver, (u) => u.consents.length)).toBe(1);
  expect(await unit(receiver, (u) => u.consents[0])).toEqual({ files: 1, totalBytes: 3 * MiB, collisions: [], hidden: [] });
  await receiver.waitForTimeout(1500);
  expect((await fj(sender)).wireBytes).toBe(0);
  expect(await unit(receiver, (u) => u.hook.queuedBytes)).toBeLessThan(64 * 1024);
  expect(await unitDirNames(receiver, 'picked')).toEqual([]);

  // refusal: the folder stays empty, the receiver says why, the sender is told
  await unit(receiver, (u) => u.consentWaiters.shift()!(false));
  await waitForState(receiver, 'failed');
  expect((await unit(receiver, (u) => u.logs)).join('\n')).toContain('receive refused by the host: 1 file(s) not written');
  expect(await unitDirNames(receiver, 'picked')).toEqual([]);
  await waitForState(sender, 'failed');
  expect((await fj(sender)).log.join('\n')).toContain('PEER_CANCEL: peer cancelled the whole session');
  expect((await fj(sender)).wireBytes).toBeLessThan(3 * MiB);

  // a fresh session with consent goes through: final name, nothing staged
  await unit(receiver, (u) => {
    u.consent = true;
  });
  const [sha2] = await attachRandomFiles(sender, [{ name: 'doc.bin', size: 1 * MiB, seed: 8 }]);
  const blob1b = await nextBlob1(sender, blob1);
  // a fresh session: its own passphrase, not the refused one's
  const pass2: string = (await fj(sender)).passphrase;
  await senderAccept(sender, await unitJoin(receiver, blob1b, pass2));
  await expect.poll(() => unit(receiver, (u) => u.hook.files[0]?.verified), { timeout: 60_000 }).toBe(true);
  expect(await unitDirNames(receiver, 'picked')).toEqual(['doc.bin']);
  expect(sha256Hex((await unitRead(receiver, 'picked/doc.bin'))!)).toBe(sha2);
  expect(await unit(receiver, (u) => u.consents.length)).toBe(2);

  // debug state carries what happened, never the bytes or the chat
  const actions = await unit(receiver, (u) => u.hook.lastActions);
  expect(actions.some((a) => a.t === 'saveChunk')).toBe(true);
  expect(actions.some((a) => a.t === 'send')).toBe(true);
  for (const a of actions) {
    expect(a).not.toHaveProperty('data');
    expect(a).not.toHaveProperty('bytes');
    expect(a).not.toHaveProperty('text');
  }
});

test('folder mode: a partial file is staged as .fjpart; a failed session leaves nothing staged and is not resumable', async ({ browser }) => {
  const sender = await (await browser.newContext()).newPage();
  await startSender(sender);
  // the first chunk writes wait for the test; the 40th write fails
  const receiver = await folderReceiver(
    browser,
    `
    let writes = 0;
    const gate = Promise.withResolvers();
    u.release = gate.resolve;
    u.hooks.beforeWrite = async (op) => {
      if (!op || op.type !== 'write') return;
      writes++;
      if (writes <= 8) await gate.promise;
      if (writes === 40) throw new Error('disk full');
    };
    `,
  );
  await attachRandomFiles(sender, [{ name: 'big.bin', size: 2 * MiB, seed: 9 }]);
  const blob1 = await waitForBlob1(sender);
  const passphrase = (await fj(sender)).passphrase as string;
  const blobOut = await unitJoin(receiver, blob1, passphrase);
  await senderAccept(sender, blobOut);

  // mid-transfer: the folder holds only the staging file, never the final name
  await expect.poll(() => unit(receiver, (u) => u.writes), { timeout: 30_000 }).toBeGreaterThan(0);
  await receiver.waitForTimeout(500);
  expect(await unitDirNames(receiver, 'picked')).toEqual([`big.bin${PART}`]);
  expect(await unit(receiver, (u) => u.hook.files[0]?.verified)).toBeFalsy();

  // the disk fails: the session is over, the staged bytes are gone
  await unit(receiver, (u) => u.release());
  await waitForState(receiver, 'failed');
  const logs = (await unit(receiver, (u) => u.logs)).join('\n');
  expect(logs).toContain('storage error writing big.bin');
  // the discard and the tombstone are asynchronous after the state flips
  await expect.poll(() => unitDirNames(receiver, 'picked', true), { timeout: 15_000 }).toEqual([]);
  const sid = await unit(receiver, (u) => u.hook.sid);
  await expect
    .poll(
      async () => {
        const record = JSON.parse((await idbGet(receiver, sid)) ?? 'null') as { failed?: boolean; snapshot: string } | null;
        return record ? `${record.failed}|${record.snapshot.length}` : 'none';
      },
      { timeout: 15_000 },
    )
    .toBe('true|0');
  await waitForState(sender, 'failed');

  // the sender re-pairs (resume): the receiver refuses instead of resuming
  // against bytes that no longer exist
  await sender.click('#restart');
  const blob1b = await nextBlob1(sender, blob1);
  await unit(
    receiver,
    async (u, { blob1b, passphrase }) => {
      u.jaunt.setRole('receiver');
      await u.jaunt.process(blob1b, passphrase);
    },
    { blob1b, passphrase },
  );
  await waitForState(receiver, 'failed');
  expect((await unit(receiver, (u) => u.logs)).join('\n')).toMatch(/cannot resume session .*its last attempt failed/);
  expect(await unitDirNames(receiver, 'picked')).toEqual([]);
});

test('folder mode: collisions and leftover staging files are reported; a browser without rename copies instead', async ({ browser }) => {
  const sender = await (await browser.newContext()).newPage();
  await startSender(sender);
  const receiver = await folderReceiver(browser, `u.consent = 'defer';`);
  // the folder already holds an older doc.bin and a leftover other.bin.fjpart
  await unitWrite(receiver, 'picked/doc.bin', prngFill(99, 4096));
  await unitWrite(receiver, `picked/other.bin${PART}`, prngFill(98, 4096));
  const [shaDoc, shaOther] = await attachRandomFiles(sender, [
    { name: 'doc.bin', size: 512 * 1024, seed: 1 },
    { name: 'other.bin', size: 512 * 1024, seed: 2 },
  ]);
  const blob1 = await waitForBlob1(sender);
  const passphrase = (await fj(sender)).passphrase as string;
  await senderAccept(sender, await unitJoin(receiver, blob1, passphrase));
  await expect.poll(() => unit(receiver, (u) => u.consents.length)).toBe(1);
  expect((await unit(receiver, (u) => u.consents[0])).collisions).toEqual(['doc.bin', `other.bin${PART}`]);
  await unit(receiver, (u) => u.consentWaiters.shift()!(true));
  await expect.poll(() => unit(receiver, (u) => u.hook.files.filter((f) => f.verified).length), { timeout: 60_000 }).toBe(2);
  expect(await unitDirNames(receiver, 'picked')).toEqual(['doc.bin', 'other.bin']);
  expect(sha256Hex((await unitRead(receiver, 'picked/doc.bin'))!)).toBe(shaDoc);
  expect(sha256Hex((await unitRead(receiver, 'picked/other.bin'))!)).toBe(shaOther);

  // no rename support: the staged bytes are copied over the final name
  const receiver2 = await folderReceiver(browser, `await u.pick('nocopy', { noMove: true }); u.consent = true;`);
  const [sha3] = await attachRandomFiles(sender, [{ name: 'renamed.bin', size: 300 * 1024, seed: 3 }]);
  const blob1c = await nextBlob1(sender, blob1);
  const pass3: string = (await fj(sender)).passphrase;
  await senderAccept(sender, await unitJoin(receiver2, blob1c, pass3));
  await expect.poll(() => unit(receiver2, (u) => u.hook.files[0]?.verified), { timeout: 60_000 }).toBe(true);
  expect(await unitDirNames(receiver2, 'nocopy')).toEqual(['renamed.bin']);
  expect(sha256Hex((await unitRead(receiver2, 'nocopy/renamed.bin'))!)).toBe(sha3);
});
