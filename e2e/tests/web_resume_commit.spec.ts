// W1 — snapshots must not outrun disk commits. OPFS writables are
// transactional: chunks written since the last close() vanish on an abrupt
// page death, so a snapshot that claims them makes the resumed file fail its
// hash. Two files whose sizes put the receiver's 128-chunk commits out of
// step with the core's 256-chunk snapshot cadence: interrupt once the second
// file is under way, reload, and check that every chunk the stored snapshot
// claims is really on disk — then resume and verify both files.
import { setTimeout as sleep } from 'node:timers/promises';
import { test, expect } from '@playwright/test';
import {
  attachRandomFiles,
  expectVerifiedFile,
  fj,
  idbGet,
  opfsSha256,
  opfsSlice,
  prngFill,
  receiverProcess,
  senderAccept,
  startReceiver,
  startSender,
  waitForBlob1,
} from './helpers';

const CHUNK = 16384;
const SECOND = { name: 'second-24m.bin', size: 24 * 1024 * 1024, seed: 0xb0b };

test('two files: reload mid-transfer keeps the snapshot in step with disk, resume verifies both', async ({ browser }) => {
  const recvCtx = await browser.newContext();
  const senderCtx = await browser.newContext();
  const sender = await senderCtx.newPage();
  let receiver = await recvCtx.newPage();
  await startSender(sender);
  await startReceiver(receiver);

  // 256 full chunks plus a 7-chunk tail: the global 256-chunk snapshot
  // points never coincide with the second file's 128-chunk commits, so a
  // snapshot without a flush always claims uncommitted chunks of it
  const [shaA, shaB] = await attachRandomFiles(sender, [
    { name: 'first-odd.bin', size: 4 * 1024 * 1024 + 100 * 1024, seed: 0xa11ce },
    SECOND,
  ]);
  const blob1 = await waitForBlob1(sender, 180_000);
  const passphrase: string = (await fj(sender)).passphrase;
  const blobOut = await receiverProcess(receiver, blob1, passphrase);
  await senderAccept(sender, blobOut);

  // Interrupt only when the *persisted* snapshot already shows the state the
  // assertions below inspect: the first file verified and >128 chunks of the
  // second one. Polling the live progress instead races a fast runner (the
  // transfer can finish between the poll and the reload).
  await expect
    .poll(async () => Boolean((await fj(receiver)).sid), { timeout: 120_000 })
    .toBe(true);
  const sid: string = (await fj(receiver)).sid;
  await expect
    .poll(
      async () => {
        const hook = await fj(receiver);
        if (hook.state !== 'transferring' || hook.files[0]?.verified !== true) return 0;
        const raw = await idbGet(receiver, sid);
        if (!raw) return 0;
        const record = JSON.parse(raw) as { snapshot: string };
        const files = JSON.parse(record.snapshot).files as {
          id: number;
          have: { runs: [number, number][] };
        }[];
        const lastHave = (files.find((f) => f.id === 1)?.have.runs ?? []).reduce(
          (m, [start, len]) => Math.max(m, start + len - 1),
          -1,
        );
        return lastHave > 128 ? 1 : 0;
      },
      { timeout: 180_000 },
    )
    .toBe(1);
  await receiver.reload();

  // the first file is complete and committed; the second is partial
  const dir = `filejaunt-${sid}`;
  expect(await opfsSha256(receiver, `${dir}/first-odd.bin`)).toBe(shaA);

  const record = JSON.parse((await idbGet(receiver, sid)) ?? 'null') as { snapshot: string } | null;
  expect(record?.snapshot, 'snapshot of the interrupted session').toBeTruthy();
  const files = JSON.parse(record!.snapshot).files as { id: number; have: { runs: [number, number][] } }[];
  const second = files.find((f) => f.id === 1)!;
  // highest chunk the snapshot claims: it must sit past the first commit
  // boundary (128 chunks), and its bytes must be on disk, not lost with the page
  const lastHave = second.have.runs.reduce((m, [start, len]) => Math.max(m, start + len - 1), -1);
  expect(lastHave).toBeGreaterThan(128);
  const expected = prngFill(SECOND.seed, SECOND.size);
  for (const index of [0, 127, 128, lastHave - 1, lastHave]) {
    const got = (await opfsSlice(receiver, `${dir}/${SECOND.name}`, index * CHUNK, CHUNK))!;
    expect(got.equals(expected.subarray(index * CHUNK, index * CHUNK + CHUNK)), `chunk ${index} on disk`).toBe(true);
  }

  // resume: same passphrase, new offer, both files verify
  await receiver.click('#btn-recv');
  await sender.click('#restart');
  await expect
    .poll(async () => (await fj(sender)).blob1 as string, { timeout: 120_000 })
    .not.toBe(blob1);
  const blob1b: string = (await fj(sender)).blob1;
  const blobOut2 = await receiverProcess(receiver, blob1b, passphrase);
  await senderAccept(sender, blobOut2);

  // either side failing surfaces here with both logs: a dead end-to-end run
  // is otherwise only "the row never turned verified"
  const deadline = Date.now() + 170_000;
  for (;;) {
    const [rh, sh] = await Promise.all([fj(receiver), fj(sender)]);
    if (rh.files[0]?.verified && rh.files[1]?.verified) break;
    const dead = rh.state === 'failed' || sh.state === 'failed';
    if (dead || Date.now() > deadline) {
      const [rl, sl] = await Promise.all([
        receiver.evaluate(() => document.querySelector('#log')?.textContent ?? ''),
        sender.evaluate(() => document.querySelector('#log')?.textContent ?? ''),
      ]);
      throw new Error(
        `resume did not verify both files (receiver ${rh.state}, sender ${sh.state})` +
          `\n--- receiver ---\n${rl}\n--- sender ---\n${sl}`,
      );
    }
    await sleep(250);
  }
  await expectVerifiedFile(receiver, 0, shaA, 10_000);
  await expectVerifiedFile(receiver, 1, shaB, 10_000);
  const hook = await fj(receiver);
  expect(hook.resumedChunks).toBeGreaterThan(0);
  expect(hook.files[0].sha256).toBe(shaA);

  await senderCtx.close();
  await recvCtx.close();
});
