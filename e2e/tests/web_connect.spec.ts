// Connection loss while `paired` and the connect deadline. WebRTC is faked
// (unit.ts): channels open, deliver and fail only when the test says so, so
// the engine's handling of a link that never comes up — the symmetric NAT /
// blocked UDP case — is exercised exactly, without waiting on real ICE.
import { test, expect, type Browser, type Page } from '@playwright/test';
import { fakeWebrtc, openUnit, unit, unitJoin } from './unit';

const TIMEOUT = 'connection timed out — same network or TURN needed';
const SHORT = 'conntimeout=1200';
const LONG = 'conntimeout=60000';

interface Pair {
  sender: Page;
  receiver: Page;
  passphrase: string;
}

/** Both pages on fake WebRTC, paired and waiting for a channel. */
async function paired(browser: Browser, query = SHORT): Promise<Pair> {
  const sender = await (await browser.newContext()).newPage();
  const receiver = await (await browser.newContext()).newPage();
  await openUnit(sender, '', query);
  await openUnit(receiver, '', query);
  await fakeWebrtc(sender);
  await fakeWebrtc(receiver);
  await unit(sender, async (u) => {
    await u.sendFile({ name: 'wait.bin', size: 64 * 1024, seed: 1 });
  });
  const blob1 = await unit(sender, (u) => u.blobOut.at(-1) ?? '');
  const passphrase = await unit(sender, (u) => u.hook.passphrase);
  await senderAccept(sender, await unitJoin(receiver, blob1, passphrase));
  await expect.poll(() => unit(sender, (u) => u.hook.state)).toBe('paired');
  await expect.poll(() => unit(receiver, (u) => u.hook.state)).toBe('paired');
  return { sender, receiver, passphrase };
}

async function senderAccept(page: Page, blob: string): Promise<void> {
  await unit(page, async (u, blob) => u.jaunt.process(blob, ''), blob);
}

/** Open the sender's channel and the receiver's announced one. */
async function openChannels(sender: Page, receiver: Page): Promise<void> {
  await unit(sender, (u) => u.pcs.at(-1)!.channels[0].open());
  await unit(receiver, (u) => u.pcs.at(-1)!.announce('fj-0').open());
}

test('paired: no channel within the deadline fails both sides with the TURN hint', async ({ browser }) => {
  const { sender, receiver } = await paired(browser);
  await expect.poll(() => unit(sender, (u) => u.hook.state), { timeout: 10_000 }).toBe('failed');
  await expect.poll(() => unit(receiver, (u) => u.hook.state), { timeout: 10_000 }).toBe('failed');
  for (const page of [sender, receiver]) {
    const logs = (await unit(page, (u) => u.logs)).join('\n');
    expect(logs).toContain(TIMEOUT);
    expect(logs).not.toContain('connection lost');
    // surfaced as the user's next step, not only in the log
    expect(await unit(page, (u) => u.steps.at(-1))).toBe(TIMEOUT);
  }
});

test('paired: a connection that dies there is a lost connection, not a hang', async ({ browser }) => {
  const { sender, receiver } = await paired(browser, LONG);
  await unit(receiver, (u) => u.pcs.at(-1)!.setState('failed'));
  await expect.poll(() => unit(receiver, (u) => u.hook.state)).toBe('failed');
  expect((await unit(receiver, (u) => u.logs)).join('\n')).toContain('connection lost');
  // the other end hears about its own loss the same way
  await unit(sender, (u) => u.pcs.at(-1)!.setState('closed'));
  await expect.poll(() => unit(sender, (u) => u.hook.state)).toBe('failed');
  expect((await unit(sender, (u) => u.logs)).join('\n')).toContain('connection lost');
});

test('a deliberate restart or teardown never trips the deadline; an open channel cancels it', async ({ browser }) => {
  const { sender, receiver, passphrase } = await paired(browser);

  // restart while paired: the new pairing is not on a clock
  await unit(sender, (u) => u.jaunt.restart());
  await expect.poll(() => unit(sender, (u) => u.hook.state)).toBe('pairing');
  await sender.waitForTimeout(3000);
  expect(await unit(sender, (u) => u.hook.state)).toBe('pairing');
  expect((await unit(sender, (u) => u.states)).slice(-1)).toEqual(['pairing']);
  // paired again: the deadline starts over
  await senderAccept(sender, await unitJoin(receiver, await unit(sender, (u) => u.blobOut.at(-1) ?? ''), passphrase));
  await expect.poll(() => unit(sender, (u) => u.hook.state)).toBe('paired');
  await expect.poll(() => unit(sender, (u) => u.hook.state), { timeout: 10_000 }).toBe('failed');
  expect((await unit(sender, (u) => u.logs)).join('\n')).toContain(TIMEOUT);

  // a third pairing whose channels open: no deadline anymore
  await unit(sender, (u) => u.jaunt.restart());
  await senderAccept(sender, await unitJoin(receiver, await unit(sender, (u) => u.blobOut.at(-1) ?? ''), passphrase));
  await openChannels(sender, receiver);
  await expect.poll(() => unit(sender, (u) => u.hook.state)).toBe('transferring');
  await expect.poll(() => unit(receiver, (u) => u.hook.state)).toBe('transferring');
  await sender.waitForTimeout(3000);
  expect(await unit(sender, (u) => u.hook.state)).toBe('transferring');
  expect(await unit(receiver, (u) => u.hook.state)).toBe('transferring');

  // teardown while live: nothing fires afterwards, and nothing stays
  const states = await unit(sender, (u) => u.states.length);
  await unit(sender, (u) => u.jaunt.destroy());
  await sender.waitForTimeout(3000);
  expect(await unit(sender, (u) => u.states.length)).toBe(states);
  const hook = await unit(sender, (u) => u.hook);
  expect(hook.passphrase).toBe('');
  expect(hook.blob1).toBe('');
  expect(hook.code).toBe('');
  expect(hook.sid).toBe('');
});

test('answerer admits only the announced channels: canonical label, in range, once each', async ({ browser }) => {
  const sender = await (await browser.newContext()).newPage();
  const receiver = await (await browser.newContext()).newPage();
  await openUnit(sender, '', LONG);
  await openUnit(receiver, '', LONG);
  await fakeWebrtc(sender);
  await fakeWebrtc(receiver);
  await unit(sender, async (u) => {
    await u.jaunt.send([new File([new Uint8Array(1024)], 'four.bin')], { channels: 4 });
  });
  const blob1 = await unit(sender, (u) => u.blobOut.at(-1) ?? '');
  await unitJoin(receiver, blob1, await unit(sender, (u) => u.hook.passphrase));
  const admitted = await unit(receiver, (u) => {
    const pc = u.pcs.at(-1)!;
    const refused = (ch: { readyState: string; onopen: unknown; onmessage: unknown }) =>
      ch.readyState === 'closed' && ch.onopen === null && ch.onmessage === null;
    const rejected = ['fj-4', 'fj-01', 'fj-+1', 'fj- 1', 'fj-1x', 'FJ-0', 'data', '', 'fj-4294967296'].map((label) => refused(pc.announce(label)));
    const ok = pc.announce('fj-3');
    return { rejected, ok: !refused(ok) && ok.readyState === 'connecting', dup: refused(pc.announce('fj-3')) };
  });
  expect(admitted.rejected).toEqual(admitted.rejected.map(() => true));
  expect(admitted.ok).toBe(true);
  expect(admitted.dup).toBe(true);
  // the admitted channel drives the engine once open
  await unit(receiver, (u) => u.pcs.at(-1)!.channels.at(-2)!.open());
  await expect.poll(() => unit(receiver, (u) => u.hook.state)).toBe('transferring');
  await expect.poll(() => unit(receiver, (u) => u.paths.length), { timeout: 5000 }).toBeGreaterThan(0);
});

test('a send that fails mid-transfer goes through the failure path: no badge ticks afterwards', async ({ browser }) => {
  const { sender, receiver } = await paired(browser, LONG);
  await openChannels(sender, receiver);
  await expect.poll(() => unit(sender, (u) => u.hook.state)).toBe('transferring');
  // the receiver's HELO reaches the sender, whose channel then breaks on send
  await expect.poll(() => unit(receiver, (u) => u.pcs.at(-1)!.channels[0].lastSent?.byteLength ?? 0)).toBeGreaterThan(0);
  const helo = await unit(receiver, (u) => [...u.pcs.at(-1)!.channels[0].lastSent!]);
  await unit(
    sender,
    (u, helo) => {
      const ch = u.pcs.at(-1)!.channels[0];
      ch.throwOnSend = true;
      ch.deliver(new Uint8Array(helo).buffer);
    },
    helo,
  );
  await expect.poll(() => unit(sender, (u) => u.hook.state)).toBe('failed');
  expect((await unit(sender, (u) => u.logs)).join('\n')).toContain('send failed: Error: fake channel broken');
  await expect.poll(() => unit(sender, (u) => u.paths.length), { timeout: 5000 }).toBeGreaterThan(0);
  const ticks = await unit(sender, (u) => u.paths.length);
  await sender.waitForTimeout(2500);
  expect(await unit(sender, (u) => u.paths.length)).toBe(ticks);
});
