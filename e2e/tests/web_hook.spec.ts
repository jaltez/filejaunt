// Debug state and pairing failures. `hook.code` (room + passphrase) exists
// only under the e2e gate, like the passphrase; anything that throws while
// a receiver joins — a hostile envelope, a failing snapshot store, a bad
// offer — ends the pairing in `failed` instead of leaving it wedged in
// `pairing` with nothing left to expect.
import { test, expect, type Browser } from '@playwright/test';
import { fakeWebrtc, openUnit, unit, unitJoin } from './unit';

test('the debug hook carries the passphrase only under the e2e gate', async ({ browser }) => {
  for (const e2e of [true, false]) {
    const page = await (await browser.newContext()).newPage();
    await openUnit(page, '', '', e2e);
    // by hand (no relay), so there is no room-passphrase code to leak either
    await unit(page, async (u) => {
      await u.sendFile({ name: 'c.bin', size: 1024, seed: 1 });
    });
    await expect.poll(() => unit(page, (u) => u.blobOut.at(-1) ?? '')).toBeTruthy();
    const hook = await unit(page, (u) => u.hook);
    expect(hook.code).toBe('');
    expect(hook.passphrase === '').toBe(!e2e);
    if (e2e) expect(hook.passphrase.length).toBeGreaterThan(0);
    await page.close();
  }
});

test('a hostile or failing join ends in `failed`, never wedged in `pairing`', async ({ browser }) => {
  const sender = await (await browser.newContext()).newPage();
  const receiver = await (await browser.newContext()).newPage();
  await openUnit(sender);
  await openUnit(receiver);
  await fakeWebrtc(sender);
  await fakeWebrtc(receiver);
  await unit(sender, async (u) => {
    await u.sendFile({ name: 'x.bin', size: 1024, seed: 2 });
  });
  const blob1 = await unit(sender, (u) => u.blobOut.at(-1) ?? '');
  const passphrase = await unit(sender, (u) => u.hook.passphrase);

  // an envelope that inflates to JSON null
  const nullBlob = await receiver.evaluate(async () => {
    const stream = new Blob([new TextEncoder().encode('null')]).stream().pipeThrough(new CompressionStream('gzip'));
    const bytes = new Uint8Array(await new Response(stream).arrayBuffer());
    const b64 = btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    return `FJ1.${b64}`;
  });
  await unit(
    receiver,
    async (u, blob) => {
      u.jaunt.setRole('receiver');
      await u.jaunt.process(blob, 'x');
    },
    nullBlob,
  );
  expect(await unit(receiver, (u) => u.hook.state)).toBe('failed');
  expect((await unit(receiver, (u) => u.logs)).join('\n')).toMatch(/PROTO_MALFORMED/);

  // the snapshot store throws
  await receiver.evaluate(() => {
    const w = window as unknown as { __get: IDBObjectStore['get'] };
    w.__get = IDBObjectStore.prototype.get;
    IDBObjectStore.prototype.get = () => {
      throw new DOMException('boom', 'UnknownError');
    };
  });
  await unit(
    receiver,
    async (u, { blob1, passphrase }) => {
      u.jaunt.setRole('receiver');
      await u.jaunt.process(blob1, passphrase);
    },
    { blob1, passphrase },
  );
  expect(await unit(receiver, (u) => u.hook.state)).toBe('failed');
  expect((await unit(receiver, (u) => u.logs)).join('\n')).toContain('boom');

  // the offer cannot be applied
  await receiver.evaluate(() => {
    const w = window as unknown as { __get: IDBObjectStore['get'] };
    IDBObjectStore.prototype.get = w.__get;
  });
  await unit(receiver, (u) => u.failNextOffer!());
  await unit(
    receiver,
    async (u, { blob1, passphrase }) => {
      u.jaunt.setRole('receiver');
      await u.jaunt.process(blob1, passphrase);
    },
    { blob1, passphrase },
  );
  expect(await unit(receiver, (u) => u.hook.state)).toBe('failed');
  expect((await unit(receiver, (u) => u.logs)).join('\n')).toContain('cannot set up the connection');

  // none of that poisoned the engine: the same blob joins fine afterwards
  const blobOut = await unitJoin(receiver, blob1, passphrase);
  expect(blobOut).toBeTruthy();
  expect(await unit(receiver, (u) => u.hook.state)).toBe('paired');
});
