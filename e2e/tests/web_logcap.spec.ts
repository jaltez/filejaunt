// Reference-app logs are capped: a long session keeps the last 300 lines of
// the event log and of the chat log instead of growing the DOM forever.
import { test, expect, type Page } from '@playwright/test';
import { attachRandomFiles, fj, receiverProcess, senderAccept, startReceiver, startSender, waitForBlob1, waitForState, watchConsole } from './helpers';

const LINES = (text: string) => text.split('\n').filter(Boolean);

test('event and chat logs keep their last 300 lines', async ({ browser }) => {
  const sender = await (await browser.newContext()).newPage();
  const receiver = await (await browser.newContext()).newPage();
  const problems = watchConsole(sender);
  watchConsole(receiver);
  await startSender(sender);
  await sender.check('#live');
  await startReceiver(receiver);

  const specs = Array.from({ length: 400 }, (_, i) => ({ name: `f${i}.bin`, size: 1024, seed: i + 1 }));
  await attachRandomFiles(sender, specs);
  const blobOut = await receiverProcess(receiver, await waitForBlob1(sender), (await fj(sender)).passphrase);
  await senderAccept(sender, blobOut);
  await expect
    .poll(async () => ((await fj(receiver)).files as { verified?: boolean }[]).filter((f) => f.verified).length, { timeout: 120_000 })
    .toBe(specs.length);
  await expect
    .poll(async () => LINES((await receiver.locator('#log').textContent()) ?? '').length, { timeout: 15_000 })
    .toBe(300);
  const log = LINES((await receiver.locator('#log').textContent()) ?? '');
  // the window slid: the first kept line is well past the first file, the last
  // is the newest one
  const first = /file done: f(\d+)\.bin/.exec(log[0] ?? '');
  expect(first, log[0]).not.toBeNull();
  expect(Number(first![1])).toBeGreaterThan(0);
  expect(log.at(-1)).toContain(`f${specs.length - 1}.bin`);
  expect(log.join('\n')).not.toContain('file done: f1.bin');

  for (let i = 0; i < 310; i++) {
    await sender.fill('#text-send', `msg ${i}`);
    await sender.click('#text-send-btn');
  }
  await expect
    .poll(async () => LINES((await receiver.locator('#text-log').textContent()) ?? '').at(-1), { timeout: 60_000 })
    .toBe('msg 309');
  const chat = LINES((await receiver.locator('#text-log').textContent()) ?? '');
  expect(chat.length).toBe(300);
  expect(chat[0]).toBe('msg 10');

  expect(problems, problems.join('\n')).toEqual([]);
  await waitForState(receiver, 'transferring');
  void (null as unknown as Page);
});
