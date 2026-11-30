// B6: the built artifact must carry a CSP that pins the inline script by
// hash. A regression to 'unsafe-inline' would silently drop the only XSS
// mitigation the single-file app has.
import { test, expect } from '@playwright/test';
import { APP } from './helpers';

test('artifact CSP pins the inline script and forbids inline execution', async ({ page }) => {
  await page.goto(APP);
  const csp = await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content');
  expect(csp).toBeTruthy();
  const scriptSrc = /script-src ([^;]+);/.exec(csp!)?.[1] ?? '';
  expect(scriptSrc).toMatch(/'sha256-[A-Za-z0-9+/=]+'/);
  expect(scriptSrc).not.toContain("'unsafe-inline'");
  expect(scriptSrc).toContain("'wasm-unsafe-eval'");
  expect(csp).toContain("default-src 'none'");
  expect(csp).toContain("base-uri 'none'");
  expect(csp).toContain("form-action 'none'");
  const referrer = await page.locator('meta[name="referrer"]').getAttribute('content');
  expect(referrer).toBe('no-referrer');
  // and the page still runs: the relay/app boots without a CSP violation
  const errors: string[] = [];
  page.on('console', (m) => {
    if (m.type() === 'error' && /Content Security Policy/i.test(m.text())) errors.push(m.text());
  });
  await page.goto(APP);
  await page.waitForTimeout(500);
  expect(errors, errors.join('\n')).toEqual([]);
});
