// Independent browser sample against the disposable staging ingress only.
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const { firefox, webkit } = require(process.env.BUILDTRACE_STAGING_PLAYWRIGHT);

const port = Number(process.argv[2]);
const host = 'buildtrace.example';
const authority = host + ':' + port;
const origin = 'https://' + authority;
const proxy = http.createServer((_, response) => response.writeHead(403).end());
const sockets = new Set();

proxy.on('connect', (request, client, head) => {
  if (request.url !== authority) {
    client.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    return;
  }
  const server = net.connect({ host: '127.0.0.1', port }, () => {
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    server.write(head);
    client.pipe(server).pipe(client);
  });
  sockets.add(client);
  client.once('close', () => { sockets.delete(client); server.destroy(); });
  client.on('error', () => server.destroy());
  server.on('error', () => client.destroy());
});

async function sample(engine, type, width, height, theme) {
  const browser = await type.launch({
    proxy: { server: 'http://127.0.0.1:' + proxy.address().port },
    timeout: 15000,
  });
  try {
    // The per-context exception applies only to the TLS fixture reached by the proxy.
    const context = await browser.newContext({
      viewport: { width, height }, colorScheme: theme, reducedMotion: 'reduce',
      ignoreHTTPSErrors: true,
    });
    const page = await context.newPage();
    page.setDefaultTimeout(20000);
    await page.goto(origin + '/login');
    await page.getByRole('heading', { name: 'Sign in to BuildTrace' }).waitFor();
    const skip = page.getByRole('link', { name: 'Skip to content' });
    await skip.focus();
    await page.keyboard.press('Enter');
    assert(await page.locator('#main-content').evaluate(element => element === document.activeElement));
    const email = page.getByLabel('Email address', { exact: true });
    const password = page.getByLabel('Password', { exact: true });
    await email.focus();
    await page.keyboard.press('Tab');
    assert(await password.evaluate(element => element === document.activeElement));
    await email.fill('owner@example.edu');
    await password.fill('BuildTrace-stage96-only-acceptance-2026!');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    const menu = page.locator('.account-menu > summary');
    await menu.waitFor();
    const mobileMenu = page.getByLabel('Open navigation', { exact: true });
    const mobile = await mobileMenu.isVisible();
    if (mobile) await mobileMenu.click();
    await page.getByRole('navigation', { name: mobile ? 'Mobile navigation' : 'Main navigation' })
      .getByRole('button', { name: 'Workspaces', exact: true }).click();
    await page.waitForURL('**/organizations');
    if (mobile) await mobileMenu.click();
    await page.getByRole('navigation', { name: mobile ? 'Mobile navigation' : 'Main navigation' })
      .getByRole('button', { name: 'Projects', exact: true }).click();
    await page.getByRole('link', { name: 'Synthetic campus inspection', exact: true }).click();
    const reportsUrl = await page.getByRole('link', { name: 'Project reports' }).getAttribute('href');
    await page.getByRole('navigation', { name: 'Project sections' })
      .getByRole('link', { name: 'Tasks', exact: true }).click();
    await page.getByRole('link', { name: 'Inspect the survey notes', exact: true }).click();
    await page.getByRole('heading', { name: 'Inspect the survey notes' }).waitFor();
    console.log(engine + ': project and task navigation passed');
    const taskUrl = page.url();
    // Follow the report route without reloading the in-memory authenticated session.
    await page.getByRole('link', { name: 'Project reports' }).click();
    await page.waitForURL(origin + reportsUrl);
    const reportReady = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download CSV' }).click();
    assert((await reportReady).suggestedFilename().endsWith('.csv'));
    console.log(engine + ': report download passed');
    await menu.click();
    const logout = page.getByRole('button', { name: 'Sign out', exact: true });
    await logout.waitFor();
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await logout.click();
    await page.getByRole('heading', { name: 'Sign in to BuildTrace' }).waitFor();
    await page.goto(origin + '/projects');
    await page.getByRole('heading', { name: 'Sign in to BuildTrace' }).waitFor();
    await page.reload();
    await page.getByRole('heading', { name: 'Sign in to BuildTrace' }).waitFor();
    await page.goto(taskUrl);
    await page.getByLabel('Email address', { exact: true }).fill('student@example.edu');
    await page.getByLabel('Password', { exact: true }).fill('BuildTrace-stage96-only-acceptance-2026!');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.getByRole('heading', { name: 'Inspect the survey notes' }).waitFor();
    console.log(engine + ': protected task resumed as assignee');
    await page.locator('summary').filter({ hasText: /^Evidence$/ }).click();
    await page.getByRole('button', { name: 'Submit evidence', exact: true }).click();
    const upload = page.getByRole('dialog');
    await upload.getByLabel('Work explanation').fill('Independent browser evidence fixture');
    await upload.locator('input[type=file]').setInputFiles({
      name: 'browser-fixture.txt', mimeType: 'text/plain', buffer: Buffer.from('Synthetic evidence\n'),
    });
    await upload.getByRole('button', { name: 'Submit evidence', exact: true }).click();
    await page.getByRole('heading', { name: 'Evidence inspection' }).waitFor();
    const evidenceReady = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download browser-fixture.txt' }).click();
    assert((await evidenceReady).suggestedFilename().endsWith('.txt'));
    console.log(JSON.stringify({ engine, width, height, theme, status: 'passed' }));
  } finally {
    await browser.close();
  }
}

async function main() {
  await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
  try {
    for (const [name, engine, width, height, theme] of [
      ['firefox', firefox, 390, 844, 'dark'],
      ['webkit', webkit, 1440, 900, 'light'],
    ]) {
      if (process.env.BUILDTRACE_STAGING_ENGINE && process.env.BUILDTRACE_STAGING_ENGINE !== name) continue;
      try {
        await sample(name, engine, width, height, theme);
      } catch (error) {
        console.error(name, error.message);
        process.exitCode = 1;
      }
    }
  } finally {
    for (const socket of sockets) socket.destroy();
    proxy.close();
  }
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });
