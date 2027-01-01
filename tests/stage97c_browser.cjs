// The proxy connects only the two synthetic HTTPS origins to disposable loopback ingress.
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require(process.env.BUILDTRACE_STAGING_PLAYWRIGHT);

const port = Number(process.argv[2]);
const site = 'https://pages.buildtrace.example';
const capabilities = 'https://buildtrace.example/api/v1/capabilities';
const fixture = JSON.parse(fs.readFileSync(0, 'utf8'));
const artifacts = path.resolve(__dirname, '../.test-tmp/stage97c-browser');
const proxy = http.createServer((_, response) => response.writeHead(403).end());
const sockets = new Set();
proxy.on('connect', (request, client, head) => {
  if (!['buildtrace.example:443', 'pages.buildtrace.example:443'].includes(request.url)) {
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

async function run() {
  fs.mkdirSync(artifacts, { recursive: true });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  const browser = await chromium.launch({
    executablePath: process.env.BUILDTRACE_STAGING_CHROMIUM || undefined,
    proxy: { server: `http://127.0.0.1:${proxy.address().port}` },
    timeout: 15000,
  });
  try {
    for (const [index, [size, width, height]] of [
      ['desktop', 1440, 900], ['tablet', 768, 1024], ['mobile', 390, 844],
    ].entries()) {
      const context = await browser.newContext({
        viewport: { width, height }, colorScheme: 'light', ignoreHTTPSErrors: true,
      });
      try {
        const page = await context.newPage();
        page.setDefaultTimeout(12000);
        if (index === 0) {
          await page.route(capabilities, async (route) => {
            await new Promise((resolve) => setTimeout(resolve, 350));
            await route.abort();
          }, { times: 1 });
        }
        await page.goto(site + fixture.paths[index], { waitUntil: 'domcontentloaded' });
        if (index === 0) {
          await page.getByText('Starting the application service.', { exact: false }).waitFor();
          await page.getByRole('button', { name: 'Try again' }).click();
        }
        await page.getByRole('heading', { name: 'Sign in to BuildTrace' }).waitFor();
        await page.getByRole('link', { name: 'Skip to content' }).focus();
        await page.keyboard.press('Enter');
        assert.equal(await page.evaluate(() => document.activeElement.id), 'main-content');
        assert.equal(await page.getByRole('link', { name: 'Create an account' }).count(), 0);
        await page.getByLabel('Email address').fill(fixture.email);
        await page.getByLabel('Password', { exact: true }).fill(fixture.password);
        await page.getByRole('button', { name: 'Sign in', exact: true }).click();
        await page.getByRole('heading', {
          name: ['Synthetic academic project', 'Synthetic corporate project', 'Synthetic coordination'][index],
          exact: true,
        }).waitFor();
        assert.equal(await page.getByRole('button', { name: 'Notifications' }).count(), 0);
        assert.equal(await page.getByRole('link', { name: 'Review queue' }).count(), 0);
        assert.equal(await page.getByRole('link', { name: 'Development' }).count(), 0);
        await page.getByText('Real application services with synthetic data.', { exact: true }).waitFor();
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
        await page.screenshot({ path: path.join(artifacts, `${size}-light.png`) });
        await page.getByRole('button', { name: 'Use dark theme' }).click();
        assert.equal(await page.locator(':root').getAttribute('data-theme'), 'dark');
        await page.screenshot({ path: path.join(artifacts, `${size}-dark.png`) });
        if (index === 0) {
          await page.getByRole('link', { name: 'Project reports' }).click();
          await page.getByRole('heading', { name: 'Project reports', exact: true }).waitFor();
          assert.equal(await page.getByRole('option', { name: 'Evidence submissions' }).count(), 0);
        }
      } finally {
        await context.close();
      }
    }
  } finally {
    await browser.close();
  }
  console.log('Three Chromium journeys passed through separate HTTPS origins. Six screenshots saved.');
}

run().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
}).finally(() => {
  for (const socket of sockets) socket.destroy();
  proxy.close();
});
