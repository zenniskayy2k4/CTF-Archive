const puppeteer = require('puppeteer-core');
const { createClient } = require('redis');

const INTERNAL_URL = process.env.INTERNAL_URL || 'http://localhost:8001';
const ADMIN_USER = 'admin';
let adminPassword = null;

const fs = require('fs');
try {
  const creds = fs.readFileSync('/tmp/admin_creds.txt', 'utf8').trim();
  adminPassword = creds.split(':')[1];
} catch {}

async function waitForCreds() {
  while (!adminPassword) {
    try {
      const creds = fs.readFileSync('/tmp/admin_creds.txt', 'utf8').trim();
      adminPassword = creds.split(':')[1];
    } catch {
      await new Promise(r => setTimeout(r, 1000));
    }
  }
}

function toInternalUrl(externalUrl) {
  try {
    const parsed = new URL(externalUrl);
    const internal = new URL(INTERNAL_URL);
    parsed.hostname = internal.hostname;
    parsed.port = internal.port;
    parsed.protocol = internal.protocol;
    return parsed.toString();
  } catch {
    return externalUrl;
  }
}

async function visitUrl(browser, url) {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  try {
    const internalVisitUrl = toInternalUrl(url);

    await page.goto(`${INTERNAL_URL}/login`, { waitUntil: 'networkidle2', timeout: 10000 });
    await page.type('input[name="username"]', ADMIN_USER);
    await page.type('input[name="password"]', adminPassword);
    await Promise.all([
      page.click('button[type="submit"]'),
      page.waitForNavigation({ waitUntil: 'networkidle2', timeout: 10000 })
    ]);

    await new Promise(r => setTimeout(r, 8000));

    await page.goto(internalVisitUrl, { waitUntil: 'networkidle2', timeout: 15000 });
    await new Promise(r => setTimeout(r, 5000));
  } catch (e) {
    console.error(`Bot error visiting ${url}: ${e.message}`);
  } finally {
    await page.close().catch(() => {});
    await ctx.close().catch(() => {});
  }
}

async function main() {
  await waitForCreds();

  const redisClient = createClient({ url: process.env.REDIS_URL || 'redis://localhost:6379' });
  await redisClient.connect();

  const browser = await puppeteer.launch({
    headless: 'new',
    executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || '/usr/bin/chromium',
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      '--disable-gpu'
    ]
  });

  console.log('Bot ready, polling visit queue...');

  while (true) {
    try {
      const item = await redisClient.brPop('visit_queue', 5);
      if (item) {
        const task = JSON.parse(item.element);
        console.log(`Visiting: ${task.url}`);
        await visitUrl(browser, task.url);
        console.log(`Done: ${task.url}`);
      }
    } catch (e) {
      console.error(`Queue error: ${e.message}`);
      await new Promise(r => setTimeout(r, 2000));
    }
  }
}

main().catch(console.error);
