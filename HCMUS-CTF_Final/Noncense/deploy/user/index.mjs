import express from "express";
import puppeteer from "puppeteer";

const PORT = "31337";

const app = express();

app.post("/visit/:id", async (req, res) => {
  try {
    const id = req.params.id;
    if (!/^[A-Za-z0-9]+$/.test(id)) {
      return res.status(403).send('Access denied');
    }

    const browser = await puppeteer.launch({
      headless: 'new',
      executablePath: '/usr/bin/chromium',
      args: [
        '--no-sandbox',
        '--disable-dev-shm-usage',
        '--disable-setuid-sandbox',
        '--disable-gpu',
        '--js-flags="--noexpose_wasm,--jitless"',
        '--incognito'
      ]
    });

    const url = `http://main:8001/`;

    const page = await browser.newPage();
    await page.goto(url, { waitUntil: 'networkidle0' });

    await page.setCookie({
      name: 'FLAG',
      value: process.env.FLAG || 'FAKE_FLAG',
      httpOnly: true,
      sameSite: 'Lax'
    });

    let navigationBlocked = false;
    page.on('framenavigated', async frame => {
      try {
        const frameUrl = new URL(frame.url(), page.url());
        if (frameUrl.hostname !== 'main') {
          navigationBlocked = true;
          await page.close();
          await browser.close();
        }
      } catch (e) {
        navigationBlocked = true;
        await page.close();
        await browser.close();
      }
    });
    await page.setRequestInterception(true);
    page.on('request', req => {
      if (req.isNavigationRequest() && req.frame() === page.mainFrame() && !req.url().startsWith(url)) {
        req.abort('aborted');
      } else {
        req.continue();
      }
    });

    await page.goto(url + `script/${id}`, { waitUntil: 'networkidle0', timeout: 2000 });
    if (navigationBlocked) {
      await browser.close();
      return res.status(403).send('Navigation to non-app detected');
    }
    await browser.close();
    res.status(200).send('Page visited successfully');
  } catch (err) {
    await browser.close();
    console.error(err);
    res.status(500).send('Page visit failed');
  }
});

app.listen(PORT);