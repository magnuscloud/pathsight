// Renders every NN-*.html mockup to a PNG next to it. Usage: node render.cjs
const { chromium } = require('playwright');
const fs = require('fs'), path = require('path');
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2 });
  for (const f of fs.readdirSync(__dirname).filter((f) => /^\d\d-.*\.html$/.test(f))) {
    await p.goto('file://' + path.join(__dirname, f));
    await p.screenshot({ path: path.join(__dirname, f.replace('.html', '.png')), fullPage: true });
    console.log(f);
  }
  await b.close();
})();
