// Pruebas automáticas: si alguna falla, GitHub NO publica la nueva versión.
const { test, expect } = require('@playwright/test');
const PIN = '482915';

async function typePin(page, pin) {
  for (const d of pin) await page.click(`#pad [data-k="${d}"]`);
}
async function setup(page) {
  await page.goto('/index.html');
  await expect(page.locator('#lock h2')).toHaveText('Crea tu PIN');
  await typePin(page, PIN);
  await expect(page.locator('#lock h2')).toHaveText('Confirma tu PIN');
  await typePin(page, PIN);
  await expect(page.locator('#app')).toBeVisible();
  await expect(page.locator('#obI')).toBeVisible();
  await page.fill('#obI', '1400000');
  await page.fill('#obD', '776000');
  await page.click('#ok');
  await expect(page.locator('#sheet')).toBeHidden();
}
async function mov(page, { tipo, monto, cat, cuenta = 'banco', dest }) {
  await page.click('#fab');
  await page.click(`#tp [data-k="${tipo}"]`);
  await page.fill('#mm', String(monto));
  if (cat) await page.selectOption('#mc', cat);
  await page.selectOption('#mcta', cuenta);
  if (dest) await page.selectOption('#mdst', dest);
  await page.click('#ok');
  await expect(page.locator('#sheet')).toBeHidden();
}
const totales = page => page.evaluate(() => window.__mf.totales());

let errors;
test.beforeEach(async ({ page }) => {
  errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('dialog', d => d.accept());
});
test.afterEach(async () => { expect(errors, 'errores de JavaScript').toEqual([]); });

test('rechaza PIN débil y PIN que no coincide', async ({ page }) => {
  await page.goto('/index.html');
  await typePin(page, '123456');
  await expect(page.locator('#lerr')).toContainText('fácil');
  await typePin(page, PIN);
  await expect(page.locator('#lock h2')).toHaveText('Confirma tu PIN');
  await typePin(page, '999990');
  await expect(page.locator('#lerr')).toContainText('no coinciden');
});

test('el código no trae datos personales precargados', async ({ page }) => {
  const src = await (await page.request.get('/app.js')).text();
  for (const n of ['1400000', '776000', '376000']) expect(src).not.toContain(n);
});

test('cuentas, movimientos, deuda y préstamos cuadran', async ({ page }) => {
  await setup(page);
  await page.click('#tabs [data-t="cuentas"]');
  await page.click('[data-cta="banco"]');
  await page.fill('#cn', 'Bancolombia');
  await page.fill('#cs', '1400000');
  await page.click('#ok');
  await mov(page, { tipo: 'salida', monto: 25000, cat: 'Salidas y comida' });
  await mov(page, { tipo: 'salida', monto: 400000, cat: 'Abono deuda' });
  await mov(page, { tipo: 'transferencia', monto: 100000, dest: 'ahorro' });
  await mov(page, { tipo: 'transferencia', monto: 50000, dest: 'efectivo' });
  await page.click('#tabs [data-t="patri"]');
  await page.click('#addPre'); await page.fill('#pp', 'Juan'); await page.fill('#pm', '100000'); await page.click('#ok');
  await page.click('[data-pre]'); await page.fill('#rm', '40000'); await page.click('#ok');
  const t = await totales(page);
  expect(t).toMatchObject({ disp: 815000, aho: 100000, cob: 60000, deu: 376000 });
});

test('los datos quedan cifrados, persisten y piden PIN', async ({ page }) => {
  await setup(page);
  await page.click('#tabs [data-t="cuentas"]');
  await page.click('[data-cta="banco"]');
  await page.fill('#cn', 'MiBancoSecreto'); await page.fill('#cs', '777000'); await page.click('#ok');
  await page.waitForTimeout(500);
  const raw = await page.evaluate(() => localStorage.getItem('mf.vault'));
  expect(raw).toBeTruthy();
  expect(raw).not.toContain('MiBancoSecreto');
  expect(raw).not.toContain('777000');
  await page.reload();
  await expect(page.locator('#lock h2')).toHaveText('Mis Finanzas');
  await typePin(page, '111112');
  await expect(page.locator('#lerr')).toContainText('incorrecto');
  await typePin(page, PIN);
  await expect(page.locator('#app')).toBeVisible();
  expect((await totales(page)).disp).toBe(777000);
});

test('si una copia se daña, se recupera sola', async ({ page }) => {
  await setup(page);
  await page.click('#tabs [data-t="cuentas"]');
  await page.click('[data-cta="banco"]'); await page.fill('#cs', '500000'); await page.click('#ok');
  await page.waitForTimeout(500);
  // daña la copia espejo
  await page.evaluate(() => { const v = JSON.parse(localStorage.getItem('mf.vault')); v.ct = 'AAAA' + v.ct.slice(4); localStorage.setItem('mf.vault', JSON.stringify(v)); });
  await page.reload(); await typePin(page, PIN);
  await expect(page.locator('#app')).toBeVisible();
  expect((await totales(page)).disp).toBe(500000);
  // daña ambas copias: debe recuperar del punto de restauración
  await page.evaluate(async () => {
    localStorage.setItem('mf.vault', '{basura');
    await new Promise(r => { const q = indexedDB.open('misfinanzas', 1); q.onsuccess = () => { const tx = q.result.transaction('kv', 'readwrite'); tx.objectStore('kv').delete('vault'); tx.oncomplete = r; }; });
  });
  await page.reload(); await typePin(page, PIN);
  await expect(page.locator('#app')).toBeVisible();
  expect((await totales(page)).disp).toBe(500000);
});

test('datos raros o viejos no rompen la app', async ({ page }) => {
  await page.goto('/index.html');
  await page.evaluate(() => localStorage.setItem('misfinanzas.v1', JSON.stringify({
    cuentas: [{ id: 'x', nombre: '<img src=x onerror=alert(1)>', tipo: 'raro', saldoInicial: '12abc' }, null],
    movs: [{ tipo: 'salida', monto: -5 }, { tipo: 'entrada', monto: 1000, cuenta: 'x', fecha: 'mal', categoria: 'Nope' }, 'basura'],
    presupuesto: null, deuda: { total: 'mucho', plan: { 'xx': 5 } }
  })));
  await page.reload();
  await typePin(page, PIN);
  await expect(page.locator('#lock h2')).toHaveText('Confirma tu PIN');
  await typePin(page, PIN);
  await expect(page.locator('#app')).toBeVisible();
  for (const t of ['inicio', 'movs', 'pres', 'cuentas', 'patri']) {
    await page.click(`#tabs [data-t="${t}"]`);
    await expect(page.locator('.err-card')).toHaveCount(0);
  }
  expect(await page.locator('img[src="x"]').count()).toBe(0);
  expect((await totales(page)).disp).toBe(1000);
});

test('copia cifrada: exportar y restaurar en otro teléfono', async ({ page, browser }) => {
  await setup(page);
  await page.click('#tabs [data-t="cuentas"]');
  await page.click('[data-cta="banco"]'); await page.fill('#cs', '321000'); await page.click('#ok');
  await mov(page, { tipo: 'salida', monto: 21000, cat: 'Gasolina' });
  await page.click('#tabs [data-t="cuentas"]');
  const [dl] = await Promise.all([page.waitForEvent('download'), page.click('#exp')]);
  const file = await dl.path();
  const txt = require('fs').readFileSync(file, 'utf8');
  expect(txt).not.toContain('Gasolina');
  // "teléfono nuevo"
  const ctx2 = await browser.newContext(); const p2 = await ctx2.newPage();
  p2.on('pageerror', e => errors.push(e.message));
  await p2.goto('/index.html');
  await p2.click('#haveBackup');
  await p2.setInputFiles('#fileIn', file);
  await expect(p2.locator('#lock h2')).toHaveText('PIN de la copia');
  await typePin(p2, '000001');
  await expect(p2.locator('#lerr')).toContainText('incorrecto');
  await typePin(p2, PIN);
  await expect(p2.locator('#app')).toBeVisible();
  expect((await p2.evaluate(() => window.__mf.totales())).disp).toBe(300000);
  await ctx2.close();
});
