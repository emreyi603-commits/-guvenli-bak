import test, { before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import { chromium } from "playwright";

const html = fs.readFileSync(new URL("../index.html", import.meta.url), "utf8");
let server;
let browser;
let baseUrl;

before(async () => {
  server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch({ headless: true });
});

after(async () => {
  await browser?.close();
  await new Promise((resolve, reject) =>
    server?.close((error) => error ? reject(error) : resolve())
  );
});

let page;
beforeEach(async () => {
  page = await browser.newPage();
  await page.route("**/functions/v1/check-url", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        checked: true,
        matched: false,
        message: "Threat.live kayıtlarında eşleşme bulunamadı. Bu, bağlantının güvenli olduğunu kanıtlamaz.",
        categories: [],
        provider: "Threat.live"
      })
    });
  });
  await page.goto(baseUrl);
});

afterEach(async () => {
  await page?.close();
});

test("şüpheli mesajı tarayıcıda uyarı olarak gösterir", async () => {
  await page.locator("#message").fill("Acil! Şifreniz askıya alınacak, hemen giriş yap ve doğrula.");
  await page.locator("#check").click();
  const result = page.locator("#messageResult");
  await result.waitFor({ state: "visible" });
  await assert.doesNotReject(() => result.getByText(/DİKKAT: Şüpheli işaretler bulundu/).waitFor());
  await assert.doesNotReject(() => result.getByText(/Hesap veya şifre tehdidi/).waitFor());
});

test("QR metni elle girildiğinde bağlantı kontrolünü çalıştırır", async () => {
  await page.locator("#qrText").fill("https://example.com");
  await page.locator("#checkQr").click();
  const result = page.locator("#qrResult");
  await result.waitFor({ state: "visible" });
  await result.getByText(/Threat.live kayıtlarında eşleşme bulunamadı/).waitFor();
});

test("QR kamera desteklenmediğinde elle giriş açıklaması verir", async () => {
  await page.addInitScript(() => {
    delete window.BarcodeDetector;
  });
  await page.reload();
  let dialogMessage = "";
  page.once("dialog", async (dialog) => {
    dialogMessage = dialog.message();
    await dialog.accept();
  });
  await page.locator("#camera").click();
  await page.waitForTimeout(100);
  assert.match(dialogMessage, /QR taramayı desteklemiyor/);
});

test("kamera QR kodunu algılar, bağlantıyı kontrol eder ve kamerayı kapatır", async () => {
  await page.addInitScript(() => {
    let detected = false;
    window.BarcodeDetector = class {
      constructor(options) {
        window.__barcodeFormats = options.formats;
      }
      async detect() {
        if (detected) return [];
        detected = true;
        return [{ rawValue: "https://example.com" }];
      }
    };
    const tracks = [{ stopped: false, stop() { this.stopped = true; } }];
    window.__cameraTracks = tracks;
    Object.defineProperty(navigator, "mediaDevices", {
      configurable: true,
      value: {
        async getUserMedia(constraints) {
          window.__cameraConstraints = constraints;
          return {
            getTracks: () => tracks,
          };
        },
      },
    });
    let assignedStream = null;
    Object.defineProperty(HTMLMediaElement.prototype, "srcObject", {
      configurable: true,
      get() { return assignedStream; },
      set(value) { assignedStream = value; },
    });
    HTMLMediaElement.prototype.play = async function () {};
    window.requestAnimationFrame = (callback) => setTimeout(callback, 0);
    window.cancelAnimationFrame = (id) => clearTimeout(id);
  });

  await page.reload();
  await page.locator("#camera").click();
  await page.locator("#qrText").waitFor();
  await page.waitForFunction(() => document.querySelector("#qrText").value === "https://example.com");
  await page.locator("#qrResult").getByText(/Threat.live kayıtlarında eşleşme bulunamadı/).waitFor();
  assert.deepEqual(await page.evaluate(() => window.__barcodeFormats), ["qr_code"]);
  assert.equal(await page.evaluate(() => window.__cameraConstraints.video.facingMode), "environment");
  assert.equal(await page.evaluate(() => window.__cameraTracks[0].stopped), true);
  assert.equal(await page.locator("#stop").isDisabled(), true);
  assert.equal(await page.locator("#camera").isDisabled(), false);
});
