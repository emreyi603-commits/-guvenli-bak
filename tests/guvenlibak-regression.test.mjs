import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync(new URL("../index.html", import.meta.url), "utf8");

function extractFunction(name) {
  const start = html.indexOf("function " + name + "(");
  assert.notEqual(start, -1, "Function not found: " + name);
  const open = html.indexOf("{", start);
  let depth = 0;
  let quote = null;
  let escaped = false;
  for (let i = open; i < html.length; i++) {
    const ch = html[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "\`") { quote = ch; continue; }
    if (ch === "{") depth++;
    if (ch === "}") {\n      depth--;\n      if (depth === 0) return html.slice(start, i + 1);\n    }
  }
  throw new Error("Unclosed function: " + name);
}

const declarations = [
  'const REDIRECT_KEYS = new Set(["url","u","redirect","redirect_url","redirect_uri","next","return","returnurl","continue","target","dest","destination","to"]);',
  extractFunction("normalizeCandidate"),
  extractFunction("extractUrls"),
  'const BRAND_DOMAINS = ["google.com","microsoft.com","apple.com","paypal.com","amazon.com","facebook.com","instagram.com","whatsapp.com","netflix.com"];',
  extractFunction("inspect"),
  "globalThis.api = { normalizeCandidate, extractUrls, inspect };"
].join("\n");
const context = { URL, Set };
vm.runInNewContext(declarations, context);
const { normalizeCandidate, extractUrls, inspect } = context.api;

test("scheme olmadan yazılan alan adını HTTPS olarak algılar", () => {
  assert.equal(normalizeCandidate("example.com"), "https://example.com/");
  assert.deepEqual(Array.from(extractUrls("Buna bak: example.com")), ["https://example.com/"]);
});

test("yaygın yönlendirme parametresindeki hedefi ayrıca çıkarır", () => {
  const urls = extractUrls("https://short.example/?redirect=https%3A%2F%2Fevil.example%2Flogin");
  assert.ok(urls.includes("https://short.example/?redirect=https%3A%2F%2Fevil.example%2Flogin"));
  assert.ok(urls.includes("https://evil.example/login"));
});

test("marka taklidi olabilecek alan adı için uyarı üretir", () => {
  const result = inspect("Lütfen giriş yap: https://paypal-login.example");
  assert.match(result.detail, /markasını taklit/i);
});

test("şifre ve aciliyet baskısı içeren mesajı işaretler", () => {
  const result = inspect("Acil! Şifreniz askıya alınacak, hemen giriş yap ve doğrula.");
  assert.equal(result.level, "DİKKAT: Şüpheli işaretler bulundu");
  assert.match(result.detail, /Hesap veya şifre tehdidi/);
  assert.match(result.detail, /Acele ettirme/);
});

test("boş girdiyi açıkça bildirir", () => {
  assert.equal(inspect("   ").level, "İçerik girilmedi");
});

test("zararsız görünen metinde kesin güvenli iddiası kurmaz", () => {
  const result = inspect("Merhaba, yarın görüşürüz.");
  assert.equal(result.level, "Belirgin bir risk işareti bulunamadı");
  assert.match(result.detail, /güvenli olduğu anlamına gelmez/i);
});
