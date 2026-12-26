import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync(new URL("../index.html", import.meta.url), "utf8");

function extractFunction(name, nextName) {
  const start = html.indexOf("function " + name + "(");
  assert.notEqual(start, -1, "Function not found: " + name);
  const end = nextName === "checkThreat"
    ? html.indexOf('const SUPABASE_URL=', start + 1)
    : html.indexOf("function " + nextName + "(", start + 1);
  assert.notEqual(end, -1, "Next function not found after: " + name);
  return html.slice(start, end).trim();
}

const declarations = [
  'const REDIRECT_KEYS = new Set(["url","u","redirect","redirect_url","redirect_uri","next","return","returnurl","continue","target","dest","destination","to"]);',
  extractFunction("normalizeCandidate", "extractUrls"),
  extractFunction("extractUrls", "inspect"),
  'const BRAND_DOMAINS = ["google.com","microsoft.com","apple.com","paypal.com","amazon.com","facebook.com","instagram.com","whatsapp.com","netflix.com"];',
  extractFunction("inspect", "checkThreat"),
  html.slice(html.indexOf("const SENSITIVE_QUERY_KEY="), html.indexOf("async function checkThreat(")),
  "globalThis.api = { normalizeCandidate, extractUrls, inspect, sanitizeUrlForThreatCheck };"
].join("\n");
const context = { URL, Set };
vm.runInNewContext(declarations, context);
const { normalizeCandidate, extractUrls, inspect, sanitizeUrlForThreatCheck } = context.api;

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
  assert.match(result.detail, /marka adını taklit ediyor olabilir/i);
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


test("IP adresi kullanan bağlantıyı şüpheli işaretler", () => {
  const result = inspect("Kontrol et: https://192.0.2.1/login");
  assert.match(result.detail, /IP adresi kullanan bağlantı/);
});

test("HTTPS kullanmayan bağlantıyı işaretler", () => {
  const result = inspect("Kontrol et: http://example.com/login");
  assert.match(result.detail, /HTTPS kullanmayan bağlantı/);
});

test("benzer karakterli uluslararası alan adını dikkat uyarısıyla işaretler", () => {
  const result = inspect("Giriş: https://раypal.com");
  assert.match(result.detail, /Uluslararası\/benzer karakter içeren alan adı/);
});

test("Threat.live öncesi hassas sorgu değerlerini maskeler", () => {
  const safe = sanitizeUrlForThreatCheck("https://example.com/login?token=abc123&campaign=spring&email=user%40example.com#private");
  const parsed = new URL(safe);
  assert.equal(parsed.searchParams.get("token"), "[REDACTED]");
  assert.equal(parsed.searchParams.get("email"), "[REDACTED]");
  assert.equal(parsed.searchParams.get("campaign"), "spring");
  assert.equal(parsed.hash, "");
});

test("Threat.live öncesi URL kullanıcı adı ve parolasını kaldırır", () => {
  const safe = sanitizeUrlForThreatCheck("https://alice:secret@example.com/account");
  const parsed = new URL(safe);
  assert.equal(parsed.username, "");
  assert.equal(parsed.password, "");
});
