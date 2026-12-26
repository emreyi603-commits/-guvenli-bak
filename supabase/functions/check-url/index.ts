import { withSupabase } from "npm:@supabase/server@1";

// Best-effort per-isolate throttle; use a shared store for a strict global limit.
const rateBuckets = new Map<string, number[]>();
const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 20;

function isRateLimited(req: Request): boolean {
  const ip = req.headers.get("cf-connecting-ip") || "unknown";
  const now = Date.now();
  const recent = (rateBuckets.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
  if (recent.length >= RATE_MAX) {
    rateBuckets.set(ip, recent);
    return true;
  }
  recent.push(now);
  rateBuckets.set(ip, recent);
  if (rateBuckets.size > 2000) {
    for (const [key, values] of rateBuckets) {
      if (!values.some((t) => now - t < RATE_WINDOW_MS)) rateBuckets.delete(key);
    }
  }
  return false;
}

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const securedHandler = withSupabase({ auth: "publishable" }, async (req: Request) => {
  const json = (body: Record<string, unknown>, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });

  if (req.method !== "POST") {
    return json({ error: "Yalnızca POST isteği kabul edilir." }, 405);
  }
  if (isRateLimited(req)) {
    return json({
      error: "Çok sık kontrol isteği gönderildi. Bir dakika sonra tekrar deneyin.",
      retryable: true,
    }, 429);
  }

  const apiKey = Deno.env.get("THREAT_LIVE_API_KEY");
  if (!apiKey) {
    console.error("[check-url] THREAT_LIVE_API_KEY tanımlı değil.");
    return json({ error: "Tehdit kontrol hizmeti yapılandırılmamış." }, 503);
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch (error) {
    console.warn("[check-url] İstek gövdesi JSON olarak okunamadı.", {
      message: error instanceof Error ? error.message : "Bilinmeyen hata",
    });
    return json({ error: "İstek gövdesi geçerli JSON değil." }, 400);
  }

  const rawUrl =
    typeof body === "object" && body !== null && "url" in body &&
      typeof body.url === "string"
      ? body.url.trim()
      : "";

  if (!rawUrl || rawUrl.length > 2048) {
    return json({ error: "Geçerli bir bağlantı girin (en fazla 2048 karakter)." }, 400);
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return json({ error: "Bağlantı biçimi geçersiz." }, 400);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return json({ error: "Yalnızca HTTP veya HTTPS bağlantıları kontrol edilir." }, 400);
  }
  if (parsed.username || parsed.password) {
    return json({ error: "Kullanıcı bilgisi içeren bağlantılar kabul edilmez." }, 400);
  }

  const endpoint = new URL("https://feed.threat.live/v1/lookup/url");
  endpoint.searchParams.set("u", parsed.href);

  let upstream: Response;
  try {
    upstream = await fetch(endpoint, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(10_000),
    });
  } catch (error) {
    console.error("[check-url] Threat.live bağlantı hatası.", {
      name: error instanceof Error ? error.name : "UnknownError",
      message: error instanceof Error ? error.message : "Bilinmeyen hata",
    });
    return json({
      error: "Tehdit kontrol hizmetine ulaşılamadı.",
      retryable: true,
      provider: "Threat.live",
    }, 502);
  }

  if (!upstream.ok) {
    console.error("[check-url] Threat.live HTTP yanıtı başarısız.", {
      status: upstream.status,
    });
    if (upstream.status === 401 || upstream.status === 403) {
      return json({
        error: "Threat.live API anahtarı geçersiz veya erişim yetkisi yok.",
        provider: "Threat.live",
      }, 502);
    }
    return json({
      error: "Tehdit kontrol hizmetinden yanıt alınamadı.",
      retryable: upstream.status === 429 || upstream.status >= 500,
      provider: "Threat.live",
    }, upstream.status === 429 ? 429 : 502);
  }

  let result: unknown;
  try {
    result = await upstream.json();
  } catch (error) {
    console.error("[check-url] Threat.live JSON yanıtı okunamadı.", {
      message: error instanceof Error ? error.message : "Bilinmeyen hata",
    });
    return json({
      error: "Tehdit kontrol hizmetinden geçersiz yanıt alındı.",
      retryable: true,
      provider: "Threat.live",
    }, 502);
  }

  if (
    typeof result !== "object" ||
    result === null ||
    !("listed" in result) ||
    typeof result.listed !== "boolean"
  ) {
    console.error("[check-url] Threat.live yanıt şeması beklenenden farklı.");
    return json({
      error: "Tehdit kontrol hizmetinden beklenmeyen yanıt alındı.",
      retryable: true,
      provider: "Threat.live",
    }, 502);
  }

  return json({
    checked: true,
    matched: result.listed,
    message: result.listed
      ? "Bu bağlantı Threat.live tehdit kayıtlarında bulundu. Açmayın."
      : "Threat.live kayıtlarında eşleşme bulunamadı. Bu, bağlantının güvenli olduğunu kanıtlamaz.",
    checkedAt: new Date().toISOString(),
    provider: "Threat.live",
    categories:
      "categories" in result && Array.isArray(result.categories)
        ? result.categories
        : [],
  });
});

export default {
  fetch: (req: Request) =>
    req.method === "OPTIONS"
      ? Promise.resolve(new Response("ok", { headers: corsHeaders }))
      : securedHandler(req),
};
