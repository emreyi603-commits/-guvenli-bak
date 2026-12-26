import { withSupabase } from "npm:@supabase/server@1";
// Best-effort per-isolate throttle. Use a shared store (for example Redis) for
// a strict global limit across Edge Function instances.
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
    new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, "Content-Type": "application/json" } });
  if (req.method !== "POST") return json({ error: "Yalnızca POST isteği kabul edilir." }, 405);
  if (isRateLimited(req)) return json({ error: "Çok sık kontrol isteği gönderildi. Bir dakika sonra tekrar deneyin.", retryable: true }, 429);
  const apiKey = Deno.env.get("THREAT_LIVE_API_KEY");
  if (!apiKey) return json({ error: "Tehdit kontrol hizmeti yapılandırılmamış." }, 503);
  try {
    const body = await req.json();
    const rawUrl = typeof body?.url === "string" ? body.url.trim() : "";
    if (!rawUrl || rawUrl.length > 2048) return json({ error: "Geçerli bir bağlantı girin (en fazla 2048 karakter)." }, 400);
    let parsed: URL;
    try { parsed = new URL(rawUrl); } catch { return json({ error: "Bağlantı biçimi geçersiz." }, 400); }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return json({ error: "Yalnızca HTTP veya HTTPS bağlantıları kontrol edilir." }, 400);
    if (parsed.username || parsed.password) return json({ error: "Kullanıcı bilgisi içeren bağlantılar kabul edilmez." }, 400);
    const endpoint = new URL("https://feed.threat.live/v1/lookup/url");
    endpoint.searchParams.set("u", parsed.href);
    const upstream = await fetch(endpoint, { method: "GET", headers: { Authorization: `Bearer ${apiKey}`, Accept: "application/json" } });
    if (!upstream.ok) {
      const retryable = upstream.status === 429 || upstream.status >= 500;
      return json({ error: upstream.status === 401 ? "Threat.live API anahtarı geçersiz veya iptal edilmiş." : "Tehdit kontrol hizmetinden yanıt alınamadı.", retryable, provider: "Threat.live" }, upstream.status === 429 ? 429 : 502);
    }
    const result = await upstream.json();
    if (typeof result?.listed !== "boolean") return json({ error: "Tehdit kontrol hizmetinden beklenmeyen yanıt alındı.", retryable: true, provider: "Threat.live" }, 502);
    return json({ checked: true, matched: result.listed, message: result.listed ? "Bu bağlantı Threat.live tehdit kayıtlarında bulundu. Açmayın." : "Threat.live kayıtlarında eşleşme bulunamadı. Bu, bağlantının güvenli olduğunu kanıtlamaz.", checkedAt: new Date().toISOString(), provider: "Threat.live", categories: Array.isArray(result.categories) ? result.categories : [] });
  } catch { return json({ error: "İstek işlenemedi. Bağlantıyı kontrol edip yeniden deneyin." }, 400); }
});
export default {
  fetch: (req: Request) => req.method === "OPTIONS"
    ? Promise.resolve(new Response("ok", { headers: corsHeaders }))
    : securedHandler(req),
};
