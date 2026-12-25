const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const json = (body: Record<string, unknown>, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });

  if (req.method !== "POST") {
    return json({ error: "Yalnızca POST isteği kabul edilir." }, 405);
  }

  const apiKey = Deno.env.get("GOOGLE_WEB_RISK_API_KEY");
  if (!apiKey) {
    return json({ error: "Tehdit kontrol hizmeti yapılandırılmamış." }, 503);
  }

  try {
    const body = await req.json();
    const rawUrl = typeof body?.url === "string" ? body.url.trim() : "";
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

    const endpoint = new URL("https://webrisk.googleapis.com/v1/uris:search");
    endpoint.searchParams.set("uri", parsed.href);
    endpoint.searchParams.append("threatTypes", "MALWARE");
    endpoint.searchParams.append("threatTypes", "SOCIAL_ENGINEERING");
    endpoint.searchParams.append("threatTypes", "UNWANTED_SOFTWARE");
    endpoint.searchParams.set("key", apiKey);

    const upstream = await fetch(endpoint, { method: "GET" });
    if (!upstream.ok) {
      return json({ error: "Tehdit kontrol hizmetinden yanıt alınamadı.", retryable: upstream.status >= 500 }, 502);
    }

    const result = await upstream.json();
    const matched = Boolean(result?.threat);
    return json({
      checked: true,
      matched,
      message: matched
        ? "Bu bağlantı, bilinen çevrimiçi tehditlerle eşleşti. Açmayın."
        : "Kontrol sırasında bilinen bir eşleşme bulunamadı. Bu, bağlantının güvenli olduğunu kanıtlamaz.",
      checkedAt: new Date().toISOString(),
      provider: "Google Web Risk",
    });
  } catch {
    return json({ error: "İstek işlenemedi. Bağlantıyı kontrol edip yeniden deneyin." }, 400);
  }
});