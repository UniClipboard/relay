export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.headers.get("Host") !== url.host) return new Response(null, { status: 421 });
    if (url.pathname !== "/api/relay/v2/keys/verify" ||
        request.method !== "POST" ||
        request.headers.get("Authorization") !== "Bearer test-cloud-secret") {
      return new Response(null, { status: 401 });
    }
    const body = await request.json();
    if (!/^[a-f0-9]{64}$/.test(body.key_hash ?? "")) return new Response(null, { status: 400 });
    if (!body.reservation) return Response.json({ allowed: true });
    if (body.reservation.bytes === 1024) {
      return Response.json({ error: "monthly_quota_exceeded" }, {
        status: 429,
        headers: { "Retry-After": "600" },
      });
    }
    return Response.json({ reserved: true });
  },
};
