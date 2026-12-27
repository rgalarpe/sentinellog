import { Hono } from "hono";
import { createApiRoutes } from "./routes/apiRoutes.js";

const app = new Hono<{ Bindings: Env }>();

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

function applySecurityHeaders(headers: Headers): void {
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.set("Content-Security-Policy", CSP_HEADER);
}

// Block cross-origin browser state mutations on /api/* (CSRF hardening)
app.use("/api/*", async (c, next) => {
  const method = c.req.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    const origin = c.req.header("origin");
    if (origin) {
      let originHost = "";
      let reqHost = "";
      try {
        originHost = new URL(origin).host;
        reqHost = new URL(c.req.url).host;
      } catch {
        return c.json({ error: "Invalid Origin header" }, 403);
      }
      if (originHost !== reqHost) {
        return c.json({ error: "Cross-origin state mutation blocked" }, 403);
      }
    }
  }
  await next();
  applySecurityHeaders(c.res.headers);
});

// Mount same-origin API routes
app.route("/api", createApiRoutes());

// Fallback to Cloudflare Workers Static Assets (apps/web/dist SPA)
app.all("*", async (c) => {
  if (c.env.ASSETS) {
    const assetRes = await c.env.ASSETS.fetch(c.req.raw);
    const wrapped = new Response(assetRes.body, assetRes);
    applySecurityHeaders(wrapped.headers);
    return wrapped;
  }
  return c.json({ error: "Static assets binding not configured" }, 404);
});

app.onError((err, c) => {
  console.error(
    JSON.stringify({
      service: "sentinellog-edge-gateway",
      message: "unhandled error",
      error: err instanceof Error ? err.message : String(err),
      path: new URL(c.req.url).pathname,
    })
  );
  const res = c.json({ error: "Internal gateway error" }, 500);
  applySecurityHeaders(res.headers);
  return res;
});

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return app.fetch(request, env, ctx);
  },
} satisfies ExportedHandler<Env>;
