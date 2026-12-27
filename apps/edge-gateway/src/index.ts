import { Hono } from "hono";
import { createApiRoutes } from "./routes/apiRoutes.js";

const app = new Hono<{ Bindings: Env }>();

// Mount same-origin API routes
app.route("/api", createApiRoutes());

// Fallback to Cloudflare Workers Static Assets (apps/web/dist SPA)
app.all("*", async (c) => {
  if (c.env.ASSETS) {
    return c.env.ASSETS.fetch(c.req.raw);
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
  return c.json({ error: "Internal gateway error" }, 500);
});

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return app.fetch(request, env, ctx);
  },
} satisfies ExportedHandler<Env>;
