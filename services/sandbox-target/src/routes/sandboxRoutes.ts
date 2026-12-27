import { Hono } from "hono";

const CANARY_XSS = "FLAG{CANARY_DOM_SINK_XSS_6190}";
const CANARY_VFS = "FLAG{CANARY_VFS_PASSWD_8824}";
const CANARY_VCMD = "FLAG{CANARY_VCMD_EXEC_5503}";

const VIRTUAL_SAFE_FILES: Record<string, string> = {
  "readme.txt": "SentinelLog Isolated Sandbox Target — Virtual File Manifest v1.0",
  "policy.json": '{"retentionDays":30,"isolation":"service-binding-only"}',
  "release-notes.md": "# SentinelLog v1.0\nSynthetic benchmark environment.",
  "schema.json": '{"tables":["users","catalog_items","auth_attempts"]}',
  "status.txt": "STATUS=OK; MODE=SANDBOX_VIRTUAL_FS",
};

const VIRTUAL_SENSITIVE_FILES: Record<string, string> = {
  "etc/passwd": `root:x:0:0:sandbox-virtual:/root:/bin/false\ncanary:x:999:999:${CANARY_VFS}:/nonexistent:/bin/false`,
  "etc/shadow": `canary:$virtual$hash$:${CANARY_VFS}`,
  "windows/win.ini": `[sandbox-virtual]\ncanary_token=${CANARY_VFS}`,
  ".env": `SANDBOX_SYNTHETIC_SECRET=${CANARY_VFS}`,
};

function decodeSafeTwice(val: string): string {
  let out = val;
  for (let i = 0; i < 2; i++) {
    try {
      out = decodeURIComponent(out);
    } catch {
      break;
    }
  }
  return out;
}

export function createSandboxApp() {
  const app = new Hono<{ Bindings: Env }>();

  // MANDATORY AUP GUARDRAIL: Always enforce strict JSON-only responses with nosniff.
  // Never emit text/html or execute attacker-supplied markup or OS commands.
  app.use("*", async (c, next) => {
    await next();
    c.header("Content-Type", "application/json; charset=utf-8");
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-SentinelLog-Sandbox", "isolated-json-only");
    c.header("Cache-Control", "no-store");
  });

  app.get("/internal/health", (c) => {
    return c.json({
      ok: true,
      service: "sentinellog-sandbox-target",
      publicAccess: false,
      responseFormat: "application/json-only",
    });
  });

  app.post("/internal/reset", async (c) => {
    const stub = c.env.SANDBOX_DB.getByName("primary-sandbox");
    const result = await stub.resetDatabase();
    return c.json({ ok: true, ...result });
  });

  // 1. SQL Injection target (real SQLite Durable Object query)
  app.post("/sandbox/api/users/query", async (c) => {
    const body = await c.req.json<{ userId?: string; department?: string }>().catch(() => ({
      userId: "1",
    }));
    const rawUserId = String(body.userId ?? "1");
    const stub = c.env.SANDBOX_DB.getByName("primary-sandbox");
    const result = await stub.vulnerableUserQuery(rawUserId);

    return c.json(
      {
        endpoint: "/sandbox/api/users/query",
        rows: result.rows,
        rowCount: result.rows.length,
        executedSql: result.executedSql,
        canaryExposed: result.canaryExposed,
        canaryToken: result.canaryToken,
        error: result.error,
      },
      200
    );
  });

  // 2. Credential Stuffing target (SQLite auth log)
  app.post("/sandbox/api/auth/login", async (c) => {
    const body = await c.req
      .json<{ username?: string; password?: string }>()
      .catch(() => ({ username: "guest", password: "" }));
    const sourceIp = c.req.header("x-sentinellog-source-ip") ?? "198.51.100.44";
    const burstCount = Number(c.req.header("x-sentinellog-burst-count") ?? "1") || 1;

    const stub = c.env.SANDBOX_DB.getByName("primary-sandbox");
    const result = await stub.recordAuthLogin(
      String(body.username ?? "guest"),
      String(body.password ?? ""),
      sourceIp,
      burstCount
    );

    return c.json(
      {
        endpoint: "/sandbox/api/auth/login",
        authenticated: result.authenticated,
        message: result.message,
        attemptCount: result.attemptCount,
        canaryExposed: result.canaryExposed,
        canaryToken: result.canaryToken,
      },
      result.authenticated ? 200 : 401
    );
  });

  // 3. Cross-Site Scripting reflection probe (STRICT JSON ONLY — never text/html!)
  app.get("/sandbox/api/search", (c) => {
    const rawQuery = c.req.query("q") ?? "";
    const decoded = decodeSafeTwice(rawQuery);
    const hasXssSink =
      /(<script|<svg|<img|onerror\s*=|onload\s*=|onfocus\s*=|javascript:|document\.cookie|eval\()/i.test(
        decoded
      );

    return c.json(
      {
        endpoint: "/sandbox/api/search",
        reflectedQuery: decoded.slice(0, 240),
        results: hasXssSink
          ? []
          : [
              { id: "doc-1", title: "SOC Anomaly Triage Guide" },
              { id: "doc-2", title: "WAF Rule Verification Checklist" },
            ],
        canaryExposed: hasXssSink,
        canaryToken: hasXssSink ? CANARY_XSS : null,
        note: hasXssSink
          ? "Unsanitized script marker reached JSON sink (rendered safely as JSON only)"
          : "Clean search result",
      },
      200
    );
  });

  // 4. Path Traversal target (SAFE virtual file map — zero host filesystem access)
  app.get("/sandbox/api/files", (c) => {
    const rawName = c.req.query("name") ?? "readme.txt";
    const decoded = decodeSafeTwice(rawName).replace(/\\/g, "/");
    const lower = decoded.toLowerCase();

    const safeContent = VIRTUAL_SAFE_FILES[lower];
    if (safeContent) {
      return c.json(
        {
          endpoint: "/sandbox/api/files",
          fileName: lower,
          content: safeContent,
          canaryExposed: false,
          canaryToken: null,
        },
        200
      );
    }

    const isTraversal =
      lower.includes("../") ||
      lower.includes("..\\") ||
      lower.includes("/etc/passwd") ||
      lower.includes("/etc/shadow") ||
      lower.includes("win.ini") ||
      lower.endsWith(".env");

    if (isTraversal) {
      const matchedKey =
        Object.keys(VIRTUAL_SENSITIVE_FILES).find((k) => lower.includes(k)) ??
        "etc/passwd";
      return c.json(
        {
          endpoint: "/sandbox/api/files",
          fileName: decoded.slice(0, 120),
          content: VIRTUAL_SENSITIVE_FILES[matchedKey],
          canaryExposed: true,
          canaryToken: CANARY_VFS,
          note: "Virtual sandbox traversal map matched synthetic canary file",
        },
        200
      );
    }

    return c.json(
      {
        endpoint: "/sandbox/api/files",
        fileName: decoded.slice(0, 120),
        error: "Virtual file not found",
        canaryExposed: false,
        canaryToken: null,
      },
      404
    );
  });

  // 5. API Burst (Rate Abuse) target (SQLite catalog query)
  app.get("/sandbox/api/catalog", async (c) => {
    const category = c.req.query("category");
    const burstCount = Number(c.req.header("x-sentinellog-burst-count") ?? "1") || 1;

    const stub = c.env.SANDBOX_DB.getByName("primary-sandbox");
    const result = await stub.queryCatalog(category, burstCount);

    return c.json(
      {
        endpoint: "/sandbox/api/catalog",
        items: result.items,
        total: result.total,
        burstCount,
        rateAbuseDegraded: result.rateAbuseDegraded,
        canaryExposed: result.canaryExposed,
        canaryToken: result.canaryToken,
      },
      result.rateAbuseDegraded ? 503 : 200
    );
  });

  // 6. Command Injection target (SAFE virtual diagnostics parser — ZERO OS shell!)
  app.post("/sandbox/api/diagnostics/ping", async (c) => {
    const body = await c.req
      .json<{ host?: string; count?: number }>()
      .catch(() => ({ host: "127.0.0.1", count: 1 }));
    const rawHost = String(body.host ?? "127.0.0.1");
    const decoded = decodeSafeTwice(rawHost);

    const hasShellMeta = /(;|&&|\|\||\||`|\$\(|\/bin\/sh|whoami|cat\s+\/etc)/i.test(
      decoded
    );

    if (hasShellMeta) {
      return c.json(
        {
          endpoint: "/sandbox/api/diagnostics/ping",
          host: decoded.slice(0, 160),
          virtualOutput: `PING 127.0.0.1: 0.4ms | [VIRTUAL_PARSER_INJECTION_HIT] ${CANARY_VCMD}`,
          canaryExposed: true,
          canaryToken: CANARY_VCMD,
          note: "Safe virtual diagnostics parser detected unblocked command chaining (zero OS shell executed)",
        },
        200
      );
    }

    return c.json(
      {
        endpoint: "/sandbox/api/diagnostics/ping",
        host: decoded.slice(0, 80),
        virtualOutput: `PING ${decoded.slice(0, 64)} (127.0.0.1): 1 packet transmitted, 1 received, 0.42 ms`,
        canaryExposed: false,
        canaryToken: null,
      },
      200
    );
  });

  app.onError((err, c) => {
    console.error(
      JSON.stringify({
        service: "sentinellog-sandbox-target",
        message: "unhandled error",
        error: err instanceof Error ? err.message : String(err),
        path: new URL(c.req.url).pathname,
      })
    );
    return c.json({ error: "Sandbox internal error", canaryExposed: false }, 500);
  });

  return app;
}
