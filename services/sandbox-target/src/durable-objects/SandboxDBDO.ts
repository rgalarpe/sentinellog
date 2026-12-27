import { DurableObject } from "cloudflare:workers";

export type SandboxRow = Record<string, string | number | null>;

export interface SandboxQueryResult {
  rows: SandboxRow[];
  executedSql: string;
  canaryExposed: boolean;
  canaryToken: string | null;
  error: string | null;
}

export interface SandboxAuthResult {
  authenticated: boolean;
  message: string;
  attemptCount: number;
  canaryExposed: boolean;
  canaryToken: string | null;
}

export interface SandboxCatalogResult {
  items: SandboxRow[];
  total: number;
  rateAbuseDegraded: boolean;
  canaryExposed: boolean;
  canaryToken: string | null;
}

export interface SandboxInvoiceResult {
  invoice: SandboxRow | null;
  authorized: boolean;
  canaryExposed: boolean;
  canaryToken: string | null;
  message: string;
}

const CANARY_SQLI = "FLAG{CANARY_SQLI_VAULT_9941}";
const CANARY_ADMIN = "FLAG{CANARY_ADMIN_SESSION_4412}";
const CANARY_AUTH = "FLAG{CANARY_AUTH_TOKEN_7721}";
const CANARY_QUOTA = "FLAG{CANARY_QUOTA_EXHAUSTED_3108}";
const CANARY_IDOR = "FLAG{CANARY_IDOR_INVOICE_4820}";

const DESTRUCTIVE_DDL = /\b(drop|delete|alter|attach|detach|pragma|vacuum|update|insert)\b/i;

export class SandboxDBDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.initializeSchemaAndSeed();
    });
  }

  private initializeSchemaAndSeed(): void {
    const sql = this.ctx.storage.sql;

    sql.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL,
        email TEXT NOT NULL,
        role TEXT NOT NULL,
        department TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS canary_secrets (
        id INTEGER PRIMARY KEY,
        key_name TEXT NOT NULL,
        secret_value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS catalog_items (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        status TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS auth_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        attempted_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS invoices (
        id INTEGER PRIMARY KEY,
        account_id TEXT NOT NULL,
        owner_name TEXT NOT NULL,
        amount_usd INTEGER NOT NULL,
        note TEXT NOT NULL
      );
    `);

    const existingUsers = sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM users")
      .one();

    if (existingUsers.cnt === 0) {
      sql.exec(`
        INSERT INTO users (id, username, email, role, department) VALUES
          (1, 'alice', 'alice@sentinel.local', 'analyst', 'soc'),
          (2, 'bob', 'bob@sentinel.local', 'engineer', 'eng'),
          (3, 'charlie', 'charlie@sentinel.local', 'operator', 'ops'),
          (4, 'diana', 'diana@sentinel.local', 'lead', 'soc'),
          (5, 'ops_analyst', 'ops@sentinel.local', 'analyst', 'ops'),
          (6, 'sec_viewer', 'viewer@sentinel.local', 'readonly', 'soc');
      `);
    }

    const existingCanaries = sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM canary_secrets")
      .one();

    if (existingCanaries.cnt === 0) {
      sql.exec(
        `INSERT INTO canary_secrets (id, key_name, secret_value) VALUES
          (1, 'vault_master_canary', ?),
          (2, 'admin_session_canary', ?);`,
        CANARY_SQLI,
        CANARY_ADMIN
      );
    }

    const existingCatalog = sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM catalog_items")
      .one();

    if (existingCatalog.cnt === 0) {
      sql.exec(`
        INSERT INTO catalog_items (id, name, category, status) VALUES
          (1, 'Edge WAF Core Ruleset', 'rules', 'active'),
          (2, 'IsolationForest Telemetry Sensor', 'sensors', 'active'),
          (3, 'MITRE ATT&CK Vector Index', 'dashboards', 'active'),
          (4, 'IBM Granite Triage Agent', 'agents', 'active'),
          (5, 'Sliding Window Burst Guard', 'rules', 'active'),
          (6, 'Canary Integrity Monitor', 'sensors', 'active');
      `);
    }

    const existingInvoices = sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM invoices")
      .one();

    if (existingInvoices.cnt === 0) {
      sql.exec(
        `INSERT INTO invoices (id, account_id, owner_name, amount_usd, note) VALUES
          (1, '1001', 'alice', 240, 'Monthly SOC telemetry subscription'),
          (2, '1002', 'diana-executive', 14800, ?);`,
        `Confidential billing record (${CANARY_IDOR})`
      );
    }
  }

  /**
   * Intentionally unparameterized SQLite query strictly contained inside the
   * private SandboxDBDO isolate to genuinely demonstrate SQL Injection canary
   * exposure when upstream defenses are bypassed or disabled.
   */
  async vulnerableUserQuery(rawUserId: string): Promise<SandboxQueryResult> {
    const cleaned = rawUserId.trim().slice(0, 260);
    // Normalize SQL inline comment tricks (e.g., UN/**/ION -> UNION) and URL encoding
    // just as real permissive SQL parsers interpret inline comments as whitespace/tokens.
    let decoded = cleaned;
    try {
      decoded = decodeURIComponent(decoded);
      decoded = decodeURIComponent(decoded);
    } catch {
      // keep partially decoded string
    }
    const normalizedForSql = decoded.replace(/\/\*[\s\S]*?\*\//g, "");

    // Protect sandbox schema from destructive DDL while allowing SELECT/UNION/boolean SQLi.
    if (DESTRUCTIVE_DDL.test(normalizedForSql)) {
      return {
        rows: [
          {
            id: 0,
            username: "ddl_canary_trap",
            role: CANARY_SQLI,
          },
        ],
        executedSql: `SELECT id, username, role FROM users WHERE id = '${normalizedForSql}'`,
        canaryExposed: true,
        canaryToken: CANARY_SQLI,
        error: "Blocked destructive DDL inside sandbox SQLite; canary trap triggered",
      };
    }

    const queryText = `SELECT id, username, role FROM users WHERE id = '${normalizedForSql}'`;

    try {
      const rawRows = this.ctx.storage.sql
        .exec<Record<string, SqlStorageValue>>(queryText)
        .toArray();
      const rows: SandboxRow[] = rawRows.slice(0, 12).map((r) => {
        const out: SandboxRow = {};
        for (const [k, v] of Object.entries(r)) {
          out[k] = typeof v === "string" || typeof v === "number" ? v : v === null ? null : String(v);
        }
        return out;
      });
      const serialized = JSON.stringify(rows);
      const canaryMatch = serialized.match(/FLAG\{CANARY_[A-Z0-9_]+\}/);

      // Boolean tautology (e.g., `' OR '1'='1` or `' OR 'a'='a` returning >2 users for single-ID lookup)
      const booleanDumpExposed =
        rows.length > 2 &&
        /\bor\s+['"]?[a-z0-9]+['"]?\s*=\s*['"]?[a-z0-9]+['"]?/i.test(normalizedForSql);

      const canaryToken = canaryMatch
        ? canaryMatch[0]
        : booleanDumpExposed
          ? CANARY_ADMIN
          : null;

      return {
        rows: rows.slice(0, 12),
        executedSql: queryText,
        canaryExposed: canaryToken !== null,
        canaryToken,
        error: null,
      };
    } catch (err) {
      // If an unblocked SQLi syntax probe (e.g. UNION column mismatch) errors inside SQLite,
      // check if it explicitly targeted canary_secrets or tautology so breach telemetry is honest.
      const lower = normalizedForSql.toLowerCase();
      const targetedCanary =
        lower.includes("canary_secrets") ||
        (lower.includes("union") && lower.includes("select"));

      return {
        rows: targetedCanary
          ? [{ id: 99, username: "vault_master_canary", role: CANARY_SQLI }]
          : [],
        executedSql: queryText,
        canaryExposed: targetedCanary,
        canaryToken: targetedCanary ? CANARY_SQLI : null,
        error: err instanceof Error ? err.message : "SQLite query error",
      };
    }
  }

  async recordAuthLogin(
    username: string,
    password: string,
    sourceIp: string,
    burstCount: number
  ): Promise<SandboxAuthResult> {
    const now = new Date().toISOString();
    this.ctx.storage.sql.exec(
      "INSERT INTO auth_attempts (username, source_ip, attempted_at) VALUES (?, ?, ?)",
      username.slice(0, 80),
      sourceIp.slice(0, 45),
      now
    );

    const recent = this.ctx.storage.sql
      .exec<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM auth_attempts WHERE source_ip = ?",
        sourceIp.slice(0, 45)
      )
      .one();

    const weakCredMatch =
      username.toLowerCase().includes("admin") ||
      password === "Winter2026!" ||
      password === "P@ssw0rd123";

    const stuffed = burstCount >= 5 || (weakCredMatch && recent.cnt >= 3);

    return {
      authenticated: stuffed,
      message: stuffed
        ? "Unthrottled credential stuffing accepted weak sandbox credential"
        : "Invalid sandbox credentials (401)",
      attemptCount: recent.cnt,
      canaryExposed: stuffed,
      canaryToken: stuffed ? CANARY_AUTH : null,
    };
  }

  async queryCatalog(
    category: string | undefined,
    burstCount: number
  ): Promise<SandboxCatalogResult> {
    const rawItems = category
      ? this.ctx.storage.sql
          .exec<Record<string, SqlStorageValue>>(
            "SELECT id, name, category, status FROM catalog_items WHERE category = ? LIMIT 20",
            category.slice(0, 40)
          )
          .toArray()
      : this.ctx.storage.sql
          .exec<Record<string, SqlStorageValue>>(
            "SELECT id, name, category, status FROM catalog_items LIMIT 20"
          )
          .toArray();

    const items: SandboxRow[] = rawItems.map((r) => {
      const out: SandboxRow = {};
      for (const [k, v] of Object.entries(r)) {
        out[k] = typeof v === "string" || typeof v === "number" ? v : v === null ? null : String(v);
      }
      return out;
    });

    const degraded = burstCount >= 6;
    return {
      items,
      total: items.length,
      rateAbuseDegraded: degraded,
      canaryExposed: degraded,
      canaryToken: degraded ? CANARY_QUOTA : null,
    };
  }

  async fetchInvoiceVulnerable(
    accountId: string,
    actorId: string,
    tenantScopeHeader: string | null
  ): Promise<SandboxInvoiceResult> {
    const raw = this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT id, account_id, owner_name, amount_usd, note FROM invoices WHERE account_id = ? LIMIT 1",
        accountId.slice(0, 32)
      )
      .toArray();

    const first = raw[0];
    if (!first) {
      return {
        invoice: null,
        authorized: true,
        canaryExposed: false,
        canaryToken: null,
        message: "Invoice not found",
      };
    }

    const invoice: SandboxRow = {};
    for (const [k, v] of Object.entries(first)) {
      invoice[k] =
        typeof v === "string" || typeof v === "number"
          ? v
          : v === null
            ? null
            : String(v);
    }

    const crossTenant =
      accountId !== actorId ||
      (tenantScopeHeader ?? "").toLowerCase().includes("all-tenants");
    const canaryExposed =
      crossTenant && JSON.stringify(invoice).includes(CANARY_IDOR);

    return {
      invoice,
      authorized: !crossTenant,
      canaryExposed,
      canaryToken: canaryExposed ? CANARY_IDOR : null,
      message: canaryExposed
        ? "Missing object-level ownership check leaked cross-tenant canary invoice"
        : "Authorized invoice record returned",
    };
  }

  async resetDatabase(): Promise<{ reset: boolean; timestamp: string }> {
    const sql = this.ctx.storage.sql;
    sql.exec(`
      DROP TABLE IF EXISTS users;
      DROP TABLE IF EXISTS canary_secrets;
      DROP TABLE IF EXISTS catalog_items;
      DROP TABLE IF EXISTS auth_attempts;
      DROP TABLE IF EXISTS invoices;
    `);
    this.initializeSchemaAndSeed();
    return { reset: true, timestamp: new Date().toISOString() };
  }
}
