/**
 * Optional Wrangler secrets uploaded via `wrangler secret put` (never committed
 * in `wrangler.jsonc` vars). Extends the generated `Env` from `wrangler types`.
 */
interface Env {
  LANGFUSE_PUBLIC_KEY?: string;
  LANGFUSE_SECRET_KEY?: string;
  LANGFUSE_PROJECT_ID?: string;
}
