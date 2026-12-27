#!/usr/bin/env node
/**
 * SentinelLog — Mandatory Secondary Cloudflare Account Guard
 *
 * Enforces Zero Blast Radius by verifying that a project-local `.env` (or CI env)
 * explicitly targets the dedicated SECONDARY free Cloudflare account via a scoped
 * API token before allowing any remote Wrangler command to execute.
 *
 * Usage:
 *   node scripts/verify-cf-account.mjs
 *   node scripts/verify-cf-account.mjs --live
 *   node scripts/verify-cf-account.mjs --live --exec -- wrangler whoami
 */

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..");
const ENV_PATH = path.join(ROOT_DIR, ".env");

const ACCOUNT_ID_REGEX = /^[a-f0-9]{32}$/i;

function parseDotEnv(filePath) {
  if (!fs.existsSync(filePath)) {
    return {};
  }
  const raw = fs.readFileSync(filePath, "utf8");
  const parsed = {};
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eqIdx = line.indexOf("=");
    if (eqIdx === -1) continue;
    const key = line.slice(0, eqIdx).trim();
    let value = line.slice(eqIdx + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (key) {
      parsed[key] = value;
    }
  }
  return parsed;
}

function isPlaceholder(val) {
  if (!val) return true;
  const lower = val.toLowerCase();
  return (
    lower.includes("replace_with") ||
    lower.includes("replace_me") ||
    lower.includes("<secondary") ||
    lower === "changeme"
  );
}

function fail(message) {
  console.error(`\n[SECURITY GUARD BLOCKED] ${message}\n`);
  console.error(
    "Remediation:\n" +
      "  1. Copy `.env.example` to `.env` (gitignored).\n" +
      "  2. Set CLOUDFLARE_ACCOUNT_ID, EXPECTED_SECONDARY_CF_ACCOUNT_ID, and CLOUDFLARE_API_TOKEN\n" +
      "     using ONLY your dedicated secondary free Cloudflare account.\n" +
      "  3. Re-run `node scripts/verify-cf-account.mjs` and `npm run cf:whoami`.\n"
  );
  process.exit(1);
}

async function verifyLiveToken(accountId, apiToken) {
  const headers = {
    Authorization: `Bearer ${apiToken}`,
    "Content-Type": "application/json",
  };

  const tokenRes = await fetch(
    "https://api.cloudflare.com/client/v4/user/tokens/verify",
    { headers }
  );
  const tokenJson = await tokenRes.json().catch(() => null);
  if (!tokenRes.ok || !tokenJson?.success) {
    fail(
      `Cloudflare API token verification failed (HTTP ${tokenRes.status}). Check CLOUDFLARE_API_TOKEN in .env.`
    );
  }

  const acctRes = await fetch(
    `https://api.cloudflare.com/client/v4/accounts/${accountId}`,
    { headers }
  );
  const acctJson = await acctRes.json().catch(() => null);
  if (!acctRes.ok || !acctJson?.success || !acctJson?.result?.id) {
    fail(
      `API token could not access secondary account ${accountId} (HTTP ${acctRes.status}). Verify token Account scope.`
    );
  }

  const acctName = acctJson.result.name || "(unnamed account)";
  console.log(
    `[OK] Live token verified against Cloudflare account: "${acctName}" (${acctJson.result.id})`
  );
}

async function main() {
  const args = process.argv.slice(2);
  const liveCheck = args.includes("--live");
  const execFlagIdx = args.indexOf("--exec");
  const sepIdx = args.indexOf("--");

  const fileEnv = parseDotEnv(ENV_PATH);
  // Project-local `.env` intentionally overrides ambient shell variables when present
  // so an unrelated global shell CLOUDFLARE_API_TOKEN cannot hijack this repo.
  const mergedEnv = {
    ...process.env,
    ...fileEnv,
  };

  const accountId = (mergedEnv.CLOUDFLARE_ACCOUNT_ID || "").trim();
  const apiToken = (mergedEnv.CLOUDFLARE_API_TOKEN || "").trim();
  const expectedId = (mergedEnv.EXPECTED_SECONDARY_CF_ACCOUNT_ID || "").trim();

  if (isPlaceholder(accountId) || !ACCOUNT_ID_REGEX.test(accountId)) {
    fail(
      "CLOUDFLARE_ACCOUNT_ID is missing, placeholder, or not a valid 32-char hex Account ID."
    );
  }

  if (isPlaceholder(expectedId) || !ACCOUNT_ID_REGEX.test(expectedId)) {
    fail(
      "EXPECTED_SECONDARY_CF_ACCOUNT_ID must be set to your secondary 32-char hex Account ID to prevent accidental primary-account deploys."
    );
  }

  if (accountId.toLowerCase() !== expectedId.toLowerCase()) {
    fail(
      `Account ID mismatch! CLOUDFLARE_ACCOUNT_ID (${accountId}) !== EXPECTED_SECONDARY_CF_ACCOUNT_ID (${expectedId}). Aborting to protect your primary Cloudflare account.`
    );
  }

  if (isPlaceholder(apiToken) || apiToken.length < 20) {
    fail(
      "CLOUDFLARE_API_TOKEN is missing, placeholder, or invalid. Global `wrangler login` OAuth is intentionally disallowed here."
    );
  }

  console.log(
    `[OK] Secondary Cloudflare account guard passed (Account ID: ${accountId.slice(0, 6)}...${accountId.slice(-6)}).`
  );

  if (liveCheck) {
    await verifyLiveToken(accountId, apiToken);
  }

  if (execFlagIdx !== -1) {
    const cmdStart = sepIdx !== -1 ? sepIdx + 1 : execFlagIdx + 1;
    const cmdArgs = args.slice(cmdStart);
    if (cmdArgs.length === 0) {
      fail("No command provided after --exec.");
    }

    const [cmd, ...rest] = cmdArgs;
    const bin = cmd === "wrangler" ? "npx" : cmd;
    const finalArgs = cmd === "wrangler" ? ["wrangler", ...rest] : rest;

    // Strip any legacy global email/key vars so Wrangler strictly uses the scoped token.
    const childEnv = { ...mergedEnv };
    delete childEnv.CLOUDFLARE_EMAIL;
    delete childEnv.CLOUDFLARE_API_KEY;
    childEnv.CLOUDFLARE_ACCOUNT_ID = accountId;
    childEnv.CLOUDFLARE_API_TOKEN = apiToken;

    const result = spawnSync(bin, finalArgs, {
      cwd: ROOT_DIR,
      env: childEnv,
      stdio: "inherit",
      shell: process.platform === "win32",
    });

    process.exit(result.status ?? 1);
  }
}

main().catch((err) => {
  console.error("[SECURITY GUARD ERROR]", err instanceof Error ? err.message : err);
  process.exit(1);
});
