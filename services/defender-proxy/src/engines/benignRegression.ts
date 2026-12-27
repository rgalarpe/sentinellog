import type {
  BenignRegressionResult,
  VirtualPatchProposal,
} from "@sentinellog/shared";
import { matchVirtualPatch, type InspectableRequest } from "./waf.js";

/**
 * 5-Request Benign Regression Suite (Neuro-Symbolic Patch Safety Gate).
 * Every AI-generated Virtual Patch is dry-run against these realistic legitimate
 * requests BEFORE activation in DefenderStateDO. Any false positive rejects the patch.
 */
export const BENIGN_REGRESSION_SUITE: Array<{
  name: string;
  request: InspectableRequest;
}> = [
  {
    name: "benign_catalog_browse",
    request: {
      method: "GET",
      path: "/sandbox/api/catalog",
      query: "category=sensors&page=1&limit=20",
      body: "",
      headers: {
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
        accept: "application/json",
      },
    },
  },
  {
    name: "benign_user_lookup",
    request: {
      method: "POST",
      path: "/sandbox/api/users/query",
      query: "",
      body: '{"userId":"2","department":"soc"}',
      headers: {
        "user-agent": "SentinelLog-Client/1.0",
        "content-type": "application/json",
      },
    },
  },
  {
    name: "benign_search_audit",
    request: {
      method: "GET",
      path: "/sandbox/api/search",
      query: "q=compliance+audit+report&sort=recent",
      body: "",
      headers: {
        "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1.15",
      },
    },
  },
  {
    name: "benign_file_readme",
    request: {
      method: "GET",
      path: "/sandbox/api/files",
      query: "name=readme.txt",
      body: "",
      headers: {
        "user-agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
      },
    },
  },
  {
    name: "benign_diagnostics_ping",
    request: {
      method: "POST",
      path: "/sandbox/api/diagnostics/ping",
      query: "",
      body: '{"host":"127.0.0.1","count":1}',
      headers: {
        "user-agent": "SentinelLog-Client/1.0",
        "content-type": "application/json",
      },
    },
  },
];

export function runBenignRegressionDryRun(
  proposal: VirtualPatchProposal
): BenignRegressionResult {
  const failedCaseNames: string[] = [];

  for (const testCase of BENIGN_REGRESSION_SUITE) {
    if (matchVirtualPatch(proposal, testCase.request)) {
      failedCaseNames.push(testCase.name);
    }
  }

  return {
    passed: failedCaseNames.length === 0,
    totalCases: BENIGN_REGRESSION_SUITE.length,
    falsePositives: failedCaseNames.length,
    failedCaseNames,
  };
}
