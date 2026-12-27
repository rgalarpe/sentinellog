export interface RateLimitDecision {
  limited: boolean;
  ruleId: string | null;
  actionTaken: string | null;
  countInWindow: number;
  limit: number;
}

export const RATE_LIMIT_WINDOW_MS = 15_000;
export const AUTH_BURST_LIMIT = 4;
export const API_BURST_LIMIT = 6;

export function getEndpointBurstLimit(path: string): number {
  if (path.includes("/auth/login")) return AUTH_BURST_LIMIT;
  if (path.includes("/catalog")) return API_BURST_LIMIT;
  return 12;
}

export function evaluateRateLimitDecision(
  path: string,
  countInWindow: number,
  burstCount: number
): RateLimitDecision {
  const limit = getEndpointBurstLimit(path);
  const effectiveCount = Math.max(countInWindow, burstCount);

  if (effectiveCount > limit) {
    const isAuth = path.includes("/auth/login");
    return {
      limited: true,
      ruleId: isAuth ? "RL-AUTH-42901" : "RL-BURST-42950",
      actionTaken: isAuth ? "Rate-Limited IP (429)" : "Traffic Throttled (429)",
      countInWindow: effectiveCount,
      limit,
    };
  }

  return {
    limited: false,
    ruleId: null,
    actionTaken: null,
    countInWindow: effectiveCount,
    limit,
  };
}
