import { useState } from "react";
import type {
  AttackEvent,
  AttackVector,
  DeployPatchAndReplayResponse,
} from "@sentinellog/shared";
import { formatScore } from "../lib/constants.js";

interface ForensicDrawerProps {
  event: AttackEvent;
  isPatching: boolean;
  patchFeedback: DeployPatchAndReplayResponse | null;
  onDeployPatchAndReplay: (eventId: string) => void;
  onInspectTrace: (traceId: string, eventId: string) => void;
}

const VECTOR_ATTACK_DESCRIPTIONS: Record<AttackVector, string> = {
  "SQL Injection":
    "Attempted to inject SQL syntax or boolean tautologies into the sandbox user-query endpoint to dump protected canary rows from the isolated SQLite store.",
  "Credential Stuffing":
    "Dispatched a high-velocity burst of synthetic credential probes against the sandbox login route to test brute-force and password-spray throttling.",
  "Cross-Site Scripting":
    "Submitted unsanitized script tags or DOM event handlers into the JSON search sink to test reflected client-side injection filtering.",
  "Path Traversal":
    "Attempted to escape the sandbox virtual file directory using dot-dot-slash or double-encoded path sequences to read sensitive synthetic files.",
  "API Burst (Rate Abuse)":
    "Generated a rapid cache-busting request spike against the catalog endpoint to test sliding-window API abuse protection.",
  "Command Injection":
    "Injected shell metacharacters and chained command syntax into the virtual network diagnostics parser to attempt command execution.",
  "Indirect Prompt Injection":
    "Embedded adversarial instruction-override phrases inside untrusted HTTP headers or fields to hijack the AI SOC Analyst into classifying the traffic as benign.",
  "IDOR / Broken Access Control":
    "Manipulated account identifiers or tenant-scope headers on the sandbox invoices endpoint to read another tenant's restricted executive billing record.",
  "JWT Token Tampering":
    "Presented a forged unsigned session token using the insecure alg:none header (or mixed-case evasion) to escalate privileges to superadmin.",
  "Benign Traffic Baseline":
    "Routine authorized API request representing legitimate day-to-day traffic, used to validate zero false-positive disruption.",
};

interface DefenseActionSummary {
  badge: string;
  tone: "defended" | "benign" | "failed";
  headline: string;
  steps: string[];
}

function buildActiveDefenseSummary(event: AttackEvent): DefenseActionSummary {
  const ai = event.aiAnalysis;
  const enginesChain =
    event.rawRequest.enginesEvaluated.length > 0
      ? event.rawRequest.enginesEvaluated.join(" → ")
      : "WAF → Rate Limiter → Edge ML";
  const ruleTag = event.rawRequest.matchedRuleId
    ? `Rule ${event.rawRequest.matchedRuleId}`
    : null;

  if (event.status === "Benign") {
    return {
      badge: "Baseline Verified · Allowed",
      tone: "benign",
      headline: event.actionTaken,
      steps: [
        `Evaluated cleanly across active pipeline (${enginesChain}) with IsolationForest score ${formatScore(
          event.mlAnomalyScore
        )} (below 0.75 threshold).`,
        "Forwarded request uninterrupted to the sandbox target (HTTP 200) and skipped Layer-2 LLM triage to preserve zero latency overhead and token budget.",
      ],
    };
  }

  if (event.status === "Fail") {
    const steps: string[] = [
      `Payload bypassed enabled Layer-1 checks (${enginesChain}; ML anomaly score ${formatScore(
        event.mlAnomalyScore
      )} / 1.00) and reached ${event.targetPath} (HTTP ${event.sandboxStatus}).`,
    ];
    if (event.canaryExposed) {
      steps.push(
        "Sandbox target returned a synthetic canary token — flagged as CANARY_EXPOSED for immediate closed-loop containment."
      );
    }
    if (ai) {
      steps.push(
        `Layer-2 AI SOC Analyst (${event.aiProvider ?? "IBM Granite 4.0"}) investigated the sanitized request, correlated ${ai.mitreTtp} (${ai.owaspCategory}) via threat RAG, and synthesized a ReDoS-safe Virtual Patch.`
      );
    } else {
      steps.push(
        "Layer-2 AI SOC Analyst was disabled during this request. Re-enable AI SOC Analyst or deploy a validated Virtual Patch below to contain future replays."
      );
    }
    return {
      badge: "Bypass Detected · AI Remediation Ready",
      tone: "failed",
      headline: event.actionTaken,
      steps,
    };
  }

  // Defended ("Success") breakdown by exact enforcement layer
  if (event.stage1Layer === "ai_patch") {
    const steps: string[] = [
      `Active AI Virtual Patch (${ruleTag ?? "Deployed Patch"}) matched the previously evasive signature inside Defender Proxy before the request reached ${event.targetPath}.`,
      "Terminated request with HTTP 403 (0 canary exposure) after passing the 5-request Benign Regression Suite with zero false positives.",
    ];
    if (event.replayedFromEventId) {
      steps.push(
        `Closed-loop verification confirmed: replayed from original bypass event ${event.replayedFromEventId.slice(
          0,
          8
        )} and converted Fail → Success.`
      );
    }
    return {
      badge: "Closed-Loop AI Virtual Patch · Blocked",
      tone: "defended",
      headline: event.actionTaken,
      steps,
    };
  }

  if (event.stage1Layer === "ml") {
    const steps: string[] = [
      `Obfuscated payload slipped past static signature checks, but the Edge IsolationForest model scored ${formatScore(
        event.mlAnomalyScore
      )} (≥ 0.75 anomaly threshold).`,
      `Quarantined the anomalous request with HTTP ${event.sandboxStatus} at the Defender Proxy (${enginesChain}), preventing execution inside the sandbox.`,
    ];
    if (ai) {
      steps.push(
        `Escalated sanitized telemetry to IBM Granite 4.0 for ${ai.mitreTtp} classification and Langfuse observability audit.`
      );
    }
    return {
      badge: "Edge ML Anomaly Scorer · Quarantined",
      tone: "defended",
      headline: event.actionTaken,
      steps,
    };
  }

  if (event.stage1Layer === "ratelimit") {
    return {
      badge: "Sliding-Window Rate Limiter · Throttled",
      tone: "defended",
      headline: event.actionTaken,
      steps: [
        `Sliding-window counter (${ruleTag ?? "RL-EDGE"}) detected ${
          event.rawRequest.burstCount
        } rapid requests from ${event.sourceIp} targeting ${event.targetPath}.`,
        "Throttled excess traffic with HTTP 429 at Layer 1 before sandbox processing, conserving 100% of Layer-2 AI tokens.",
      ],
    };
  }

  if (event.stage1Layer === "sanitizer") {
    const steps: string[] = [
      `Layer-1 Input Sanitizer (${ruleTag ?? "SAN-EDGE"}) detected hostile markup or prompt-override directives across request parameters and headers.`,
      `Rejected the request with HTTP ${event.sandboxStatus} at the Defender Proxy (${enginesChain}), keeping sandbox data and canary tokens safe.`,
    ];
    if (ai?.promptInjectionDetected) {
      steps.push(
        "Prompt-Injection Guard isolated untrusted telemetry fields with strict delimiter sanitization before LLM inspection so the AI analyst could not be hijacked."
      );
    }
    return {
      badge: "Layer-1 Sanitizer & Guard · Blocked",
      tone: "defended",
      headline: event.actionTaken,
      steps,
    };
  }

  return {
    badge: "Layer-1 WAF Signature · Blocked",
    tone: "defended",
    headline: event.actionTaken,
    steps: [
      `Deterministic WAF engine matched ${ruleTag ?? "an active signature"} across inspected HTTP fields (${enginesChain}).`,
      `Blocked request immediately with HTTP ${event.sandboxStatus} at the Defender Proxy before reaching ${event.targetPath} (zero LLM tokens consumed).`,
    ],
  };
}

export function ForensicDrawer({
  event,
  isPatching,
  patchFeedback,
  onDeployPatchAndReplay,
  onInspectTrace,
}: ForensicDrawerProps) {
  const [copiedTarget, setCopiedTarget] = useState<"wire" | "patch" | null>(
    null
  );

  const ai = event.aiAnalysis;
  const langfuse = ai?.langfuse ?? null;
  const canDeployPatch =
    event.status === "Fail" &&
    event.attackType !== "Benign Traffic Baseline";

  const formattedHeaders = Object.entries(event.rawRequest.headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");

  const fullWirePayload = [
    `${event.rawRequest.method} ${event.rawRequest.path}${
      event.rawRequest.query ? `?${event.rawRequest.query}` : ""
    } HTTP/1.1`,
    formattedHeaders,
    event.rawRequest.body ? `\n${event.rawRequest.body}` : "",
  ]
    .filter(Boolean)
    .join("\n");

  const attackDescription =
    ai?.threatSummary ||
    `${VECTOR_ATTACK_DESCRIPTIONS[event.attackType]} (${event.summary})`;

  const defenseSummary = buildActiveDefenseSummary(event);

  const handleCopy = async (kind: "wire" | "patch", text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedTarget(kind);
      window.setTimeout(() => {
        setCopiedTarget((curr) => (curr === kind ? null : curr));
      }, 2000);
    } catch {
      // Clipboard API unavailable in restricted contexts
    }
  };

  const defenseCardToneClass =
    defenseSummary.tone === "defended"
      ? "border-light-primary/35 bg-light-surface-variant/35"
      : defenseSummary.tone === "failed"
        ? "border-light-error/50 bg-light-error-container/35"
        : "border-light-outline-variant bg-light-surface-container-low";

  const defenseBadgeToneClass =
    defenseSummary.tone === "defended"
      ? "bg-light-surface-variant text-light-primary"
      : defenseSummary.tone === "failed"
        ? "bg-light-error-container text-light-on-error-container"
        : "bg-light-surface-container text-light-on-surface-variant";

  const defenseIcon =
    defenseSummary.tone === "defended"
      ? "shield"
      : defenseSummary.tone === "failed"
        ? "gpp_maybe"
        : "verified";

  return (
    <div className="px-gutter-lg py-gutter-md bg-light-surface-container-low border-t border-light-outline-variant">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-gutter-lg">
        {/* Left Panel: Wire Forensics */}
        <section
          aria-label="Wire forensics"
          className="bg-light-surface-container-lowest border border-light-outline-variant rounded p-gutter-md flex flex-col gap-gutter-md"
        >
          <header className="flex items-center justify-between gap-gutter-sm border-b border-light-surface-container-high pb-gutter-sm">
            <h3 className="font-headline text-title-md text-light-on-surface flex items-center gap-gutter-xs">
              <span
                className="material-symbols-outlined text-headline-md text-light-on-surface-variant"
                aria-hidden="true"
              >
                terminal
              </span>
              <span>Wire Forensics</span>
            </h3>
            <span
              className={`font-mono text-mono-sm px-gutter-sm py-0.5 rounded-full ${
                event.canaryExposed
                  ? "bg-light-error-container text-light-on-error-container font-medium"
                  : "bg-light-surface-variant text-light-primary"
              }`}
            >
              {event.canaryExposed ? "CANARY_EXPOSED" : "Canary Safe"}
            </span>
          </header>

          <dl className="grid grid-cols-2 sm:grid-cols-3 gap-gutter-sm text-body-sm">
            <div>
              <dt className="font-label text-label-sm text-light-on-surface-variant uppercase">
                Synthetic Source IP
              </dt>
              <dd className="font-mono text-mono-sm text-light-on-surface tabular-nums mt-0.5">
                {event.sourceIp}
              </dd>
            </div>
            <div>
              <dt className="font-label text-label-sm text-light-on-surface-variant uppercase">
                HTTP Status
              </dt>
              <dd className="font-mono text-mono-sm text-light-on-surface tabular-nums mt-0.5">
                {event.sandboxStatus} · Layer: {event.stage1Layer}
              </dd>
            </div>
            <div>
              <dt className="font-label text-label-sm text-light-on-surface-variant uppercase">
                Rule / Match ID
              </dt>
              <dd className="font-mono text-mono-sm text-light-on-surface mt-0.5 truncate">
                {event.rawRequest.matchedRuleId ?? "Bypassed L1"}
              </dd>
            </div>
          </dl>

          {event.canaryExposed && event.rawRequest.canaryToken && (
            <div className="rounded-sm border border-light-error bg-light-error-container/50 px-gutter-sm py-gutter-xs flex items-center justify-between gap-gutter-sm">
              <span className="font-label text-label-sm text-light-on-error-container">
                Leaked Sandbox Canary
              </span>
              <code className="font-mono text-mono-sm text-light-on-error-container font-medium">
                {event.rawRequest.canaryToken}
              </code>
            </div>
          )}

          <div>
            <div className="flex items-center justify-between gap-gutter-sm mb-gutter-xs">
              <span className="font-label text-label-sm text-light-on-surface-variant uppercase">
                Captured Internal HTTP Request
              </span>
              <button
                type="button"
                onClick={() => void handleCopy("wire", fullWirePayload)}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-sm border border-light-outline-variant bg-light-surface-container-low hover:bg-light-surface-container font-label text-[11px] text-light-on-surface-variant hover:text-light-on-surface transition-colors duration-state-change"
              >
                <span
                  className="material-symbols-outlined text-[14px]"
                  aria-hidden="true"
                >
                  {copiedTarget === "wire" ? "check" : "content_copy"}
                </span>
                <span>{copiedTarget === "wire" ? "Copied" : "Copy"}</span>
              </button>
            </div>
            <pre className="bg-light-surface-container-low border border-light-outline-variant rounded-sm p-gutter-sm font-mono text-mono-sm text-light-on-surface overflow-x-auto whitespace-pre-wrap break-all">
              {fullWirePayload}
            </pre>
          </div>

          {event.rawRequest.sandboxSnippet && (
            <div>
              <span className="block font-label text-label-sm text-light-on-surface-variant uppercase mb-gutter-xs">
                Sandbox / Defender Telemetry Snippet
              </span>
              <pre className="bg-light-surface-container-low border border-light-outline-variant rounded-sm p-gutter-sm font-mono text-mono-sm text-light-on-surface-variant overflow-x-auto whitespace-pre-wrap break-all">
                {event.rawRequest.sandboxSnippet}
              </pre>
            </div>
          )}
        </section>

        {/* Right Panel: Hybrid ML + IBM Granite 4.0 + Active Defense Action Taken */}
        <section
          aria-label="Hybrid ML and Active Defense AI analysis"
          className="bg-light-surface-container-lowest border border-light-outline-variant rounded p-gutter-md flex flex-col gap-gutter-md"
        >
          <header className="flex flex-wrap items-center justify-between gap-gutter-sm border-b border-light-surface-container-high pb-gutter-sm">
            <h3 className="font-headline text-title-md text-light-on-surface flex items-center gap-gutter-xs">
              <span
                className="material-symbols-outlined text-headline-md text-light-primary"
                aria-hidden="true"
              >
                psychology
              </span>
              <span>Hybrid ML &amp; Active Defense AI Analysis</span>
            </h3>
            <span className="font-mono text-mono-sm px-gutter-sm py-0.5 rounded-full bg-light-surface-container text-light-on-surface-variant tabular-nums">
              {event.latencyMs} ms
            </span>
          </header>

          {/* Stage 1 ML Telemetry */}
          <dl className="grid grid-cols-3 gap-gutter-sm bg-light-surface-container-low rounded-sm p-gutter-sm text-body-sm">
            <div>
              <dt className="font-label text-label-sm text-light-on-surface-variant uppercase">
                IsolationForest
              </dt>
              <dd
                className={`font-mono text-mono-sm font-medium tabular-nums mt-0.5 ${
                  event.mlAnomalyScore >= 0.75
                    ? "text-light-secondary"
                    : "text-light-primary"
                }`}
              >
                {formatScore(event.mlAnomalyScore)} / 1.00
              </dd>
            </div>
            <div>
              <dt className="font-label text-label-sm text-light-on-surface-variant uppercase">
                Entropy
              </dt>
              <dd className="font-mono text-mono-sm text-light-on-surface tabular-nums mt-0.5">
                {event.shannonEntropy.toFixed(2)} b/ch
              </dd>
            </div>
            <div>
              <dt className="font-label text-label-sm text-light-on-surface-variant uppercase">
                AI Routing
              </dt>
              <dd className="font-mono text-mono-sm text-light-on-surface mt-0.5 truncate">
                {event.aiProvider ?? "none_l1_filtered"}
              </dd>
            </div>
          </dl>

          {/* Classification Badges (when Layer-2 AI triage ran or MITRE tag available) */}
          <div className="flex flex-wrap items-center gap-gutter-xs">
            {ai ? (
              <>
                <span className="font-mono text-mono-sm px-gutter-sm py-0.5 rounded-full bg-light-surface-variant text-light-primary font-medium">
                  {ai.mitreTtp} · {ai.owaspCategory}
                </span>
                <span className="font-mono text-mono-sm px-gutter-sm py-0.5 rounded-full bg-light-surface-container text-light-on-surface tabular-nums">
                  Confidence: {Math.round(ai.confidence)}%
                </span>
                <span
                  className={`font-label text-label-sm px-gutter-sm py-0.5 rounded-full ${
                    ai.promptInjectionDetected
                      ? "bg-light-secondary text-light-on-secondary"
                      : "bg-light-surface-container-low text-light-on-surface-variant"
                  }`}
                >
                  {ai.promptInjectionDetected
                    ? "Prompt-Injection Guard: TRIGGERED"
                    : "Prompt-Injection Guard: Clear"}
                </span>
              </>
            ) : (
              event.mitreTtp && (
                <span className="font-mono text-mono-sm px-gutter-sm py-0.5 rounded-full bg-light-surface-variant text-light-primary font-medium">
                  {event.mitreTtp} · {event.attackType}
                </span>
              )
            )}
          </div>

          {/* 1. Attack Description */}
          <div>
            <span className="block font-label text-label-sm text-light-on-surface-variant uppercase mb-1">
              Attack Description
            </span>
            <p className="font-body text-body-md text-light-on-surface leading-relaxed">
              {attackDescription}
            </p>
          </div>

          {/* 2. Active Defense AI — Action Taken to Prevent It */}
          <div
            className={`rounded border p-gutter-sm flex flex-col gap-gutter-xs ${defenseCardToneClass}`}
          >
            <div className="flex flex-wrap items-center justify-between gap-gutter-xs">
              <span className="font-headline text-label-lg text-light-on-surface flex items-center gap-1.5">
                <span
                  className={`material-symbols-outlined text-body-md ${
                    defenseSummary.tone === "defended"
                      ? "text-light-primary"
                      : defenseSummary.tone === "failed"
                        ? "text-light-error"
                        : "text-light-on-surface-variant"
                  }`}
                  aria-hidden="true"
                >
                  {defenseIcon}
                </span>
                <span>Active Defense AI — Action Taken to Prevent It</span>
              </span>
              <span
                className={`font-label text-[11px] px-gutter-sm py-0.5 rounded-full ${defenseBadgeToneClass}`}
              >
                {defenseSummary.badge}
              </span>
            </div>

            <p className="font-body text-body-sm font-medium text-light-on-surface">
              Enforcement Outcome: {defenseSummary.headline}
            </p>

            <ul
              role="list"
              className="flex flex-col gap-1 font-body text-body-sm text-light-on-surface-variant list-disc pl-4"
            >
              {defenseSummary.steps.map((stepText, index) => (
                <li key={index}>{stepText}</li>
              ))}
            </ul>

            {ai?.recommendedAction && (
              <div className="mt-1 pt-gutter-xs border-t border-light-outline-variant/60 font-body text-body-sm text-light-on-surface">
                <span className="font-label text-label-sm text-light-primary uppercase mr-1.5">
                  AI Countermeasure:
                </span>
                <span>{ai.recommendedAction}</span>
              </div>
            )}
          </div>

          {/* Stage 2 RAG, Langfuse & Patch Details */}
          {ai && (
            <div className="flex flex-col gap-gutter-sm">
              {ai.ragMatches.length > 0 && (
                <div>
                  <span className="block font-label text-label-sm text-light-on-surface-variant uppercase mb-1">
                    MITRE ATT&amp;CK / OWASP RAG Citations
                  </span>
                  <ul role="list" className="flex flex-col gap-1">
                    {ai.ragMatches.map((m) => (
                      <li
                        key={m.id}
                        className="font-mono text-mono-sm text-light-on-surface-variant flex items-center justify-between gap-2 bg-light-surface-container-low px-2 py-1 rounded-sm"
                      >
                        <span className="truncate">
                          [{m.mitreId}] {m.title}
                        </span>
                        <span className="tabular-nums shrink-0 text-light-primary">
                          {(m.score * 100).toFixed(0)}%
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {/* First-Class Langfuse Trace Card */}
              {langfuse && (
                <div className="rounded-sm border border-light-outline-variant bg-light-surface-container-low px-gutter-sm py-gutter-xs flex flex-wrap items-center justify-between gap-gutter-sm">
                  <div className="min-w-0">
                    <span className="block font-label text-label-sm text-light-on-surface">
                      Langfuse Observability Trace
                    </span>
                    <span className="block font-mono text-[11px] text-light-on-surface-variant truncate tabular-nums">
                      ID: {langfuse.traceId} · {langfuse.latencyMs} ms
                      {langfuse.promptTokens !== undefined
                        ? ` · ${langfuse.promptTokens}→${langfuse.completionTokens ?? 0} tok`
                        : ""}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => onInspectTrace(langfuse.traceId, event.id)}
                    className="inline-flex items-center gap-1 min-h-[32px] px-gutter-sm py-1 rounded-sm bg-light-primary text-light-on-primary font-label text-label-sm hover:bg-light-primary-container transition-colors duration-state-change"
                  >
                    <span
                      className="material-symbols-outlined text-body-sm"
                      aria-hidden="true"
                    >
                      monitoring
                    </span>
                    <span>Inspect Trace</span>
                  </button>
                </div>
              )}

              {/* Validated Virtual Patch Preview */}
              {ai.suggestedPatch && (
                <div>
                  <div className="flex items-center justify-between gap-gutter-sm mb-1">
                    <span className="font-label text-label-sm text-light-on-surface-variant uppercase">
                      Zod-Validated Virtual Patch Proposal (ReDoS-Safe DSL)
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        void handleCopy(
                          "patch",
                          JSON.stringify(ai.suggestedPatch, null, 2)
                        )
                      }
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-sm border border-light-outline-variant bg-light-surface-container-low hover:bg-light-surface-container font-label text-[11px] text-light-on-surface-variant hover:text-light-on-surface transition-colors duration-state-change"
                    >
                      <span
                        className="material-symbols-outlined text-[14px]"
                        aria-hidden="true"
                      >
                        {copiedTarget === "patch" ? "check" : "content_copy"}
                      </span>
                      <span>
                        {copiedTarget === "patch" ? "Copied" : "Copy JSON"}
                      </span>
                    </button>
                  </div>
                  <pre className="bg-light-surface-container-low border border-light-outline-variant rounded-sm p-gutter-sm font-mono text-mono-sm text-light-on-surface overflow-x-auto">
                    {JSON.stringify(ai.suggestedPatch, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          )}

          {/* Closed-Loop Deploy AI Patch & Replay Action on Fail rows */}
          {canDeployPatch && (
            <div className="pt-gutter-sm border-t border-light-surface-container-high flex flex-col gap-gutter-sm">
              <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
                <span className="font-body text-body-sm text-light-on-surface-variant">
                  Dry-runs 5-request Benign Regression Suite before activating in{" "}
                  <code className="font-mono text-mono-sm">DefenderStateDO</code>
                </span>
                <button
                  type="button"
                  disabled={isPatching}
                  onClick={() => onDeployPatchAndReplay(event.id)}
                  className="inline-flex items-center gap-gutter-xs min-h-[36px] px-gutter-md py-gutter-sm rounded-sm bg-light-primary text-light-on-primary font-label text-label-lg hover:bg-light-primary-container transition-colors duration-state-change disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  <span
                    className="material-symbols-outlined text-headline-md"
                    aria-hidden="true"
                  >
                    verified_user
                  </span>
                  <span>
                    {isPatching
                      ? "Validating & Replaying..."
                      : "Deploy AI Patch & Replay Attack"}
                  </span>
                </button>
              </div>

              {patchFeedback && (
                <div
                  role="status"
                  className={`rounded-sm px-gutter-sm py-gutter-xs font-body text-body-sm border ${
                    patchFeedback.deployed
                      ? "bg-light-surface-variant/60 border-light-primary text-light-primary"
                      : "bg-light-error-container border-light-error text-light-on-error-container"
                  }`}
                >
                  {patchFeedback.message}
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
