import type {
  AttackEvent,
  DeployPatchAndReplayResponse,
} from "@sentinellog/shared";
import { formatScore } from "../lib/constants.js";

interface ForensicDrawerProps {
  event: AttackEvent;
  isPatching: boolean;
  patchFeedback: DeployPatchAndReplayResponse | null;
  onDeployPatchAndReplay: (eventId: string) => void;
}

export function ForensicDrawer({
  event,
  isPatching,
  patchFeedback,
  onDeployPatchAndReplay,
}: ForensicDrawerProps) {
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
            <span className="block font-label text-label-sm text-light-on-surface-variant uppercase mb-gutter-xs">
              Captured Internal HTTP Request
            </span>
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

        {/* Right Panel: Hybrid ML + IBM Granite 4.0 + First-Class Langfuse Trace */}
        <section
          aria-label="Hybrid ML and IBM Granite AI analysis"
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
              <span>Hybrid ML &amp; IBM Granite 4.0 Trace</span>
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

          {/* Stage 2 IBM Granite 4.0 Analysis */}
          {ai ? (
            <div className="flex flex-col gap-gutter-sm">
              <div className="flex flex-wrap items-center gap-gutter-xs">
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
              </div>

              <p className="font-body text-body-md text-light-on-surface">
                {ai.threatSummary}
              </p>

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
                  {langfuse.configured && langfuse.traceUrl ? (
                    <a
                      href={langfuse.traceUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 px-gutter-sm py-1 rounded-sm bg-light-primary text-light-on-primary font-label text-label-sm hover:bg-light-primary-container transition-colors duration-state-change"
                    >
                      <span>Open Trace</span>
                      <span
                        className="material-symbols-outlined text-body-sm"
                        aria-hidden="true"
                      >
                        open_in_new
                      </span>
                    </a>
                  ) : (
                    <span className="font-mono text-[11px] px-2 py-0.5 rounded-full bg-light-surface-container text-light-on-surface-variant">
                      Local Trace · Configure Langfuse keys to stream
                    </span>
                  )}
                </div>
              )}

              {/* Validated Virtual Patch Preview */}
              {ai.suggestedPatch && (
                <div>
                  <span className="block font-label text-label-sm text-light-on-surface-variant uppercase mb-1">
                    Zod-Validated Virtual Patch Proposal (ReDoS-Safe DSL)
                  </span>
                  <pre className="bg-light-surface-container-low border border-light-outline-variant rounded-sm p-gutter-sm font-mono text-mono-sm text-light-on-surface overflow-x-auto">
                    {JSON.stringify(ai.suggestedPatch, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          ) : (
            <div className="rounded-sm border border-light-outline-variant bg-light-surface-container-low p-gutter-sm font-body text-body-sm text-light-on-surface-variant">
              {event.status === "Benign"
                ? "Verified clean baseline request. Skipped Layer-2 LLM triage to conserve tokens."
                : event.status === "Success"
                  ? "Mitigated deterministically at Layer 1 (0 LLM tokens consumed)."
                  : "AI SOC Analyst toggle is currently OFF. Re-enable AI SOC Analyst or deploy a validated Virtual Patch below to contain this bypass."}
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
