import { useCallback, useEffect, useId, useRef, useState } from "react";
import type { TracePreviewResponse } from "@sentinellog/shared";
import { fetchTracePreview } from "../lib/api.js";

export interface SelectedTraceTarget {
  traceId: string;
  eventId: string;
}

interface LangfuseTraceModalProps {
  target: SelectedTraceTarget | null;
  onClose: () => void;
}

let cachedDisplayTransitionSupport: boolean | undefined;

function canTransitionDisplay(): boolean {
  if (cachedDisplayTransitionSupport !== undefined) {
    return cachedDisplayTransitionSupport;
  }
  if (
    typeof window === "undefined" ||
    !window.CSS?.supports?.("transition-behavior", "allow-discrete") ||
    !document.body
  ) {
    return false;
  }
  const probe = document.createElement("div");
  probe.style.cssText =
    "transition: display 1s allow-discrete !important; display: block;";
  document.body.appendChild(probe);
  window.getComputedStyle(probe).display;
  probe.style.display = "none";
  cachedDisplayTransitionSupport =
    window.getComputedStyle(probe).display === "block";
  probe.remove();
  return cachedDisplayTransitionSupport;
}

function supportsTopLayerExit(): boolean {
  return (
    typeof window !== "undefined" &&
    Boolean(window.CSS?.supports?.("overlay", "auto")) &&
    canTransitionDisplay()
  );
}

function spanTypeBadgeClass(type: string): string {
  const upper = type.toUpperCase();
  if (upper === "GENERATION") {
    return "bg-light-surface-variant text-light-primary";
  }
  if (upper === "RETRIEVER") {
    return "bg-light-tertiary-container text-light-on-tertiary-container";
  }
  return "bg-light-surface-container-high text-light-on-surface";
}

function spanBarColor(type: string): string {
  const upper = type.toUpperCase();
  if (upper === "GENERATION") return "#00652C";
  if (upper === "RETRIEVER") return "#97344A";
  return "#3F493F";
}

export function LangfuseTraceModal({
  target,
  onClose,
}: LangfuseTraceModalProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const descId = useId();

  const [trace, setTrace] = useState<TracePreviewResponse | null>(null);
  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadTrace = useCallback(async (t: SelectedTraceTarget) => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchTracePreview(t.traceId, t.eventId);
      setTrace(data);
      const genSpan =
        data.observations.find((o) => o.type.toUpperCase() === "GENERATION") ??
        data.observations[0] ??
        null;
      setSelectedSpanId(genSpan?.id ?? null);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to load Langfuse trace"
      );
    } finally {
      setLoading(false);
    }
  }, []);

  const animatedClose = useCallback(async () => {
    const dialog = dialogRef.current;
    if (!dialog || !dialog.open) return;

    if (!supportsTopLayerExit()) {
      dialog.setAttribute("data-closing", "");
      const animations = dialog.getAnimations({ subtree: true });
      if (animations.length > 0) {
        await Promise.race([
          Promise.allSettled(animations.map((a) => a.finished)),
          new Promise((resolve) => window.setTimeout(resolve, 240)),
        ]);
      }
      if (!dialog.hasAttribute("data-closing")) return;
      dialog.removeAttribute("data-closing");
    }

    dialog.close();
  }, []);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (target) {
      if (!dialog.open) {
        dialog.removeAttribute("data-closing");
        dialog.showModal();
      }
      void loadTrace(target);
    } else if (dialog.open) {
      void animatedClose();
    }
  }, [target, loadTrace, animatedClose]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    const handleClose = () => {
      dialog.returnValue = "";
      dialog.removeAttribute("data-closing");
      onClose();
    };

    const handleCancel = (event: Event) => {
      if (!supportsTopLayerExit()) {
        event.preventDefault();
        void animatedClose();
      }
    };

    dialog.addEventListener("close", handleClose);
    dialog.addEventListener("cancel", handleCancel);

    // Safari fallback for closedby="any" light-dismiss
    let cleanupPointerFallback: (() => void) | undefined;
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      let pressedOutside = false;
      const isOutside = (e: PointerEvent) => {
        const rect = dialog.getBoundingClientRect();
        return (
          e.clientX < rect.left ||
          e.clientX > rect.right ||
          e.clientY < rect.top ||
          e.clientY > rect.bottom
        );
      };
      const onPointerDown = (e: PointerEvent) => {
        pressedOutside = isOutside(e);
      };
      const onPointerUp = (e: PointerEvent) => {
        if (pressedOutside && isOutside(e)) {
          void animatedClose();
        }
        pressedOutside = false;
      };
      dialog.addEventListener("pointerdown", onPointerDown);
      dialog.addEventListener("pointerup", onPointerUp);
      cleanupPointerFallback = () => {
        dialog.removeEventListener("pointerdown", onPointerDown);
        dialog.removeEventListener("pointerup", onPointerUp);
      };
    }

    return () => {
      dialog.removeEventListener("close", handleClose);
      dialog.removeEventListener("cancel", handleCancel);
      cleanupPointerFallback?.();
    };
  }, [onClose, animatedClose]);

  const activeSpan =
    trace?.observations.find((o) => o.id === selectedSpanId) ??
    trace?.observations[0] ??
    null;

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      aria-describedby={descId}
      {...({ closedby: "any" } as Record<string, string>)}
      className="sentinel-dialog w-[min(56rem,calc(100vw-2rem))] max-h-[88vh] rounded-md border border-light-outline-variant bg-light-surface-container-lowest text-light-on-surface p-0 shadow-xl m-auto"
    >
      <div className="flex flex-col max-h-[88vh]">
        {/* Header */}
        <header className="flex items-start justify-between gap-gutter-md px-gutter-lg py-gutter-md border-b border-light-outline-variant shrink-0">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-gutter-sm">
              <span
                className="material-symbols-outlined text-light-primary text-headline-md"
                aria-hidden="true"
              >
                monitoring
              </span>
              <h1
                id={titleId}
                className="font-headline text-headline-md text-light-on-surface"
              >
                Langfuse Observability Trace
              </h1>
              {trace && (
                <span
                  className={`font-label text-label-sm px-gutter-sm py-0.5 rounded-full ${
                    trace.source === "langfuse_live"
                      ? "bg-light-surface-variant text-light-primary"
                      : "bg-light-surface-container text-light-on-surface-variant"
                  }`}
                >
                  {trace.source === "langfuse_live"
                    ? "Verified Live · Langfuse Cloud v4 OTel"
                    : "Local Snapshot · Indexing in Langfuse"}
                </span>
              )}
            </div>
            <p
              id={descId}
              className="font-mono text-mono-sm text-light-on-surface-variant mt-gutter-xs truncate tabular-nums"
            >
              Trace ID: {target?.traceId ?? "—"}
              {trace?.sessionId ? ` · Session: ${trace.sessionId}` : ""}
            </p>
          </div>

          <div className="flex items-center gap-gutter-xs shrink-0">
            {target && (
              <button
                type="button"
                disabled={loading}
                onClick={() => void loadTrace(target)}
                aria-label="Refresh trace from Langfuse Cloud"
                className="min-w-[32px] min-h-[32px] inline-flex items-center justify-center rounded-sm border border-light-outline-variant text-light-on-surface-variant hover:bg-light-surface-container hover:text-light-on-surface transition-colors duration-state-change disabled:opacity-50"
              >
                <span
                  className="material-symbols-outlined text-headline-md"
                  aria-hidden="true"
                >
                  refresh
                </span>
              </button>
            )}
            <button
              type="button"
              onClick={() => void animatedClose()}
              aria-label="Close Langfuse Trace Preview"
              className="min-w-[32px] min-h-[32px] inline-flex items-center justify-center rounded-sm text-light-on-surface-variant hover:bg-light-surface-container hover:text-light-on-surface transition-colors duration-state-change"
            >
              <span
                className="material-symbols-outlined text-headline-md"
                aria-hidden="true"
              >
                close
              </span>
            </button>
          </div>
        </header>

        {/* Scrollable Modal Body */}
        <div className="p-gutter-lg overflow-y-auto flex flex-col gap-gutter-md">
          {loading && !trace && (
            <div className="py-gutter-xl text-center font-body text-body-md text-light-on-surface-variant">
              Fetching live OpenTelemetry observations from Langfuse Cloud...
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-sm border border-light-error bg-light-error-container px-gutter-md py-gutter-sm font-body text-body-sm text-light-on-error-container"
            >
              {error}
            </div>
          )}

          {trace && (
            <>
              {/* Top KPI Strip */}
              <dl className="grid grid-cols-2 sm:grid-cols-4 gap-gutter-sm bg-light-surface-container-low border border-light-outline-variant rounded p-gutter-md">
                <div>
                  <dt className="font-label text-label-sm text-light-on-surface-variant uppercase">
                    Model
                  </dt>
                  <dd className="font-mono text-mono-sm text-light-on-surface mt-0.5 truncate">
                    {trace.model}
                  </dd>
                </div>
                <div>
                  <dt className="font-label text-label-sm text-light-on-surface-variant uppercase">
                    AI Provider
                  </dt>
                  <dd className="font-mono text-mono-sm text-light-primary font-medium mt-0.5 truncate">
                    {trace.provider}
                  </dd>
                </div>
                <div>
                  <dt className="font-label text-label-sm text-light-on-surface-variant uppercase">
                    Token Usage
                  </dt>
                  <dd className="font-mono text-mono-sm text-light-on-surface tabular-nums mt-0.5">
                    {trace.inputTokens} in → {trace.outputTokens} out ({trace.totalTokens})
                  </dd>
                </div>
                <div>
                  <dt className="font-label text-label-sm text-light-on-surface-variant uppercase">
                    Trace Duration
                  </dt>
                  <dd className="font-mono text-mono-sm text-light-on-surface tabular-nums mt-0.5">
                    {trace.totalLatencyMs} ms · {trace.environment}
                  </dd>
                </div>
              </dl>

              {/* Tags & Evaluation Scores */}
              {(trace.tags.length > 0 || trace.scores.length > 0) && (
                <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
                  <div className="flex flex-wrap items-center gap-gutter-xs">
                    {trace.tags.map((tag) => (
                      <span
                        key={tag}
                        className="font-mono text-[11px] px-gutter-sm py-0.5 rounded-full bg-light-surface-container text-light-on-surface-variant border border-light-outline-variant"
                      >
                        {tag}
                      </span>
                    ))}
                  </div>

                  <div className="flex flex-wrap items-center gap-gutter-xs">
                    {trace.scores.map((s) => (
                      <span
                        key={s.id}
                        className="font-mono text-mono-sm px-gutter-sm py-0.5 rounded-full bg-light-surface-variant text-light-primary tabular-nums"
                      >
                        {s.name}: {s.value.toFixed(2)}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* OTel Span Waterfall Tree */}
              <section aria-label="OpenTelemetry observation waterfall">
                <h2 className="font-headline text-title-md text-light-on-surface mb-gutter-xs">
                  Execution Waterfall ({trace.observations.length} observations)
                </h2>
                <div className="border border-light-outline-variant rounded overflow-hidden divide-y divide-light-surface-container-high">
                  {trace.observations.map((obs) => {
                    const isChild = Boolean(obs.parentObservationId);
                    const isSelected = activeSpan?.id === obs.id;
                    return (
                      <button
                        key={obs.id}
                        type="button"
                        aria-pressed={isSelected}
                        onClick={() => setSelectedSpanId(obs.id)}
                        className={`w-full px-gutter-md py-gutter-sm flex flex-col sm:flex-row sm:items-center justify-between gap-gutter-sm text-left transition-colors duration-state-change ${
                          isSelected
                            ? "bg-light-surface-variant/45"
                            : "bg-light-surface-container-lowest hover:bg-light-surface-container-low"
                        }`}
                      >
                        <div
                          className={`flex items-center gap-gutter-sm min-w-0 ${
                            isChild ? "sm:pl-5" : ""
                          }`}
                        >
                          {isChild && (
                            <span
                              className="font-mono text-mono-sm text-light-outline"
                              aria-hidden="true"
                            >
                              └─
                            </span>
                          )}
                          <span
                            className={`font-mono text-[11px] px-1.5 py-0.5 rounded-sm uppercase shrink-0 ${spanTypeBadgeClass(
                              obs.type
                            )}`}
                          >
                            {obs.type}
                          </span>
                          <span className="font-mono text-mono-sm text-light-on-surface font-medium truncate">
                            {obs.name}
                          </span>
                        </div>

                        <div className="flex items-center gap-gutter-sm sm:w-64 shrink-0">
                          <div className="flex-1 h-2.5 rounded-full bg-light-surface-container relative overflow-hidden">
                            <div
                              className="absolute top-0 bottom-0 rounded-full"
                              style={{
                                left: `${obs.offsetPct}%`,
                                width: `${obs.widthPct}%`,
                                backgroundColor: spanBarColor(obs.type),
                              }}
                            />
                          </div>
                          <span className="font-mono text-mono-sm text-light-on-surface-variant tabular-nums w-16 text-right shrink-0">
                            {obs.durationMs} ms
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </section>

              {/* Selected Span Input / Output / Metadata */}
              {activeSpan && (
                <section
                  aria-label="Selected observation details"
                  className="grid grid-cols-1 md:grid-cols-2 gap-gutter-md"
                >
                  <div className="flex flex-col gap-gutter-sm">
                    <div>
                      <span className="block font-label text-label-sm text-light-on-surface-variant uppercase mb-1">
                        {activeSpan.name} · Input
                      </span>
                      <pre className="bg-light-surface-container-low border border-light-outline-variant rounded-sm p-gutter-sm font-mono text-mono-sm text-light-on-surface overflow-x-auto max-h-48 whitespace-pre-wrap break-all">
                        {JSON.stringify(activeSpan.input, null, 2)}
                      </pre>
                    </div>

                    <div>
                      <span className="block font-label text-label-sm text-light-on-surface-variant uppercase mb-1">
                        {activeSpan.name} · Output
                      </span>
                      <pre className="bg-light-surface-container-low border border-light-outline-variant rounded-sm p-gutter-sm font-mono text-mono-sm text-light-on-surface overflow-x-auto max-h-48 whitespace-pre-wrap break-all">
                        {JSON.stringify(activeSpan.output, null, 2)}
                      </pre>
                    </div>
                  </div>

                  <div>
                    <span className="block font-label text-label-sm text-light-on-surface-variant uppercase mb-1">
                      OpenTelemetry &amp; Langfuse Metadata
                    </span>
                    <div className="bg-light-surface-container-low border border-light-outline-variant rounded-sm p-gutter-sm">
                      <dl className="flex flex-col gap-1.5 text-body-sm">
                        <div className="flex items-baseline justify-between gap-2 border-b border-light-surface-container-high pb-1">
                          <dt className="font-mono text-[11px] text-light-on-surface-variant">
                            observation_id
                          </dt>
                          <dd className="font-mono text-[11px] text-light-on-surface tabular-nums">
                            {activeSpan.id}
                          </dd>
                        </div>
                        <div className="flex items-baseline justify-between gap-2 border-b border-light-surface-container-high pb-1">
                          <dt className="font-mono text-[11px] text-light-on-surface-variant">
                            start_time
                          </dt>
                          <dd className="font-mono text-[11px] text-light-on-surface tabular-nums">
                            {activeSpan.startTime}
                          </dd>
                        </div>
                        {activeSpan.totalUsage > 0 && (
                          <div className="flex items-baseline justify-between gap-2 border-b border-light-surface-container-high pb-1">
                            <dt className="font-mono text-[11px] text-light-on-surface-variant">
                              tokens
                            </dt>
                            <dd className="font-mono text-[11px] text-light-primary tabular-nums">
                              {activeSpan.inputUsage} in / {activeSpan.outputUsage} out
                            </dd>
                          </div>
                        )}
                        {Object.entries(activeSpan.metadata).map(([k, v]) => (
                          <div
                            key={k}
                            className="flex items-baseline justify-between gap-2 border-b border-light-surface-container-high last:border-b-0 pb-1 last:pb-0"
                          >
                            <dt className="font-mono text-[11px] text-light-on-surface-variant shrink-0">
                              {k}
                            </dt>
                            <dd className="font-mono text-[11px] text-light-on-surface text-right truncate">
                              {typeof v === "string" || typeof v === "number" || typeof v === "boolean"
                                ? String(v)
                                : JSON.stringify(v)}
                            </dd>
                          </div>
                        ))}
                      </dl>
                    </div>
                  </div>
                </section>
              )}
            </>
          )}
        </div>

        {/* Footer */}
        <footer className="flex flex-wrap items-center justify-between gap-gutter-sm px-gutter-lg py-gutter-md border-t border-light-outline-variant bg-light-surface-container-low shrink-0">
          {trace?.langfuseUrl ? (
            <a
              href={trace.langfuseUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 font-label text-label-sm text-light-on-surface-variant hover:text-light-primary hover:underline"
            >
              <span>Open in Langfuse Console (Owner Login)</span>
              <span
                className="material-symbols-outlined text-body-sm"
                aria-hidden="true"
              >
                open_in_new
              </span>
            </a>
          ) : (
            <span className="font-body text-body-sm text-light-on-surface-variant">
              Read-only trace preview served via Edge Gateway proxy.
            </span>
          )}

          <button
            type="button"
            autoFocus
            onClick={() => void animatedClose()}
            className="min-h-[36px] px-gutter-md py-gutter-sm rounded-sm bg-light-primary text-light-on-primary font-label text-label-lg hover:bg-light-primary-container transition-colors duration-state-change"
          >
            Close
          </button>
        </footer>
      </div>
    </dialog>
  );
}
