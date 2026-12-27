import { Fragment, useId } from "react";
import type {
  AttackEvent,
  AttackVector,
  DeployPatchAndReplayResponse,
} from "@sentinellog/shared";
import { ForensicDrawer } from "./ForensicDrawer.js";

export type StatusFilter = "all" | "Success" | "Fail";

interface AttackLogTableProps {
  events: AttackEvent[];
  totalUnfilteredCount: number;
  statusFilter: StatusFilter;
  vectorFilter: AttackVector | "";
  searchQuery: string;
  expandedEventId: string | null;
  patchingEventId: string | null;
  patchFeedbackByEvent: Record<string, DeployPatchAndReplayResponse>;
  isRunningWave: boolean;
  onStatusFilterChange: (next: StatusFilter) => void;
  onVectorFilterClear: () => void;
  onSearchChange: (q: string) => void;
  onClearAllFilters: () => void;
  onToggleExpand: (eventId: string) => void;
  onDeployPatchAndReplay: (eventId: string) => void;
  onInspectTrace: (traceId: string, eventId: string) => void;
  onRunQuickDemo: () => void;
}

export function AttackLogTable({
  events,
  totalUnfilteredCount,
  statusFilter,
  vectorFilter,
  searchQuery,
  expandedEventId,
  patchingEventId,
  patchFeedbackByEvent,
  isRunningWave,
  onStatusFilterChange,
  onVectorFilterClear,
  onSearchChange,
  onClearAllFilters,
  onToggleExpand,
  onDeployPatchAndReplay,
  onInspectTrace,
  onRunQuickDemo,
}: AttackLogTableProps) {
  const captionId = useId();
  const searchInputId = useId();

  const hasActiveFilters =
    statusFilter !== "all" || Boolean(vectorFilter) || Boolean(searchQuery.trim());

  return (
    <section id="attack-log" aria-label="Attack and anomaly log">
      <div className="bg-light-surface-container-lowest border border-light-outline-variant rounded overflow-hidden">
        {/* Toolbar */}
        <div className="p-gutter-md border-b border-light-outline-variant flex flex-wrap items-center justify-between gap-gutter-md">
          <div>
            <div className="flex flex-wrap items-center gap-gutter-sm">
              <h2
                id={captionId}
                className="font-headline text-headline-md text-light-on-surface"
              >
                Attack &amp; Anomaly Log
              </h2>
              {totalUnfilteredCount > 0 && (
                <span className="font-mono text-[11px] px-gutter-sm py-0.5 rounded-full bg-light-surface-container text-light-on-surface-variant tabular-nums">
                  Showing {events.length} of {totalUnfilteredCount} event
                  {totalUnfilteredCount === 1 ? "" : "s"}
                </span>
              )}
            </div>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Expand any row to inspect wire forensics, Active Defense AI
              actions, IsolationForest score, and Langfuse traces.
            </p>
          </div>

          <search className="flex flex-wrap items-center gap-gutter-sm">
            <div
              className="inline-flex rounded-sm border border-light-outline-variant bg-light-surface-container-low p-gutter-xs gap-gutter-xs"
              role="group"
              aria-label="Filter logs by status"
            >
              {(
                [
                  { value: "all", label: "All" },
                  { value: "Success", label: "Defended" },
                  { value: "Fail", label: "Failed" },
                ] as const
              ).map((tab) => {
                const active = statusFilter === tab.value;
                return (
                  <button
                    key={tab.value}
                    type="button"
                    aria-pressed={active}
                    onClick={() => onStatusFilterChange(tab.value)}
                    className={`min-h-[28px] px-gutter-sm py-gutter-xs rounded-sm font-label text-label-sm transition-colors duration-state-change ${
                      active
                        ? "bg-light-surface-container-lowest text-light-on-surface shadow-2xs"
                        : "text-light-on-surface-variant hover:text-light-on-surface"
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>

            <div className="relative">
              <label htmlFor={searchInputId} className="visually-hidden">
                Filter attack logs by type, IP, payload, or MITRE ID
              </label>
              <input
                id={searchInputId}
                type="search"
                value={searchQuery}
                onChange={(e) => onSearchChange(e.target.value)}
                placeholder="Filter by type, IP, payload, or MITRE..."
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                className="w-64 min-h-[36px] rounded-sm border border-light-outline-variant bg-light-surface font-body text-body-sm text-light-on-surface px-gutter-sm py-gutter-xs"
              />
            </div>

            {vectorFilter && (
              <span className="inline-flex items-center gap-1 px-gutter-sm py-gutter-xs rounded-full bg-light-surface-variant text-light-primary font-label text-label-sm">
                <span>Vector: {vectorFilter}</span>
                <button
                  type="button"
                  aria-label={`Remove ${vectorFilter} filter`}
                  onClick={onVectorFilterClear}
                  className="inline-flex items-center justify-center rounded-full hover:bg-light-primary hover:text-light-on-primary w-5 h-5"
                >
                  <span className="material-symbols-outlined text-[14px]" aria-hidden="true">
                    close
                  </span>
                </button>
              </span>
            )}

            {hasActiveFilters && (
              <button
                type="button"
                onClick={onClearAllFilters}
                className="min-h-[32px] px-gutter-sm py-gutter-xs rounded-sm font-label text-label-sm text-light-primary hover:underline"
              >
                Clear Filters
              </button>
            )}
          </search>
        </div>

        {/* Accessible Scrollable Table */}
        <div
          tabIndex={0}
          role="region"
          aria-labelledby={captionId}
          className="table-scroll-region"
        >
          <table className="w-full text-left border-collapse">
            <caption className="visually-hidden">
              SentinelLog real-time attack and anomaly forensic events
            </caption>
            <thead className="bg-light-surface-container-low border-b border-light-outline-variant">
              <tr>
                <th
                  scope="col"
                  className="px-gutter-md py-gutter-sm font-label text-label-sm text-light-on-surface-variant uppercase whitespace-nowrap"
                >
                  Type of Attack
                </th>
                <th
                  scope="col"
                  className="px-gutter-md py-gutter-sm font-label text-label-sm text-light-on-surface-variant uppercase whitespace-nowrap"
                >
                  Date / Timestamp
                </th>
                <th
                  scope="col"
                  className="px-gutter-md py-gutter-sm font-label text-label-sm text-light-on-surface-variant uppercase"
                >
                  Attack Log (Click to Expand)
                </th>
                <th
                  scope="col"
                  className="px-gutter-md py-gutter-sm font-label text-label-sm text-light-on-surface-variant uppercase whitespace-nowrap"
                >
                  Action Taken
                </th>
                <th
                  scope="col"
                  className="px-gutter-md py-gutter-sm font-label text-label-sm text-light-on-surface-variant uppercase whitespace-nowrap"
                >
                  Status
                </th>
              </tr>
            </thead>

            <tbody className="divide-y divide-light-surface-container-high">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-gutter-md py-gutter-xl text-center">
                    {totalUnfilteredCount === 0 ? (
                      <div className="flex flex-col items-center gap-gutter-md max-w-lg mx-auto">
                        <p className="font-body text-body-md text-light-on-surface-variant">
                          No attack logs recorded yet. Open{" "}
                          <strong className="font-medium text-light-on-surface">
                            Attack Orchestrator
                          </strong>{" "}
                          or run the curated 6-step showcase wave (includes a
                          live semantic SQLi bypass ready for AI Virtual
                          Patching).
                        </p>
                        <button
                          type="button"
                          disabled={isRunningWave}
                          onClick={onRunQuickDemo}
                          className="inline-flex items-center gap-gutter-sm min-h-[38px] px-gutter-md py-gutter-sm rounded-sm bg-light-primary text-light-on-primary font-label text-label-lg hover:bg-light-primary-container transition-colors duration-state-change disabled:opacity-50"
                        >
                          <span
                            className="material-symbols-outlined text-headline-md"
                            aria-hidden="true"
                          >
                            play_circle
                          </span>
                          <span>Run Quick Demo Wave</span>
                        </button>
                      </div>
                    ) : (
                      <p className="font-body text-body-md text-light-on-surface-variant">
                        No attack log entries match the current filter.
                      </p>
                    )}
                  </td>
                </tr>
              ) : (
                events.map((row) => {
                  const isExpanded = expandedEventId === row.id;
                  const drawerId = `forensic-drawer-${row.id}`;
                  return (
                    <Fragment key={row.id}>
                      <tr
                        className={`transition-colors duration-state-change ${
                          isExpanded
                            ? "bg-light-surface-container-low"
                            : "hover:bg-light-surface-container-low"
                        }`}
                      >
                        <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                          <div className="font-body text-body-md font-medium text-light-on-surface">
                            {row.attackType}
                          </div>
                          {row.mitreTtp && (
                            <span className="font-mono text-[11px] text-light-on-surface-variant">
                              {row.mitreTtp}
                              {row.evasionEnabled ? " · EVASION" : ""}
                            </span>
                          )}
                        </td>

                        <td className="px-gutter-md py-gutter-sm font-mono text-mono-sm text-light-on-surface-variant tabular-nums whitespace-nowrap">
                          {row.createdAt}
                        </td>

                        <td className="px-gutter-md py-gutter-sm max-w-md">
                          <button
                            type="button"
                            aria-expanded={isExpanded}
                            aria-controls={drawerId}
                            onClick={() => onToggleExpand(row.id)}
                            className="w-full min-h-[32px] flex items-center gap-gutter-xs text-left font-mono text-mono-sm text-light-on-surface rounded-sm hover:text-light-primary"
                          >
                            <span
                              className="material-symbols-outlined text-body-md text-light-on-surface-variant shrink-0"
                              aria-hidden="true"
                            >
                              {isExpanded ? "expand_less" : "expand_more"}
                            </span>
                            <span className="truncate">{row.summary}</span>
                          </button>
                        </td>

                        <td className="px-gutter-md py-gutter-sm font-body text-body-sm text-light-on-surface">
                          <span>{row.actionTaken}</span>
                          {row.aiAnalysis?.langfuse && (
                            <span className="block font-mono text-[11px] text-light-primary">
                              Granite 4.0 · Langfuse Traced
                            </span>
                          )}
                        </td>

                        <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                          <StatusPill status={row.status} />
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr id={drawerId}>
                          <td colSpan={5} className="p-0">
                            <ForensicDrawer
                              event={row}
                              isPatching={patchingEventId === row.id}
                              patchFeedback={patchFeedbackByEvent[row.id] ?? null}
                              onDeployPatchAndReplay={onDeployPatchAndReplay}
                              onInspectTrace={onInspectTrace}
                            />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}

function StatusPill({ status }: { status: AttackEvent["status"] }) {
  if (status === "Success") {
    return (
      <span
        role="status"
        className="inline-flex items-center gap-gutter-xs px-gutter-sm py-gutter-xs rounded-full bg-light-surface-variant text-light-primary font-label text-label-sm"
      >
        <span className="material-symbols-outlined text-body-sm" aria-hidden="true">
          check_circle
        </span>
        <span>Success</span>
      </span>
    );
  }

  if (status === "Benign") {
    return (
      <span
        role="status"
        className="inline-flex items-center gap-gutter-xs px-gutter-sm py-gutter-xs rounded-full bg-light-surface-container text-light-on-surface-variant font-label text-label-sm"
      >
        <span className="material-symbols-outlined text-body-sm" aria-hidden="true">
          verified
        </span>
        <span>Benign</span>
      </span>
    );
  }

  return (
    <span
      role="status"
      className="inline-flex items-center gap-gutter-xs px-gutter-sm py-gutter-xs rounded-full bg-light-error-container text-light-on-error-container font-label text-label-sm"
    >
      <span className="material-symbols-outlined text-body-sm" aria-hidden="true">
        error
      </span>
      <span>Fail</span>
    </span>
  );
}
