import { useId } from "react";
import type {
  AttackVector,
  DashboardMetrics,
  DefensePosture,
  UpdatePostureRequest,
} from "@sentinellog/shared";
import { VECTOR_COLOR_MAP, formatPercent } from "../lib/constants.js";

interface DashboardCardsProps {
  metrics: DashboardMetrics;
  posture: DefensePosture;
  selectedVectorFilter: AttackVector | "";
  isUpdatingPosture: boolean;
  onSelectVectorFilter: (vector: AttackVector | "") => void;
  onTogglePosture: (patch: UpdatePostureRequest) => void;
}

const DONUT_RADIUS = 44;
const DONUT_CIRCUMFERENCE = 2 * Math.PI * DONUT_RADIUS;

export function DashboardCards({
  metrics,
  posture,
  selectedVectorFilter,
  isUpdatingPosture,
  onSelectVectorFilter,
  onTogglePosture,
}: DashboardCardsProps) {
  const wafId = useId();
  const rateId = useId();
  const mlId = useId();
  const aiId = useId();

  const activeEnginesCount = [
    posture.wafEnabled,
    posture.rateLimitEnabled,
    posture.mlScorerEnabled,
    posture.aiAnalystEnabled,
  ].filter(Boolean).length;

  let cumulativeOffset = 0;

  return (
    <section
      aria-label="Defender telemetry overview"
      className="grid grid-cols-1 lg:grid-cols-3 gap-gutter-lg items-stretch"
    >
      {/* Card 1: Attack Types Distribution */}
      <article className="bg-light-surface-container-lowest border border-light-outline-variant rounded p-gutter-lg flex flex-col justify-between gap-gutter-md h-full">
        <header className="flex items-start justify-between gap-gutter-sm">
          <div>
            <h2 className="font-headline text-title-md text-light-on-surface">
              Attack Types Distribution
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Click any vector to cross-filter the Attack Log
            </p>
          </div>
          <span className="font-mono text-mono-sm px-gutter-sm py-gutter-xs rounded-full bg-light-surface-container text-light-on-surface tabular-nums shrink-0">
            {metrics.totalEvents} event{metrics.totalEvents === 1 ? "" : "s"}
          </span>
        </header>

        <div className="flex items-center gap-gutter-sm">
          <div className="relative w-28 h-28 shrink-0 flex items-center justify-center">
            <svg
              viewBox="0 0 120 120"
              className="w-28 h-28 -rotate-90"
              role="img"
              aria-label={`Attack types distribution chart across ${metrics.totalEvents} events`}
            >
              <title>Attack Types Distribution Donut Chart</title>
              {metrics.totalEvents === 0 ? (
                <circle
                  cx="60"
                  cy="60"
                  r={DONUT_RADIUS}
                  fill="none"
                  stroke="#E0E3E2"
                  strokeWidth="18"
                />
              ) : (
                metrics.distribution.map((slice) => {
                  const pct = slice.count / metrics.totalEvents;
                  const dash = pct * DONUT_CIRCUMFERENCE;
                  const offset = cumulativeOffset;
                  cumulativeOffset += dash;
                  const color = VECTOR_COLOR_MAP[slice.attackType] || "#6F7A6E";
                  const isSelected = selectedVectorFilter === slice.attackType;

                  return (
                    <circle
                      key={slice.attackType}
                      cx="60"
                      cy="60"
                      r={DONUT_RADIUS}
                      fill="none"
                      stroke={color}
                      strokeWidth={isSelected ? "21" : "18"}
                      strokeDasharray={`${dash} ${DONUT_CIRCUMFERENCE - dash}`}
                      strokeDashoffset={-offset}
                      className="cursor-pointer transition-opacity duration-state-change"
                      opacity={
                        selectedVectorFilter && !isSelected ? 0.35 : 1
                      }
                      onClick={() =>
                        onSelectVectorFilter(
                          isSelected ? "" : slice.attackType
                        )
                      }
                    />
                  );
                })
              )}
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
              <span className="font-headline text-headline-md text-light-on-surface tabular-nums">
                {metrics.totalEvents}
              </span>
              <span className="font-label text-label-sm text-light-on-surface-variant">
                Total
              </span>
            </div>
          </div>

          <ul
            role="list"
            className="flex-1 flex flex-col gap-gutter-xs text-body-sm max-h-36 overflow-y-auto pr-1"
          >
            {metrics.distribution.length === 0 ? (
              <li className="font-body text-body-sm text-light-on-surface-variant">
                No attacks dispatched yet.
              </li>
            ) : (
              metrics.distribution.map((slice) => {
                const color = VECTOR_COLOR_MAP[slice.attackType] || "#6F7A6E";
                const isSelected = selectedVectorFilter === slice.attackType;
                return (
                  <li key={slice.attackType}>
                    <button
                      type="button"
                      aria-pressed={isSelected}
                      onClick={() =>
                        onSelectVectorFilter(
                          isSelected ? "" : slice.attackType
                        )
                      }
                      className={`w-full min-h-[26px] px-1.5 py-0.5 rounded-sm flex items-center justify-between gap-gutter-xs text-left transition-colors duration-state-change ${
                        isSelected
                          ? "bg-light-surface-variant text-light-primary font-medium"
                          : "hover:bg-light-surface-container-low text-light-on-surface"
                      }`}
                    >
                      <span className="flex items-center gap-gutter-xs truncate">
                        <span
                          className="w-2.5 h-2.5 rounded-full shrink-0"
                          style={{ backgroundColor: color }}
                          aria-hidden="true"
                        />
                        <span className="truncate">{slice.attackType}</span>
                      </span>
                      <span className="font-mono text-mono-sm text-light-on-surface-variant tabular-nums shrink-0">
                        {slice.count} ({Math.round(slice.percentage)}%)
                      </span>
                    </button>
                  </li>
                );
              })
            )}
          </ul>
        </div>
      </article>

      {/* Card 2: Defense Success Rate */}
      <article className="bg-light-surface-container-lowest border border-light-outline-variant rounded p-gutter-lg flex flex-col justify-between gap-gutter-md h-full">
        <header className="flex items-start justify-between gap-gutter-sm">
          <div>
            <h2 className="font-headline text-title-md text-light-on-surface">
              Defense Success Rate
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Blocked &amp; mitigated vs bypassed attacks
            </p>
          </div>
          <span
            className="material-symbols-outlined text-light-primary text-headline-md"
            aria-hidden="true"
          >
            verified_user
          </span>
        </header>

        <div className="flex flex-col gap-gutter-sm">
          <div className="flex items-baseline justify-between gap-gutter-sm">
            <p className="font-display text-display-lg text-light-primary tabular-nums">
              {formatPercent(metrics.defenseSuccessRate)}
            </p>
            <span className="font-label text-label-sm text-light-on-surface-variant">
              Mitigation Ratio
            </span>
          </div>

          <div
            className="w-full h-3 rounded-full bg-light-error-container overflow-hidden flex"
            role="progressbar"
            aria-label="Defense success proportion"
            aria-valuenow={Math.round(metrics.defenseSuccessRate)}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            <div
              className="h-full bg-light-primary transition-all duration-surface-enter"
              style={{
                width: `${
                  metrics.totalAttacks > 0 ? metrics.defenseSuccessRate : 0
                }%`,
              }}
            />
          </div>

          <div className="grid grid-cols-2 gap-gutter-sm pt-gutter-xs">
            <div className="bg-light-surface-container-low rounded-sm px-gutter-sm py-gutter-xs flex items-center justify-between">
              <span className="font-body text-body-sm text-light-on-surface-variant">
                Defended
              </span>
              <span className="font-mono text-mono-sm font-medium text-light-primary tabular-nums">
                {metrics.defendedCount}
              </span>
            </div>
            <div className="bg-light-surface-container-low rounded-sm px-gutter-sm py-gutter-xs flex items-center justify-between">
              <span className="font-body text-body-sm text-light-on-surface-variant">
                Failed
              </span>
              <span className="font-mono text-mono-sm font-medium text-light-error tabular-nums">
                {metrics.failedCount}
              </span>
            </div>
          </div>

          {metrics.benignCount > 0 && (
            <div className="flex items-center justify-between text-body-sm text-light-on-surface-variant pt-1 border-t border-light-surface-container-high">
              <span>Benign Baseline ({metrics.benignCount} reqs)</span>
              <span
                className={`font-mono text-mono-sm tabular-nums ${
                  metrics.falsePositiveCount > 0
                    ? "text-light-error font-medium"
                    : "text-light-primary"
                }`}
              >
                {metrics.falsePositiveCount} False Positive
                {metrics.falsePositiveCount === 1 ? "" : "s"}
              </span>
            </div>
          )}
        </div>
      </article>

      {/* Card 3: Active Defense Posture */}
      <article className="bg-light-surface-container-lowest border border-light-outline-variant rounded p-gutter-lg flex flex-col justify-between gap-gutter-md h-full">
        <header className="flex items-start justify-between gap-gutter-sm">
          <div>
            <h2 className="font-headline text-title-md text-light-on-surface">
              Active Defense Posture
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Live DefenderStateDO toggles &amp; MTTR
            </p>
          </div>
          <span className="font-mono text-mono-sm px-gutter-sm py-gutter-xs rounded-full bg-light-surface-variant text-light-primary tabular-nums shrink-0">
            {metrics.mttrMs} ms MTTR
          </span>
        </header>

        <div className="grid grid-cols-2 gap-gutter-sm">
          <div className="flex items-center justify-between gap-gutter-xs bg-light-surface-container-low rounded-sm px-gutter-sm py-gutter-xs min-h-[38px]">
            <label
              htmlFor={wafId}
              className="font-body text-body-sm text-light-on-surface cursor-pointer select-none"
            >
              WAF Signatures
            </label>
            <input
              id={wafId}
              type="checkbox"
              checked={posture.wafEnabled}
              disabled={isUpdatingPosture}
              onChange={(e) =>
                onTogglePosture({ wafEnabled: e.target.checked })
              }
              className="w-4 h-4 rounded-sm accent-light-primary cursor-pointer"
            />
          </div>

          <div className="flex items-center justify-between gap-gutter-xs bg-light-surface-container-low rounded-sm px-gutter-sm py-gutter-xs min-h-[38px]">
            <label
              htmlFor={rateId}
              className="font-body text-body-sm text-light-on-surface cursor-pointer select-none"
            >
              Rate Limiter
            </label>
            <input
              id={rateId}
              type="checkbox"
              checked={posture.rateLimitEnabled}
              disabled={isUpdatingPosture}
              onChange={(e) =>
                onTogglePosture({ rateLimitEnabled: e.target.checked })
              }
              className="w-4 h-4 rounded-sm accent-light-primary cursor-pointer"
            />
          </div>

          <div className="flex items-center justify-between gap-gutter-xs bg-light-surface-container-low rounded-sm px-gutter-sm py-gutter-xs min-h-[38px]">
            <label
              htmlFor={mlId}
              className="font-body text-body-sm text-light-on-surface cursor-pointer select-none"
            >
              ML Anomaly Scorer
            </label>
            <input
              id={mlId}
              type="checkbox"
              checked={posture.mlScorerEnabled}
              disabled={isUpdatingPosture}
              onChange={(e) =>
                onTogglePosture({ mlScorerEnabled: e.target.checked })
              }
              className="w-4 h-4 rounded-sm accent-light-primary cursor-pointer"
            />
          </div>

          <div className="flex items-center justify-between gap-gutter-xs bg-light-surface-container-low rounded-sm px-gutter-sm py-gutter-xs min-h-[38px]">
            <label
              htmlFor={aiId}
              className="font-body text-body-sm text-light-on-surface cursor-pointer select-none"
            >
              AI SOC Analyst
            </label>
            <input
              id={aiId}
              type="checkbox"
              checked={posture.aiAnalystEnabled}
              disabled={isUpdatingPosture}
              onChange={(e) =>
                onTogglePosture({ aiAnalystEnabled: e.target.checked })
              }
              className="w-4 h-4 rounded-sm accent-light-primary cursor-pointer"
            />
          </div>
        </div>

        {posture.activePatches.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            {posture.activePatches.slice(0, 3).map((patch) => (
              <span
                key={patch.id}
                title={`${patch.name} (${patch.targetField} · ${patch.matchType})`}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-light-surface-variant/70 border border-light-primary/25 font-mono text-[11px] text-light-primary max-w-full truncate"
              >
                <span
                  className="material-symbols-outlined text-[13px] shrink-0"
                  aria-hidden="true"
                >
                  verified_user
                </span>
                <span className="truncate">
                  {patch.id} · {patch.pattern}
                </span>
              </span>
            ))}
            {posture.activePatches.length > 3 && (
              <span className="font-mono text-[11px] text-light-on-surface-variant">
                +{posture.activePatches.length - 3} more
              </span>
            )}
          </div>
        )}

        <footer className="pt-gutter-sm border-t border-light-surface-container-high flex flex-wrap items-center justify-between gap-gutter-xs">
          <span className="font-body text-body-sm text-light-on-surface-variant">
            {activeEnginesCount} of 4 defense engines active
            {posture.activePatches.length > 0 && (
              <span className="ml-1.5 font-mono text-mono-sm text-light-primary">
                · {posture.activePatches.length} AI Patch
                {posture.activePatches.length === 1 ? "" : "es"}
              </span>
            )}
          </span>
          <span className="font-mono text-mono-sm text-light-on-surface-variant tabular-nums">
            Threshold: {posture.mlThreshold.toFixed(2)} · L1 Savings:{" "}
            {Math.round(metrics.l1TokenSavingsPct)}%
          </span>
        </footer>
      </article>
    </section>
  );
}
