import type { WaveProgressState } from "../hooks/useCampaignRunner.js";

interface WaveBannerProps {
  progress: WaveProgressState;
  onStopWave: () => void;
}

export function WaveBanner({ progress, onStopWave }: WaveBannerProps) {
  if (!progress.running && !progress.statusMessage) {
    return null;
  }

  return (
    <div
      className="bg-light-surface-container-lowest border border-light-secondary rounded px-gutter-md py-gutter-sm flex flex-col gap-gutter-sm"
      role="status"
      aria-live="polite"
    >
      <div className="flex flex-wrap items-center justify-between gap-gutter-md">
        <div className="flex items-center gap-gutter-sm min-w-0">
          <span
            className="material-symbols-outlined text-light-secondary text-headline-md shrink-0"
            aria-hidden="true"
          >
            radar
          </span>
          <p className="font-body text-body-md text-light-on-surface truncate">
            {progress.statusMessage}
          </p>
        </div>

        <div className="flex items-center gap-gutter-sm shrink-0">
          {progress.totalSteps > 0 && (
            <span className="font-mono text-mono-sm text-light-secondary tabular-nums">
              Step {progress.completedSteps} / {progress.totalSteps}
            </span>
          )}

          {progress.running && (
            <button
              type="button"
              onClick={onStopWave}
              className="inline-flex items-center gap-gutter-xs min-h-[30px] px-gutter-sm py-gutter-xs rounded-sm border border-light-error bg-light-error-container text-light-on-error-container font-label text-label-sm transition-colors duration-state-change hover:bg-light-error hover:text-light-on-error"
            >
              <span
                className="material-symbols-outlined text-body-md"
                aria-hidden="true"
              >
                stop_circle
              </span>
              <span>Stop Wave</span>
            </button>
          )}
        </div>
      </div>

      {progress.totalSteps > 0 && (
        <progress
          className="wave-progress w-full"
          value={progress.completedSteps}
          max={progress.totalSteps}
          aria-label="Attack wave step progress"
        />
      )}
    </div>
  );
}
