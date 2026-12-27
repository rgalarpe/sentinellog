import { SentinelLogoIcon } from "./SentinelLogoIcon.js";

interface HeaderProps {
  langfuseConfigured: boolean;
  isRunningWave: boolean;
  isResetting: boolean;
  onResetSandbox: () => void;
  onOpenOrchestrator: () => void;
  onOpenManual: () => void;
}

export function Header({
  langfuseConfigured,
  isRunningWave,
  isResetting,
  onResetSandbox,
  onOpenOrchestrator,
  onOpenManual,
}: HeaderProps) {
  return (
    <header className="bg-light-surface-container-lowest border-b border-light-outline-variant sticky top-0 z-20">
      <div className="max-w-7xl mx-auto px-gutter-lg py-gutter-md flex flex-wrap items-center justify-between gap-gutter-md">
        <div className="flex items-center gap-gutter-sm">
          <SentinelLogoIcon className="w-10 h-10 shrink-0" />
          <div>
            <div className="flex items-center gap-1.5">
              <h1 className="font-headline text-headline-md text-light-on-surface">
                SentinelLog SOC Console
              </h1>
              <button
                type="button"
                onClick={onOpenManual}
                aria-label="About SentinelLog and User Manual"
                title="About SentinelLog & User Manual"
                className="inline-flex items-center justify-center w-7 h-7 rounded-full text-light-on-surface-variant hover:text-light-primary hover:bg-light-surface-variant/70 transition-colors duration-state-change"
              >
                <span
                  className="material-symbols-outlined text-[20px]"
                  aria-hidden="true"
                >
                  info
                </span>
              </button>
            </div>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Log Anomaly Detection &amp; Active Defense Simulator
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-sm">
          <span
            className="inline-flex items-center gap-gutter-xs px-gutter-sm py-gutter-xs rounded-full bg-light-surface-container-low border border-light-outline-variant font-label text-label-sm text-light-on-surface-variant"
            aria-label="Isolated sandbox runtime with IBM Granite 4.0 and Langfuse tracing"
          >
            <span
              className={`w-2 h-2 rounded-full ${
                langfuseConfigured ? "bg-light-primary" : "bg-light-outline"
              }`}
              aria-hidden="true"
            />
            <span>
              Isolated Sandbox · IBM Granite 4.0 ·{" "}
              {langfuseConfigured ? "Langfuse Live" : "Langfuse Ready"}
            </span>
          </span>

          <button
            type="button"
            onClick={onResetSandbox}
            disabled={isResetting || isRunningWave}
            className="inline-flex items-center justify-center gap-gutter-xs min-h-[36px] px-gutter-md py-gutter-sm rounded-sm border border-light-outline-variant bg-light-surface-container-lowest text-light-on-surface font-label text-label-lg transition-colors duration-state-change ease-state-change hover:bg-light-surface-container-low disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <span
              className="material-symbols-outlined text-headline-md"
              aria-hidden="true"
            >
              restart_alt
            </span>
            <span>{isResetting ? "Resetting..." : "Reset Sandbox"}</span>
          </button>

          <button
            type="button"
            onClick={onOpenOrchestrator}
            disabled={isRunningWave}
            className="inline-flex items-center justify-center gap-gutter-sm min-h-[36px] px-gutter-md py-gutter-sm rounded-sm bg-light-secondary text-light-on-secondary font-label text-label-lg transition-colors duration-state-change ease-state-change hover:bg-light-error disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <span
              className="material-symbols-outlined text-headline-md"
              aria-hidden="true"
            >
              bolt
            </span>
            <span>Attack Orchestrator</span>
          </button>
        </div>
      </div>
    </header>
  );
}
