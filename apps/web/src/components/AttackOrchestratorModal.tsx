import { useCallback, useEffect, useId, useRef, useState } from "react";
import type {
  AttackVector,
  CampaignPlanRequest,
  WaveMode,
} from "@sentinellog/shared";
import { VECTOR_CATALOG } from "../lib/constants.js";

interface AttackOrchestratorModalProps {
  open: boolean;
  onClose: () => void;
  onLaunch: (config: CampaignPlanRequest) => void;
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

export function AttackOrchestratorModal({
  open,
  onClose,
  onLaunch,
}: AttackOrchestratorModalProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const descId = useId();
  const waveModeId = useId();
  const intensityId = useId();
  const evasionId = useId();
  const errorId = useId();

  const [selectedVectors, setSelectedVectors] = useState<AttackVector[]>(() =>
    VECTOR_CATALOG.filter((v) => v.defaultChecked).map((v) => v.vector)
  );
  const [waveMode, setWaveMode] = useState<WaveMode>("single");
  const [concurrency, setConcurrency] = useState<number>(3);
  const [evasion, setEvasion] = useState<boolean>(false);
  const [validationError, setValidationError] = useState<string>("");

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

    if (open && !dialog.open) {
      dialog.removeAttribute("data-closing");
      dialog.showModal();
    } else if (!open && dialog.open) {
      void animatedClose();
    }
  }, [open, animatedClose]);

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

    // Safari fallback for declarative closedby="any" light-dismiss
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

  const toggleVector = (vector: AttackVector) => {
    setValidationError("");
    setSelectedVectors((prev) =>
      prev.includes(vector)
        ? prev.filter((item) => item !== vector)
        : [...prev, vector]
    );
  };

  const handleSelectAll = () => {
    setValidationError("");
    if (selectedVectors.length === VECTOR_CATALOG.length) {
      setSelectedVectors(["SQL Injection"]);
    } else {
      setSelectedVectors(VECTOR_CATALOG.map((v) => v.vector));
    }
  };

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (selectedVectors.length === 0) {
      setValidationError("Select at least one attack or baseline vector to dispatch.");
      return;
    }
    setValidationError("");
    void animatedClose();
    onLaunch({
      vectors: selectedVectors,
      waveMode,
      concurrency,
      evasion,
      preset: "custom",
    });
  };

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      aria-describedby={descId}
      {...({ closedby: "any" } as Record<string, string>)}
      className="sentinel-dialog w-[min(46rem,calc(100vw-2rem))] max-h-[90vh] rounded-md border border-light-outline-variant bg-light-surface-container-lowest text-light-on-surface p-0 shadow-xl m-auto"
    >
      <div className="flex flex-col max-h-[90vh]">
      <header className="flex items-start justify-between gap-gutter-md px-gutter-lg py-gutter-md border-b border-light-outline-variant shrink-0">
        <div>
          <div className="flex items-center gap-gutter-sm">
            <span
              className="material-symbols-outlined text-light-secondary text-headline-md"
              aria-hidden="true"
            >
              bolt
            </span>
            <h1
              id={titleId}
              className="font-headline text-headline-md text-light-on-surface"
            >
              Attack Orchestrator
            </h1>
          </div>
          <p
            id={descId}
            className="font-body text-body-sm text-light-on-surface-variant mt-gutter-xs"
          >
            Select one or more isolated sandbox vectors to dispatch over private
            Service Bindings.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void animatedClose()}
          aria-label="Close Attack Orchestrator"
          className="min-w-[32px] min-h-[32px] inline-flex items-center justify-center rounded-sm text-light-on-surface-variant hover:bg-light-surface-container hover:text-light-on-surface transition-colors duration-state-change"
        >
          <span className="material-symbols-outlined text-headline-md" aria-hidden="true">
            close
          </span>
        </button>
      </header>

      <form
        onSubmit={handleSubmit}
        noValidate
        className="flex flex-col min-h-0 flex-1"
      >
        <div className="p-gutter-lg overflow-y-auto flex flex-col gap-gutter-lg">
        <fieldset className="border-0 p-0 m-0">
          <div className="flex items-center justify-between mb-gutter-sm">
            <legend className="font-label text-label-lg text-light-on-surface">
              Attack Palette (Multi-select · 100% Isolated Sandbox)
            </legend>
            <button
              type="button"
              onClick={handleSelectAll}
              className="font-label text-label-sm text-light-primary hover:underline"
            >
              {selectedVectors.length === VECTOR_CATALOG.length
                ? "Reset selection"
                : `Select all ${VECTOR_CATALOG.length} vectors`}
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-sm">
            {VECTOR_CATALOG.map((item) => {
              const checked = selectedVectors.includes(item.vector);
              const inputId = `vec-${item.mitre.toLowerCase().replace(/[^a-z0-9]/g, "-")}`;
              return (
                <div
                  key={item.vector}
                  className={`flex items-start gap-gutter-sm p-gutter-sm rounded border transition-colors duration-state-change ${
                    checked
                      ? item.isBenign
                        ? "border-light-primary bg-light-surface-variant/40"
                        : "border-light-secondary bg-light-surface-container-low"
                      : "border-light-outline-variant bg-light-surface-container-lowest hover:border-light-secondary"
                  }`}
                >
                  <input
                    id={inputId}
                    type="checkbox"
                    name="attackVector"
                    value={item.vector}
                    checked={checked}
                    onChange={() => toggleVector(item.vector)}
                    className="mt-1 w-4 h-4 rounded-sm accent-light-secondary cursor-pointer shrink-0"
                  />
                  <label htmlFor={inputId} className="cursor-pointer flex-1 min-w-0">
                    <span className="flex items-center justify-between gap-1">
                      <span className="font-headline text-title-md text-light-on-surface truncate">
                        {item.label}
                      </span>
                      <span className="font-mono text-[11px] text-light-on-surface-variant shrink-0">
                        {item.mitre}
                      </span>
                    </span>
                    <span className="block font-body text-body-sm text-light-on-surface-variant mt-0.5">
                      {item.description}
                    </span>
                  </label>
                </div>
              );
            })}
          </div>

          {validationError && (
            <p
              id={errorId}
              role="alert"
              className="mt-gutter-sm font-body text-body-sm text-light-error"
            >
              {validationError}
            </p>
          )}
        </fieldset>

        {/* Wave Schedule & Capped Intensity Configuration */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-md bg-light-surface-container-low p-gutter-md rounded border border-light-outline-variant">
          <div>
            <label
              htmlFor={waveModeId}
              className="block font-label text-label-sm text-light-on-surface-variant mb-gutter-xs"
            >
              Wave Schedule
            </label>
            <select
              id={waveModeId}
              name="waveMode"
              value={waveMode}
              onChange={(e) => setWaveMode(e.target.value as WaveMode)}
              className="w-full min-h-[38px] rounded-sm border border-light-outline-variant bg-light-surface-container-lowest font-body text-body-sm text-light-on-surface px-gutter-sm py-gutter-xs"
            >
              <option value="single">Single Immediate Burst</option>
              <option value="multi">Multi-Wave (3 waves)</option>
              <option value="killchain">Kill-Chain Sequence</option>
            </select>
          </div>

          <div>
            <div className="flex items-center justify-between mb-gutter-xs">
              <label
                htmlFor={intensityId}
                className="font-label text-label-sm text-light-on-surface-variant"
              >
                Intensity (Capped)
              </label>
              <span className="font-mono text-mono-sm text-light-on-surface tabular-nums">
                Level {concurrency} / 8
              </span>
            </div>
            <input
              id={intensityId}
              name="concurrency"
              type="range"
              min={1}
              max={8}
              value={concurrency}
              onChange={(e) => setConcurrency(Number(e.target.value))}
              className="w-full min-h-[34px] accent-light-secondary cursor-pointer"
            />
          </div>

          <div className="sm:col-span-2 flex items-center gap-gutter-sm pt-gutter-sm border-t border-light-outline-variant">
            <input
              id={evasionId}
              name="evasion"
              type="checkbox"
              checked={evasion}
              onChange={(e) => setEvasion(e.target.checked)}
              className="w-4 h-4 rounded-sm accent-light-secondary cursor-pointer shrink-0"
            />
            <label
              htmlFor={evasionId}
              className="font-body text-body-sm text-light-on-surface cursor-pointer"
            >
              Enable payload encoding evasion (double URL-encoding, semantic
              tautologies, and indirect prompt overrides)
            </label>
          </div>
        </div>

        </div>

        <footer className="flex items-center justify-end gap-gutter-sm px-gutter-lg py-gutter-md border-t border-light-outline-variant bg-light-surface-container-low shrink-0">
          <button
            type="button"
            onClick={() => void animatedClose()}
            className="min-h-[38px] px-gutter-md py-gutter-sm rounded-sm border border-light-outline-variant bg-light-surface-container-lowest text-light-on-surface font-label text-label-lg hover:bg-light-surface-container transition-colors duration-state-change"
          >
            Cancel
          </button>
          <button
            type="submit"
            autoFocus
            className="inline-flex items-center gap-gutter-sm min-h-[38px] px-gutter-md py-gutter-sm rounded-sm bg-light-secondary text-light-on-secondary font-label text-label-lg hover:bg-light-error transition-colors duration-state-change"
          >
            <span
              className="material-symbols-outlined text-headline-md"
              aria-hidden="true"
            >
              play_arrow
            </span>
            <span>Launch Attack Wave</span>
          </button>
        </footer>
      </form>
      </div>
    </dialog>
  );
}
