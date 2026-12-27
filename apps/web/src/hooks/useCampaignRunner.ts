import { useCallback, useRef, useState } from "react";
import type {
  AttackEvent,
  CampaignPlanRequest,
} from "@sentinellog/shared";
import { executeCampaignStep, planCampaign } from "../lib/api.js";

export interface WaveProgressState {
  running: boolean;
  campaignId: string | null;
  currentWave: number;
  totalWaves: number;
  completedSteps: number;
  totalSteps: number;
  statusMessage: string;
  aborted: boolean;
}

const INITIAL_PROGRESS: WaveProgressState = {
  running: false,
  campaignId: null,
  currentWave: 0,
  totalWaves: 0,
  completedSteps: 0,
  totalSteps: 0,
  statusMessage: "",
  aborted: false,
};

/**
 * Step-dispatched campaign executor (`POST /api/campaigns/plan` -> `POST /api/campaigns/step`).
 * Runs 1-2 concurrent steps at a time to stay safely under Workers Free's
 * 50-subrequest limit while streaming real-time row updates and supporting clean
 * mid-wave cancellation via AbortController.
 */
export function useCampaignRunner(callbacks: {
  onStepCompleted: (event: AttackEvent) => void;
  onCampaignFinished: (summary: string) => void;
  onError: (message: string) => void;
}) {
  const [progress, setProgress] = useState<WaveProgressState>(INITIAL_PROGRESS);
  const abortRef = useRef<AbortController | null>(null);
  const clearBannerTimerRef = useRef<number | null>(null);

  const stopWave = useCallback(() => {
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
    setProgress((prev) => ({
      ...prev,
      running: false,
      aborted: true,
      statusMessage: `Stopped wave at step ${prev.completedSteps} of ${prev.totalSteps}.`,
    }));
  }, []);

  const launchCampaign = useCallback(
    async (config: CampaignPlanRequest) => {
      if (clearBannerTimerRef.current) {
        window.clearTimeout(clearBannerTimerRef.current);
        clearBannerTimerRef.current = null;
      }

      if (abortRef.current) {
        abortRef.current.abort();
      }
      const controller = new AbortController();
      abortRef.current = controller;

      setProgress({
        running: true,
        campaignId: null,
        currentWave: 1,
        totalWaves: config.waveMode === "multi" ? 3 : 1,
        completedSteps: 0,
        totalSteps: 0,
        statusMessage: "Planning isolated sandbox campaign...",
        aborted: false,
      });

      try {
        const plan = await planCampaign(config, controller.signal);
        const totalSteps = plan.steps.length;
        const maxWorkers = Math.min(2, Math.max(1, config.concurrency >= 5 ? 2 : 1));

        setProgress({
          running: true,
          campaignId: plan.campaignId,
          currentWave: 1,
          totalWaves: plan.steps[0]?.totalWaves ?? 1,
          completedSteps: 0,
          totalSteps,
          statusMessage: `Executing wave 1/${plan.steps[0]?.totalWaves ?? 1} · Dispatching ${totalSteps} steps over internal Service Bindings...`,
          aborted: false,
        });

        let nextIdx = 0;
        let completed = 0;

        async function workerLoop(): Promise<void> {
          while (!controller.signal.aborted) {
            const idx = nextIdx;
            nextIdx += 1;
            if (idx >= plan.steps.length) return;

            const step = plan.steps[idx]!;
            setProgress((prev) => ({
              ...prev,
              currentWave: step.waveNumber,
              statusMessage: `Executing wave ${step.waveNumber}/${step.totalWaves} · ${step.vector}${step.evasion ? " (evasion)" : ""}`,
            }));

            const event = await executeCampaignStep(
              plan.campaignId,
              step,
              controller.signal
            );

            completed += 1;
            callbacks.onStepCompleted(event);

            setProgress((prev) => ({
              ...prev,
              currentWave: step.waveNumber,
              completedSteps: completed,
              statusMessage: `Executing wave ${step.waveNumber}/${step.totalWaves} · Step ${completed} / ${totalSteps}`,
            }));
          }
        }

        const runners = Array.from({ length: maxWorkers }, () => workerLoop());
        await Promise.all(runners);

        if (!controller.signal.aborted) {
          const summary = `Completed ${totalSteps} internal sandbox step${totalSteps === 1 ? "" : "s"} (${plan.campaignId}).`;
          setProgress((prev) => ({
            ...prev,
            running: false,
            completedSteps: totalSteps,
            statusMessage: summary,
          }));
          callbacks.onCampaignFinished(summary);

          clearBannerTimerRef.current = window.setTimeout(() => {
            setProgress(INITIAL_PROGRESS);
          }, 4500);
        }
      } catch (err) {
        if (controller.signal.aborted) {
          return;
        }
        const msg =
          err instanceof Error ? err.message : "Failed to execute campaign";
        setProgress(INITIAL_PROGRESS);
        callbacks.onError(msg);
      } finally {
        if (abortRef.current === controller) {
          abortRef.current = null;
        }
      }
    },
    [callbacks]
  );

  return {
    progress,
    launchCampaign,
    stopWave,
  };
}
