import { useCallback, useEffect, useMemo, useState } from "react";
import type {
  AttackEvent,
  AttackVector,
  CampaignPlanRequest,
  DashboardMetrics,
  DefensePosture,
  DeployPatchAndReplayResponse,
  UpdatePostureRequest,
} from "@sentinellog/shared";
import { AttackLogTable, type StatusFilter } from "./components/AttackLogTable.js";
import { AttackOrchestratorModal } from "./components/AttackOrchestratorModal.js";
import { DashboardCards } from "./components/DashboardCards.js";
import { Header } from "./components/Header.js";
import {
  LangfuseTraceModal,
  type SelectedTraceTarget,
} from "./components/LangfuseTraceModal.js";
import { UserManualModal } from "./components/UserManualModal.js";
import { WaveBanner } from "./components/WaveBanner.js";
import { useCampaignRunner } from "./hooks/useCampaignRunner.js";
import {
  deployPatchAndReplay,
  fetchHealth,
  fetchLogs,
  fetchPosture,
  resetSandbox,
  updatePosture,
} from "./lib/api.js";

const EMPTY_METRICS: DashboardMetrics = {
  totalEvents: 0,
  totalAttacks: 0,
  defendedCount: 0,
  failedCount: 0,
  benignCount: 0,
  falsePositiveCount: 0,
  defenseSuccessRate: 0,
  mttrMs: 0,
  l1FilteredCount: 0,
  l1TokenSavingsPct: 0,
  distribution: [],
};

const DEFAULT_POSTURE: DefensePosture = {
  wafEnabled: true,
  rateLimitEnabled: true,
  mlScorerEnabled: true,
  aiAnalystEnabled: true,
  mlThreshold: 0.75,
  activePatches: [],
  updatedAt: "",
};

export function App() {
  const [events, setEvents] = useState<AttackEvent[]>([]);
  const [metrics, setMetrics] = useState<DashboardMetrics>(EMPTY_METRICS);
  const [posture, setPosture] = useState<DefensePosture>(DEFAULT_POSTURE);
  const [langfuseConfigured, setLangfuseConfigured] = useState(false);

  const [isModalOpen, setIsModalOpen] = useState(false);
  const [isManualOpen, setIsManualOpen] = useState(false);
  const [selectedTrace, setSelectedTrace] = useState<SelectedTraceTarget | null>(
    null
  );
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [vectorFilter, setVectorFilter] = useState<AttackVector | "">("");
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);

  const [isUpdatingPosture, setIsUpdatingPosture] = useState(false);
  const [isResetting, setIsResetting] = useState(false);
  const [patchingEventId, setPatchingEventId] = useState<string | null>(null);
  const [patchFeedbackByEvent, setPatchFeedbackByEvent] = useState<
    Record<string, DeployPatchAndReplayResponse>
  >({});

  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [liveAnnouncement, setLiveAnnouncement] = useState<string>("");

  const refreshLogs = useCallback(async () => {
    try {
      const data = await fetchLogs({ limit: 150 });
      setEvents(data.events);
      setMetrics(data.metrics);
    } catch (err) {
      setErrorBanner(
        err instanceof Error ? err.message : "Failed to load attack logs"
      );
    }
  }, []);

  useEffect(() => {
    void (async () => {
      try {
        const [health, logsData] = await Promise.all([
          fetchHealth(),
          fetchLogs({ limit: 150 }),
        ]);
        setLangfuseConfigured(health.langfuseConfigured);
        if (health.posture) {
          setPosture(health.posture);
        } else {
          const p = await fetchPosture();
          setPosture(p);
        }
        setEvents(logsData.events);
        setMetrics(logsData.metrics);
      } catch (err) {
        setErrorBanner(
          err instanceof Error
            ? err.message
            : "Could not reach SentinelLog Edge Gateway API"
        );
      }
    })();
  }, []);

  const campaignCallbacks = useMemo(
    () => ({
      onStepCompleted: (newEvent: AttackEvent) => {
        setEvents((prev) => [newEvent, ...prev.filter((e) => e.id !== newEvent.id)]);
        if (newEvent.status === "Fail") {
          setExpandedEventId(newEvent.id);
        }
        void refreshLogs();
      },
      onCampaignFinished: (summary: string) => {
        setLiveAnnouncement(summary);
        void refreshLogs();
      },
      onError: (msg: string) => {
        setErrorBanner(msg);
      },
    }),
    [refreshLogs]
  );

  const { progress, launchCampaign, stopWave } =
    useCampaignRunner(campaignCallbacks);

  const handleLaunchCampaign = useCallback(
    (config: CampaignPlanRequest) => {
      setErrorBanner(null);
      void launchCampaign(config);
    },
    [launchCampaign]
  );

  const handleRunQuickDemo = useCallback(() => {
    setErrorBanner(null);
    void launchCampaign({
      vectors: ["SQL Injection"],
      waveMode: "single",
      concurrency: 3,
      evasion: true,
      preset: "quick_demo",
    });
  }, [launchCampaign]);

  const handleTogglePosture = useCallback(async (patch: UpdatePostureRequest) => {
    setErrorBanner(null);
    setIsUpdatingPosture(true);
    try {
      const updated = await updatePosture(patch);
      setPosture(updated);
      setLiveAnnouncement("Updated Active Defense Posture in DefenderStateDO.");
    } catch (err) {
      setErrorBanner(
        err instanceof Error ? err.message : "Failed to update defense posture"
      );
    } finally {
      setIsUpdatingPosture(false);
    }
  }, []);

  const handleDeployPatchAndReplay = useCallback(
    async (eventId: string) => {
      setErrorBanner(null);
      setPatchingEventId(eventId);
      try {
        const res = await deployPatchAndReplay(eventId);
        setPatchFeedbackByEvent((prev) => ({ ...prev, [eventId]: res }));
        setPosture(res.posture);
        if (res.replayedEvent) {
          setEvents((prev) => [
            res.replayedEvent!,
            ...prev.filter((e) => e.id !== res.replayedEvent!.id),
          ]);
          setExpandedEventId(res.replayedEvent.id);
        }
        setLiveAnnouncement(res.message);
        await refreshLogs();
      } catch (err) {
        setErrorBanner(
          err instanceof Error
            ? err.message
            : "Virtual patch deployment failed"
        );
      } finally {
        setPatchingEventId(null);
      }
    },
    [refreshLogs]
  );

  const handleResetSandbox = useCallback(async () => {
    setErrorBanner(null);
    setIsResetting(true);
    try {
      const res = await resetSandbox({
        clearPatches: true,
        clearLogs: true,
        resetPosture: false,
      });
      if (res.posture) {
        setPosture(res.posture);
      }
      setEvents([]);
      setMetrics(EMPTY_METRICS);
      setExpandedEventId(null);
      setPatchFeedbackByEvent({});
      setVectorFilter("");
      setStatusFilter("all");
      setSearchQuery("");
      setLiveAnnouncement("Sandbox SQLite database, virtual patches, and demo logs reset.");
    } catch (err) {
      setErrorBanner(
        err instanceof Error ? err.message : "Failed to reset sandbox"
      );
    } finally {
      setIsResetting(false);
    }
  }, []);

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return events.filter((ev) => {
      if (statusFilter !== "all" && ev.status !== statusFilter) return false;
      if (vectorFilter && ev.attackType !== vectorFilter) return false;
      if (q) {
        const hay = [
          ev.attackType,
          ev.mitreTtp ?? "",
          ev.sourceIp,
          ev.summary,
          ev.actionTaken,
          ev.targetPath,
          ev.rawRequest.body,
          ev.rawRequest.query,
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [events, statusFilter, vectorFilter, searchQuery]);

  return (
    <div className="min-h-screen flex flex-col bg-light-surface-container-low text-light-on-surface">
      <a href="#main-console" className="skip-link visually-hidden">
        Skip to SOC console
      </a>

      <div className="visually-hidden" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>

      <Header
        langfuseConfigured={langfuseConfigured}
        isRunningWave={progress.running}
        isResetting={isResetting}
        onResetSandbox={() => void handleResetSandbox()}
        onOpenOrchestrator={() => setIsModalOpen(true)}
        onOpenManual={() => setIsManualOpen(true)}
      />

      <main
        id="main-console"
        tabIndex={-1}
        className="flex-1 max-w-7xl w-full mx-auto px-gutter-lg py-gutter-lg flex flex-col gap-gutter-lg"
      >
        {errorBanner && (
          <div
            role="alert"
            className="bg-light-error-container border border-light-error text-light-on-error-container rounded px-gutter-md py-gutter-sm flex items-center justify-between gap-gutter-md"
          >
            <span className="font-body text-body-sm">{errorBanner}</span>
            <button
              type="button"
              onClick={() => setErrorBanner(null)}
              aria-label="Dismiss error message"
              className="font-label text-label-sm underline shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        <WaveBanner progress={progress} onStopWave={stopWave} />

        <DashboardCards
          metrics={metrics}
          posture={posture}
          selectedVectorFilter={vectorFilter}
          isUpdatingPosture={isUpdatingPosture}
          onSelectVectorFilter={setVectorFilter}
          onTogglePosture={(patch) => void handleTogglePosture(patch)}
        />

        <AttackLogTable
          events={filteredEvents}
          totalUnfilteredCount={events.length}
          statusFilter={statusFilter}
          vectorFilter={vectorFilter}
          searchQuery={searchQuery}
          expandedEventId={expandedEventId}
          patchingEventId={patchingEventId}
          patchFeedbackByEvent={patchFeedbackByEvent}
          isRunningWave={progress.running}
          onStatusFilterChange={setStatusFilter}
          onVectorFilterClear={() => setVectorFilter("")}
          onSearchChange={setSearchQuery}
          onClearAllFilters={() => {
            setStatusFilter("all");
            setVectorFilter("");
            setSearchQuery("");
          }}
          onToggleExpand={(id) =>
            setExpandedEventId((prev) => (prev === id ? null : id))
          }
          onDeployPatchAndReplay={(id) => void handleDeployPatchAndReplay(id)}
          onInspectTrace={(traceId, eventId) =>
            setSelectedTrace({ traceId, eventId })
          }
          onRunQuickDemo={handleRunQuickDemo}
        />
      </main>

      <AttackOrchestratorModal
        open={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        onLaunch={handleLaunchCampaign}
      />

      <LangfuseTraceModal
        target={selectedTrace}
        onClose={() => setSelectedTrace(null)}
      />

      <UserManualModal
        open={isManualOpen}
        onClose={() => setIsManualOpen(false)}
      />
    </div>
  );
}
