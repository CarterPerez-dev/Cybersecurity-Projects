// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Scenario runner page showing available playbooks and active scenario controls
//
// The section for runs only renders when there are any. Each one is a RunCard.
// While a run is active, the card has pause/resume, stop, and speed selector
// controls. The server keeps a run in the list for a few minutes after it has
// ended, so the card can say how it ended, and why if it failed. The playbook
// grid shows static metadata (event count, MITRE tactics and techniques) and a
// start button for each playbook. RunCard is an internal helper component.
//
// Key components:
//   Component - lazy-loaded scenarios page; displayName "Scenarios"
//
// Connects to:
//   useScenarios.ts - playbook list, current runs, and control mutations
//   scenario.types.ts - ScenarioRun type
//   config.ts - SCENARIO_STATUS_LABELS for display strings
//   page-state.tsx - Failure
// ===================

import { LuPause, LuPlay, LuSquare } from 'react-icons/lu'
import {
  useAvailablePlaybooks,
  usePauseScenario,
  useResumeScenario,
  useRunningScenarios,
  useSetScenarioSpeed,
  useStartScenario,
  useStopScenario,
} from '@/api/hooks'
import type { ScenarioRun } from '@/api/types'
import { SCENARIO_STATUS_LABELS } from '@/config'
import { Failure } from '@/core/app/page-state'
import styles from './scenarios.module.scss'

const RUN_STATUS_STYLE: Record<string, string> = {
  running: styles.runRunning,
  paused: styles.runPaused,
  completed: styles.runCompleted,
  stopped: styles.runStopped,
  error: styles.runError,
}

export function Component(): React.ReactElement {
  const playbooks = useAvailablePlaybooks()
  const runs = useRunningScenarios()
  const startScenario = useStartScenario()

  return (
    <div className={styles.page}>
      {runs.isLoadingError && (
        <Failure
          title="The runs could not be loaded"
          error={runs.error}
          onRetry={runs.refetch}
        />
      )}

      {runs.data && runs.data.length > 0 && (
        <section>
          <h2 className={styles.sectionTitle}>Current Runs</h2>
          <div className={styles.runList}>
            {runs.data.map((run) => (
              <RunCard key={run.id} run={run} />
            ))}
          </div>
        </section>
      )}

      <section>
        <h2 className={styles.sectionTitle}>Available Playbooks</h2>
        {playbooks.isLoadingError && (
          <Failure
            title="The playbooks could not be loaded"
            error={playbooks.error}
            onRetry={playbooks.refetch}
          />
        )}
        <div className={styles.playbookGrid}>
          {playbooks.isPending ? (
            Array.from({ length: 4 }, (_, i) => (
              <div key={`skel-${i}`} className={styles.cardSkeleton} />
            ))
          ) : playbooks.data?.length === 0 ? (
            <div className={styles.empty}>No playbooks found</div>
          ) : (
            playbooks.data?.map((pb) => (
              <div key={pb.filename} className={styles.playbookCard}>
                <h3 className={styles.playbookName}>{pb.name}</h3>
                <p className={styles.playbookDesc}>{pb.description}</p>
                <div className={styles.playbookMeta}>
                  <span>{pb.event_count} events</span>
                  {pb.mitre_tactics.length > 0 && (
                    <span className={styles.tactic}>
                      {pb.mitre_tactics.join(', ')}
                    </span>
                  )}
                </div>
                {pb.mitre_techniques.length > 0 && (
                  <div className={styles.techniques}>
                    {pb.mitre_techniques.map((t) => (
                      <span key={t} className={styles.technique}>
                        {t}
                      </span>
                    ))}
                  </div>
                )}
                <button
                  type="button"
                  className={styles.startBtn}
                  disabled={startScenario.isPending}
                  onClick={() => startScenario.mutate({ filename: pb.filename })}
                >
                  <LuPlay />
                  Start
                </button>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  )
}

Component.displayName = 'Scenarios'

function RunCard({ run }: { run: ScenarioRun }): React.ReactElement {
  const stop = useStopScenario()
  const pause = usePauseScenario()
  const resume = useResumeScenario()
  const setSpeed = useSetScenarioSpeed(run.id)

  const isPaused = run.status === 'paused'
  const isActive = run.status === 'running' || run.status === 'paused'

  return (
    <div className={styles.runCard}>
      <div className={styles.runHeader}>
        <h3 className={styles.runName}>{run.scenario_name}</h3>
        <span
          className={`${styles.statusBadge} ${RUN_STATUS_STYLE[run.status] ?? ''}`}
        >
          {SCENARIO_STATUS_LABELS[run.status] ?? run.status}
        </span>
      </div>
      <div className={styles.runStats}>
        <span>{run.events_generated} events</span>
        <span>{run.speed}x speed</span>
        <span>
          {new Date(run.started_at).toLocaleTimeString([], {
            hour: '2-digit',
            minute: '2-digit',
          })}
        </span>
      </div>
      {isActive && (
        <div className={styles.controls}>
          <button
            type="button"
            className={styles.controlBtn}
            onClick={() =>
              isPaused ? resume.mutate(run.id) : pause.mutate(run.id)
            }
            disabled={pause.isPending || resume.isPending}
          >
            {isPaused ? <LuPlay /> : <LuPause />}
          </button>
          <button
            type="button"
            className={styles.controlBtn}
            onClick={() => stop.mutate(run.id)}
            disabled={stop.isPending}
          >
            <LuSquare />
          </button>
          <select
            className={styles.speedSelect}
            value={run.speed}
            onChange={(e) =>
              setSpeed.mutate({ speed: parseFloat(e.target.value) })
            }
          >
            <option value="0.5">0.5x</option>
            <option value="1">1x</option>
            <option value="1.5">1.5x</option>
            <option value="2">2x</option>
            <option value="3">3x</option>
            <option value="5">5x</option>
          </select>
        </div>
      )}
      {run.error_message && (
        <p className={styles.errorMsg}>{run.error_message}</p>
      )}
    </div>
  )
}
