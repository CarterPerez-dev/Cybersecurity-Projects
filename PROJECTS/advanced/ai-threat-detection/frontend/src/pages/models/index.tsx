// ===================
// © AngelaMos | 2026
// index.tsx
//
// Models page with status banner, retrain button, and model
// cards
//
// Exports a lazy-loaded Component (displayName ModelsPage)
// that fetches useModelStatus and provides useRetrain. Shows
// a status banner indicating whether models are loaded and
// the current detection mode. A retrain button triggers the
// mutation, is disabled with a spinning icon while a retrain
// runs, and has the outcome of the last one next to it.
// ModelCard renders each ActiveModel entry, first the ensemble
// and then its models, with model_type, version,
// training_samples, optional threshold to 4 decimals, and a
// metrics section listing all numeric metric key-value pairs.
// They were measured on requests kept out of the training.
// Empty state prompts retraining, unless
// models are loaded that the database knows nothing about.
// Shows a LoadError if the status cannot be loaded. Connects
// to api/hooks/useModels, api/types/models.types,
// components/load-error
// ===================

import { LuRefreshCw } from 'react-icons/lu'
import { useModelStatus, useRetrain } from '@/api/hooks'
import type { ActiveModel, RetrainJob } from '@/api/types'
import { LoadError } from '@/components'
import styles from './models.module.scss'

function describeRetrain({ state, passed_gates, error }: RetrainJob): string {
  if (state === 'running') {
    return 'Training new models'
  }
  if (state === 'failed') {
    return `Last retrain failed: ${error}`
  }
  return passed_gates
    ? 'Last retrain finished. Restart the backend to use the new models'
    : 'Last retrain finished, but the new models failed the quality gates. The old ones stay in use'
}

function ModelCard({ model }: { model: ActiveModel }): React.ReactElement {
  return (
    <div className={styles.modelCard}>
      <div className={styles.modelHeader}>
        <span className={styles.modelType}>{model.model_type}</span>
        <span className={styles.modelVersion}>v{model.version}</span>
      </div>

      <div className={styles.modelStats}>
        <div className={styles.stat}>
          <span className={styles.statLabel}>Training Samples</span>
          <span className={styles.statValue}>
            {model.training_samples.toLocaleString()}
          </span>
        </div>
        {model.threshold !== null && (
          <div className={styles.stat}>
            <span className={styles.statLabel}>Threshold</span>
            <span className={styles.statValue}>{model.threshold.toFixed(4)}</span>
          </div>
        )}
      </div>

      {Object.keys(model.metrics).length > 0 && (
        <div className={styles.metrics}>
          <span className={styles.metricsTitle}>
            On requests held out of training
          </span>
          {Object.entries(model.metrics)
            .filter(([, val]) => typeof val === 'number')
            .map(([key, val]) => (
              <div key={key} className={styles.metricRow}>
                <span className={styles.metricKey}>{key}</span>
                <span className={styles.metricVal}>
                  {(val as number).toFixed(4)}
                </span>
              </div>
            ))}
        </div>
      )}
    </div>
  )
}

export function Component(): React.ReactElement {
  const { data: status, error, refetch } = useModelStatus()
  const retrain = useRetrain()

  if (!status) {
    return error ? (
      <LoadError subject="the model status" error={error} onRetry={refetch} />
    ) : (
      <div className={styles.loading}>Loading model status...</div>
    )
  }

  const loaded = status.models_loaded
  const lastRetrain = status.last_retrain
  const isTraining = retrain.isPending || lastRetrain?.state === 'running'

  return (
    <div className={styles.page}>
      <div
        className={`${styles.banner} ${loaded ? styles.bannerLoaded : styles.bannerNotLoaded}`}
      >
        <span className={styles.bannerText}>
          {loaded
            ? `Models Loaded — ${status.detection_mode} mode`
            : `Models Not Loaded — ${status.detection_mode} mode`}
        </span>
      </div>

      <div className={styles.actions}>
        <button
          type="button"
          className={styles.retrainBtn}
          disabled={isTraining}
          onClick={() => retrain.mutate()}
        >
          <LuRefreshCw className={isTraining ? styles.spinning : ''} />
          {isTraining ? 'Retraining...' : 'Retrain Models'}
        </button>
        {lastRetrain && (
          <span
            role="status"
            className={`${styles.retrainStatus} ${lastRetrain.state === 'failed' ? styles.retrainFailed : ''}`}
          >
            {describeRetrain(lastRetrain)}
          </span>
        )}
      </div>

      {status.active_models.length === 0 ? (
        <div className={styles.empty}>
          {loaded
            ? 'There is no training record for the loaded models.'
            : 'No trained models found. Click Retrain to start training.'}
        </div>
      ) : (
        <div className={styles.grid}>
          {status.active_models.map((model) => (
            <ModelCard key={model.model_type} model={model} />
          ))}
        </div>
      )}
    </div>
  )
}

Component.displayName = 'ModelsPage'
