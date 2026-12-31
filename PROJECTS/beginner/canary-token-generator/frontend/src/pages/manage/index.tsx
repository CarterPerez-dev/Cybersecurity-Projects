// ===================
// ©AngelaMos | 2026
// index.tsx
//
// Manage page, with the state of a token and the log of its hits
//
// The number of triggers is the larger of the counter and the stored events,
// because old events are pruned, and an event that the database refuses is only
// counted. Events stay on the screen when a request fails, unless it is a 404,
// and another page of them shows up only once it is loaded. If there are none to
// show yet, the page says what went wrong. Deleting is offered if the API says
// can_delete, which it does not for the link in an alert.
//
// Key components:
//   Component - The page, under the name that React Router looks for
//
// Connects to:
//   routers.tsx - loads it for /m/:manageId
//   useManageToken.ts - loads the token with one page of its events
//   useDeleteToken.ts - deletes the token
//   event-row.tsx, copy.ts - one hit, and the texts
// ===================

import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { toast } from 'sonner'
import {
  type ManageResponse,
  type ManageTokenView,
  useDeleteToken,
  useLoadManagePage,
  useManageToken,
} from '@/api'
import {
  Button,
  CopyField,
  DataRow,
  Halftone,
  Pill,
  SerialBar,
  SpecimenCard,
  SpecimenCardSection,
  Strip,
  StripItem,
} from '@/components'
import { ApiError, ApiErrorCode } from '@/core/api'
import { ERROR_HEADLINE, GEO_CREDIT, MANAGE_COPY } from './copy'
import { EventRow } from './event-row'
import styles from './manage.module.scss'

const PAGE_SIZE = 20

const OFFLINE = new ApiError(
  'the browser is offline',
  ApiErrorCode.NETWORK_ERROR,
  0
)

export function Component(): React.ReactElement {
  const params = useParams()
  const manageId = params.manageId ?? ''
  const [cursor, setCursor] = useState<string | undefined>(undefined)
  const query = useManageToken(manageId, { cursor, limit: PAGE_SIZE })
  const loadPage = useLoadManagePage(manageId)

  function turnTo(next: string | undefined): void {
    loadPage.mutate(
      { cursor: next, limit: PAGE_SIZE },
      { onSuccess: () => setCursor(next) }
    )
  }

  if (manageId.length === 0) {
    return <ManageNotFound />
  }
  if (query.isLoading) {
    return <ManageLoading failure={query.failureReason} />
  }
  if (isNotFound(query.error) || isNotFound(loadPage.error)) {
    return <ManageNotFound />
  }
  if (!query.data) {
    return (
      <ManageError
        error={query.error ?? OFFLINE}
        onRetry={() => query.refetch()}
      />
    )
  }

  return (
    <ManageView
      manageId={manageId}
      data={query.data}
      cursor={cursor}
      isFetchingNextPage={loadPage.isPending}
      onLoadOlder={() => turnTo(query.data?.page.next_cursor)}
      onResetCursor={() => turnTo(undefined)}
    />
  )
}

Component.displayName = 'Manage'

function isNotFound(error: Error | null): boolean {
  return error instanceof ApiError && error.code === ApiErrorCode.NOT_FOUND
}

type ManageViewProps = {
  manageId: string
  data: ManageResponse
  cursor: string | undefined
  isFetchingNextPage: boolean
  onLoadOlder: () => void
  onResetCursor: () => void
}

function ManageView({
  manageId,
  data,
  cursor,
  isFetchingNextPage,
  onLoadOlder,
  onResetCursor,
}: ManageViewProps): React.ReactElement {
  const { token, events, events_total, events_silenced_active, page } = data
  const triggers = Math.max(token.trigger_count, events_total)
  const tripped = triggers > 0
  return (
    <div className={styles.page}>
      <Strip>
        <StripItem label="FIELD STATION">canary</StripItem>
        <StripItem label="SECTION">dossier</StripItem>
        <StripItem label="SPECIES" inverted>
          {token.type}
        </StripItem>
      </Strip>

      <DossierHero token={token} tripped={tripped} />

      <Halftone density="sparse" height={18} />

      <DossierCard
        token={token}
        triggers={triggers}
        silencedSources={events_silenced_active}
      />

      <EventLogSection
        events={events}
        tripped={tripped}
        cursorIsSet={cursor !== undefined}
        hasMore={page.has_more}
        isFetchingNextPage={isFetchingNextPage}
        onLoadOlder={onLoadOlder}
        onResetCursor={onResetCursor}
      />

      {token.can_delete ? (
        <DeleteSection manageId={manageId} memo={token.memo} />
      ) : null}

      <Strip align="left" border="top">
        {token.can_delete ? null : (
          <StripItem label="ACCESS">{MANAGE_COPY.READ_ONLY}</StripItem>
        )}
        <StripItem label="LINK">
          <Link to="/" className={styles.footerLink}>
            new specimen ↗
          </Link>
        </StripItem>
        <GeoCredits events={events} />
        <StripItem label="LICENSE">©AngelaMos 2026</StripItem>
      </Strip>
    </div>
  )
}

type GeoCreditsProps = {
  events: ManageResponse['events']
}

function GeoCredits({ events }: GeoCreditsProps): React.ReactElement {
  const sources = new Set(events.flatMap(({ geo }) => geo.source ?? []))
  return (
    <>
      {[...sources].map((source) => (
        <StripItem key={source} label="GEO">
          <a
            href={GEO_CREDIT[source].href}
            target="_blank"
            rel="noreferrer"
            className={styles.footerLink}
          >
            {GEO_CREDIT[source].text}
          </a>
        </StripItem>
      ))}
    </>
  )
}

type DossierHeroProps = {
  token: ManageTokenView
  tripped: boolean
}

function DossierHero({ token, tripped }: DossierHeroProps): React.ReactElement {
  const state = resolveState(token, tripped)
  const headline =
    state === 'live'
      ? MANAGE_COPY.HEADLINE_LIVE
      : state === 'disabled'
        ? MANAGE_COPY.HEADLINE_DISABLED
        : MANAGE_COPY.HEADLINE_QUIET
  const purpose =
    state === 'live'
      ? MANAGE_COPY.PURPOSE_LIVE
      : state === 'disabled'
        ? MANAGE_COPY.PURPOSE_DISABLED
        : MANAGE_COPY.PURPOSE_QUIET
  return (
    <header className={styles.hero}>
      <p className={styles.heroIndex}>DOSSIER · {token.type.toUpperCase()}</p>
      <h1 className={styles.headline} data-state={state}>
        {headline}
      </h1>
      <p className={styles.purpose}>{purpose}</p>
      <p className={styles.memo}>{token.memo || 'no memo recorded'}</p>
    </header>
  )
}

type DossierCardProps = {
  token: ManageTokenView
  triggers: number
  silencedSources: number
}

function DossierCard({
  token,
  triggers,
  silencedSources,
}: DossierCardProps): React.ReactElement {
  return (
    <SpecimenCard
      tag={`SN · ${token.id}`}
      serial={<SerialBar value={token.id} prefix="SN" />}
    >
      <SpecimenCardSection label="STATUS">
        <DataRow label="armed">
          <Pill tone={token.enabled ? 'signal' : 'alarm'}>
            {token.enabled ? 'live' : 'disabled'}
          </Pill>
        </DataRow>
        <DataRow label="triggers" emphasize alarm={triggers > 0}>
          {triggers}
        </DataRow>
        <DataRow label="silenced sources" mono>
          {silencedSources}
        </DataRow>
        <DataRow label="last seen" mono>
          {token.last_triggered ? formatTs(token.last_triggered) : 'never'}
        </DataRow>
        <DataRow label="created" mono>
          {formatTs(token.created_at)}
        </DataRow>
        <DataRow label="alert" emphasize>
          {token.alert_channel}
        </DataRow>
        {token.filename ? (
          <DataRow label="filename" mono>
            {token.filename}
          </DataRow>
        ) : null}
      </SpecimenCardSection>

      {token.trigger_url ? (
        <SpecimenCardSection label="ENDPOINT">
          <CopyField label="TRIGGER" value={token.trigger_url} fullWidth />
        </SpecimenCardSection>
      ) : null}
    </SpecimenCard>
  )
}

type EventLogSectionProps = {
  events: ManageResponse['events']
  tripped: boolean
  cursorIsSet: boolean
  hasMore: boolean
  isFetchingNextPage: boolean
  onLoadOlder: () => void
  onResetCursor: () => void
}

function EventLogSection({
  events,
  tripped,
  cursorIsSet,
  hasMore,
  isFetchingNextPage,
  onLoadOlder,
  onResetCursor,
}: EventLogSectionProps): React.ReactElement {
  return (
    <section className={styles.eventLog}>
      <header className={styles.eventLogHead}>
        <span className={styles.eventLogIndex}>
          06 / {MANAGE_COPY.EVENT_LOG_TITLE}
        </span>
        <span className={styles.eventLogRule} aria-hidden="true" />
        <span className={styles.eventLogCount}>
          {events.length} {events.length === 1 ? 'entry' : 'entries'}
        </span>
      </header>
      {events.length === 0 ? (
        <p className={styles.eventEmpty}>
          {tripped ? MANAGE_COPY.EVENT_LOG_LOST : MANAGE_COPY.EVENT_LOG_EMPTY}
        </p>
      ) : (
        <div className={styles.eventList}>
          {events.map((event, idx) => (
            <EventRow key={event.id} event={event} index={idx + 1} />
          ))}
        </div>
      )}
      <footer className={styles.eventLogFoot}>
        {cursorIsSet ? (
          <Button variant="ghost" size="sm" onClick={onResetCursor}>
            ← back to most recent
          </Button>
        ) : (
          <span />
        )}
        {hasMore ? (
          <Button
            variant="ghost"
            size="sm"
            onClick={onLoadOlder}
            busy={isFetchingNextPage}
          >
            {MANAGE_COPY.EVENT_LOAD_MORE} →
          </Button>
        ) : (
          <span className={styles.eventEnd}>end of log</span>
        )}
      </footer>
    </section>
  )
}

type DeleteSectionProps = {
  manageId: string
  memo: string
}

function DeleteSection({
  manageId,
  memo,
}: DeleteSectionProps): React.ReactElement {
  const [armed, setArmed] = useState(false)
  const del = useDeleteToken()
  const navigate = useNavigate()

  function confirm(): void {
    del.mutate(manageId, {
      onSuccess: () => {
        toast.success(`Terminated ${memo || 'unnamed specimen'}`)
        navigate('/')
      },
    })
  }

  return (
    <section className={styles.deleteSection}>
      <header className={styles.deleteHead}>
        <span className={styles.deleteIndex}>07 / TERMINATION</span>
        <span className={styles.deleteRule} aria-hidden="true" />
      </header>
      <h2 className={styles.deleteTitle}>{MANAGE_COPY.DELETE_TITLE}</h2>
      <p className={styles.deleteBody}>{MANAGE_COPY.DELETE_BODY}</p>
      {armed ? (
        <div className={styles.deleteArmed}>
          <Button
            variant="alarm"
            onClick={confirm}
            busy={del.isPending}
            size="md"
          >
            {MANAGE_COPY.DELETE_CONFIRM}
          </Button>
          <Button
            variant="ghost"
            onClick={() => setArmed(false)}
            disabled={del.isPending}
            size="md"
          >
            {MANAGE_COPY.DELETE_CANCEL}
          </Button>
        </div>
      ) : (
        <Button variant="ghost" onClick={() => setArmed(true)}>
          {MANAGE_COPY.DELETE_ARM}
        </Button>
      )}
    </section>
  )
}

type ManageLoadingProps = {
  failure: ApiError | null
}

function ManageLoading({ failure }: ManageLoadingProps): React.ReactElement {
  return (
    <div className={styles.page}>
      <Strip>
        <StripItem label="FIELD STATION">canary</StripItem>
        <StripItem label="STATUS">loading dossier…</StripItem>
      </Strip>
      <div className={styles.statusBlock}>
        {failure ? (
          <>
            <p>{failure.getUserMessage()}</p>
            <p>{MANAGE_COPY.LOADING_AGAIN}</p>
          </>
        ) : (
          MANAGE_COPY.LOADING
        )}
      </div>
    </div>
  )
}

function ManageNotFound(): React.ReactElement {
  return (
    <div className={styles.page}>
      <Strip>
        <StripItem label="FIELD STATION">canary</StripItem>
        <StripItem label="STATUS" inverted>
          unfound
        </StripItem>
      </Strip>
      <header className={styles.hero}>
        <p className={styles.heroIndex}>404 · DOSSIER</p>
        <h1 className={styles.headline}>{MANAGE_COPY.NOT_FOUND_HEADLINE}</h1>
        <p className={styles.purpose}>{MANAGE_COPY.NOT_FOUND_BODY}</p>
      </header>
      <Link to="/" className={styles.heroLink}>
        ← {MANAGE_COPY.BACK_TO_INTAKE}
      </Link>
    </div>
  )
}

type ManageErrorProps = {
  error: ApiError
  onRetry: () => void
}

function ManageError({ error, onRetry }: ManageErrorProps): React.ReactElement {
  return (
    <div className={styles.page}>
      <Strip>
        <StripItem label="FIELD STATION">canary</StripItem>
        <StripItem label="STATUS" inverted>
          no dossier
        </StripItem>
      </Strip>
      <header className={styles.hero}>
        <p className={styles.heroIndex}>
          {error.statusCode || 'NO ANSWER'} · ARCHIVE
        </p>
        <h1 className={styles.headline}>
          {ERROR_HEADLINE[error.code] ?? MANAGE_COPY.ERROR_HEADLINE}
        </h1>
        <p className={styles.purpose}>{error.getUserMessage()}</p>
      </header>
      <div className={styles.heroActions}>
        <Button onClick={onRetry}>Try again</Button>
        <Link to="/" className={styles.heroLink}>
          new specimen
        </Link>
      </div>
    </div>
  )
}

function resolveState(
  token: ManageTokenView,
  tripped: boolean
): 'quiet' | 'live' | 'disabled' {
  if (!token.enabled) {
    return 'disabled'
  }
  return tripped ? 'live' : 'quiet'
}

function formatTs(iso: string): string {
  try {
    const dt = new Date(iso)
    return dt
      .toISOString()
      .replace('T', ' ')
      .replace(/\.\d+Z$/, 'Z')
  } catch (_err) {
    return iso
  }
}
