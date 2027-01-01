// ===================
// ©AngelaMos | 2026
// artifact.tsx
//
// Shows what was made for a new token, in a way that fits its kind
//
// A URL or a connection string has a button to copy it. A file or a text has a
// link to download it, and a text can be read on the page as well. The link
// leads to an object URL that is made from the answer of the API, so the server
// is not asked again.
//
// Key components:
//   ArtifactDisplay - Takes the artifact, and a filename in case it has none
//
// Connects to:
//   result.tsx - renders it for the new token
//   token.ts - has the type Artifact with its four kinds
//   index.tsx (CopyField) - the field with the button
// ===================

import { useEffect, useMemo, useState } from 'react'
import { toast } from 'sonner'
import type { Artifact } from '@/api'
import { CopyField, Pill } from '@/components'
import styles from './landing.module.scss'

type ArtifactDisplayProps = {
  artifact: Artifact
  filenameFallback: string
}

export function ArtifactDisplay({
  artifact,
  filenameFallback,
}: ArtifactDisplayProps): React.ReactElement {
  if (artifact.kind === 'url') {
    return <UrlArtifact artifact={artifact} />
  }
  if (artifact.kind === 'file') {
    return (
      <FileArtifact artifact={artifact} filenameFallback={filenameFallback} />
    )
  }
  if (artifact.kind === 'text') {
    return (
      <TextArtifact artifact={artifact} filenameFallback={filenameFallback} />
    )
  }
  return <ConnectionStringArtifact artifact={artifact} />
}

function UrlArtifact({
  artifact,
}: {
  artifact: Extract<Artifact, { kind: 'url' }>
}): React.ReactElement {
  const url = artifact.url ?? ''
  return (
    <div className={styles.artifactStack}>
      <CopyField label="TRIGGER URL" value={url} fullWidth />
      {artifact.destination_url ? (
        <CopyField
          label="DESTINATION"
          value={artifact.destination_url}
          fullWidth
        />
      ) : null}
    </div>
  )
}

function FileArtifact({
  artifact,
  filenameFallback,
}: {
  artifact: Extract<Artifact, { kind: 'file' }>
  filenameFallback: string
}): React.ReactElement {
  const filename = artifact.filename ?? filenameFallback
  const contentType = artifact.content_type ?? 'application/octet-stream'
  const file = useMemo(
    () => blobFromBase64(artifact.content_b64 ?? '', contentType),
    [artifact.content_b64, contentType]
  )
  const href = useObjectUrl(file)

  if (file === null) {
    return <Pill tone="alarm">artifact unreadable</Pill>
  }

  return (
    <div className={styles.artifactStack}>
      <div className={styles.fileBar}>
        <span className={styles.fileMeta}>
          <span className={styles.fileLabel}>FILE</span>
          <span className={styles.fileName}>{filename}</span>
          <span className={styles.fileType}>{contentType}</span>
        </span>
        {href ? (
          <a
            className={styles.downloadBtn}
            href={href}
            download={filename}
            onClick={() => toast.success(`Issuing ${filename}`)}
          >
            download
          </a>
        ) : null}
      </div>
    </div>
  )
}

function TextArtifact({
  artifact,
  filenameFallback,
}: {
  artifact: Extract<Artifact, { kind: 'text' }>
  filenameFallback: string
}): React.ReactElement {
  const filename = artifact.filename ?? filenameFallback
  const content = artifact.content ?? ''
  const contentType = artifact.content_type ?? 'text/plain'
  const file = useMemo(
    () => new Blob([content], { type: contentType }),
    [content, contentType]
  )
  const href = useObjectUrl(file)

  return (
    <div className={styles.artifactStack}>
      <div className={styles.fileBar}>
        <span className={styles.fileMeta}>
          <span className={styles.fileLabel}>TEXT</span>
          <span className={styles.fileName}>{filename}</span>
          <span className={styles.fileType}>{contentType}</span>
        </span>
        {href ? (
          <a className={styles.downloadBtn} href={href} download={filename}>
            download
          </a>
        ) : null}
      </div>
      <pre className={styles.textPreview}>{content}</pre>
    </div>
  )
}

function ConnectionStringArtifact({
  artifact,
}: {
  artifact: Extract<Artifact, { kind: 'connection_string' }>
}): React.ReactElement {
  const value = artifact.connection_string ?? ''
  return (
    <div className={styles.artifactStack}>
      <CopyField label="CONNECTION" value={value} fullWidth />
      <p className={styles.note}>
        Open in any MySQL client. The handshake will trip the trap.
      </p>
    </div>
  )
}

function useObjectUrl(file: Blob | null): string | null {
  const [url, setUrl] = useState<string | null>(null)
  useEffect(() => {
    if (file === null) {
      return
    }
    const next = URL.createObjectURL(file)
    setUrl(next)
    return () => URL.revokeObjectURL(next)
  }, [file])
  return url
}

function blobFromBase64(b64: string, type: string): Blob | null {
  if (b64.length === 0) {
    return null
  }
  try {
    const bytes = Uint8Array.from(atob(b64), (char) => char.charCodeAt(0))
    return new Blob([bytes], { type })
  } catch (_err) {
    return null
  }
}
