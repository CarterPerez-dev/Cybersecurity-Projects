// ===================
// © AngelaMos | 2026
// index.tsx
//
// Binary upload landing page with drag-and-drop file
// intake and analysis pipeline visualization
//
// Renders the Axumortem subject intake interface: an
// animated SVG grain background, hex offset margin
// decoration (16 addresses), corner brackets, meta
// strip header, and format support badges (ELF/PE/
// Mach-O). The drop zone supports both drag-and-drop
// and click-to-browse file selection, displaying file
// name, size (via formatBytes), and MIME type once
// selected. On submit, useUpload posts the binary as
// multipart/form-data and navigates to /analysis/:slug
// on success, with the name of the file for the title of
// that page. A drop cannot replace a pending upload.
// The mutation cache shows why an upload failed.
// A six-step pipeline visualization shows the
// FORMAT through THREAT analysis passes. The Component
// is lazy-loaded via react-router and exported with
// displayName "Landing"
//
// Connects to:
//   api/hooks       - useUpload mutation
//   core/lib        - formatBytes
//   config.ts       - AnalysisRouteState
//   landing.module
//     .scss         - all layout and animation styles
//   routers.tsx     - lazy-loaded at ROUTES.HOME
// ===================

import { useCallback, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useUpload } from '@/api'
import type { AnalysisRouteState } from '@/config'
import { formatBytes } from '@/core/lib'
import styles from './landing.module.scss'

const HEX_OFFSETS = Array.from(
  { length: 16 },
  (_, i) => `0x${(i * 16).toString(16).toUpperCase().padStart(4, '0')}`
)

const ANALYSIS_PASSES = [
  { id: '01', name: 'FORMAT' },
  { id: '02', name: 'IMPORTS' },
  { id: '03', name: 'STRINGS' },
  { id: '04', name: 'ENTROPY' },
  { id: '05', name: 'DISASM' },
  { id: '06', name: 'THREAT' },
] as const

export function Component(): React.ReactElement {
  const [file, setFile] = useState<File | null>(null)
  const [isDragging, setIsDragging] = useState(false)
  const inputRef = useRef<HTMLInputElement>(null)
  const navigate = useNavigate()
  const upload = useUpload()
  const { isPending } = upload

  const handleDragOver = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault()
      e.dataTransfer.dropEffect = isPending ? 'none' : 'copy'
    },
    [isPending]
  )

  const handleDragEnter = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault()
      setIsDragging(!isPending)
    },
    [isPending]
  )

  const handleDragLeave = useCallback((e: React.DragEvent) => {
    const related = e.relatedTarget as Node | null
    if (related && e.currentTarget.contains(related)) return
    setIsDragging(false)
  }, [])

  const handleDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault()
      setIsDragging(false)
      if (isPending) return
      const droppedFile = e.dataTransfer.files[0]
      if (droppedFile) setFile(droppedFile)
    },
    [isPending]
  )

  const handleFileSelect = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const selected = e.target.files?.[0]
      if (selected) setFile(selected)
    },
    []
  )

  const handleSubmit = useCallback(() => {
    if (!file) return
    const state: AnalysisRouteState = { fileName: file.name }
    upload.mutate(file, {
      onSuccess: ({ slug }) => navigate(`/analysis/${slug}`, { state }),
    })
  }, [file, upload, navigate])

  const handleClear = useCallback(() => {
    setFile(null)
    upload.reset()
    if (inputRef.current) inputRef.current.value = ''
  }, [upload])

  return (
    <div className={styles.page}>
      <div className={styles.grain} aria-hidden="true">
        <svg
          xmlns="http://www.w3.org/2000/svg"
          width="100%"
          height="100%"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <filter id="grain-bat">
            <feTurbulence
              type="turbulence"
              baseFrequency="1.16"
              numOctaves="1"
              seed="2"
              stitchTiles="stitch"
            >
              <animate
                attributeName="seed"
                from="0"
                to="100"
                dur="2.67s"
                repeatCount="indefinite"
              />
            </feTurbulence>
          </filter>
          <rect width="100%" height="100%" filter="url(#grain-bat)" />
        </svg>
      </div>
      <div className={styles.hexMargin} aria-hidden="true">
        {HEX_OFFSETS.map((offset) => (
          <span key={offset}>{offset}</span>
        ))}
      </div>

      <div className={styles.cornerTL} aria-hidden="true" />
      <div className={styles.cornerTR} aria-hidden="true" />
      <div className={styles.cornerBL} aria-hidden="true" />
      <div className={styles.cornerBR} aria-hidden="true" />

      <header className={styles.metaStrip}>
        <span>SPECIMEN-005</span>
        <span className={styles.metaCenter}>STATIC ANALYSIS SUITE</span>
        <span>v0.1.1</span>
      </header>

      <div className={styles.rule} />

      <section className={styles.hero}>
        <h1 className={styles.title}>AXUMORTEM</h1>
        <p className={styles.subtitle}>BINARY DISSECTION ENGINE</p>
        <p className={styles.formats}>
          <span>ELF</span>
          <span className={styles.formatDivider}>&middot;</span>
          <span>PE</span>
          <span className={styles.formatDivider}>&middot;</span>
          <span>MACH-O</span>
        </p>
      </section>

      <section className={styles.intake}>
        <div className={styles.intakeHeader}>
          <span className={styles.intakeLabel}>SUBJECT INTAKE</span>
          {file && (
            <button
              type="button"
              className={styles.clearBtn}
              onClick={handleClear}
            >
              CLEAR
            </button>
          )}
        </div>

        <section
          className={`${styles.dropZone} ${isDragging ? styles.dragActive : ''} ${file ? styles.hasFile : ''}`}
          onDragOver={handleDragOver}
          onDragEnter={handleDragEnter}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          aria-label="File drop zone"
        >
          <input
            ref={inputRef}
            type="file"
            hidden
            disabled={isPending}
            onChange={handleFileSelect}
          />

          {file ? (
            <div className={styles.fileInfo}>
              <div className={styles.fileField}>
                <span className={styles.fieldLabel}>FILE</span>
                <span className={styles.fieldValue}>{file.name}</span>
              </div>
              <div className={styles.fileField}>
                <span className={styles.fieldLabel}>SIZE</span>
                <span className={styles.fieldValue}>
                  {formatBytes(file.size)}
                </span>
              </div>
              <div className={styles.fileField}>
                <span className={styles.fieldLabel}>TYPE</span>
                <span className={styles.fieldValue}>
                  {file.type || 'application/octet-stream'}
                </span>
              </div>
            </div>
          ) : (
            <button
              type="button"
              className={styles.dropPrompt}
              onClick={() => inputRef.current?.click()}
            >
              <span className={styles.dropStatus}>AWAITING SUBJECT</span>
              <span className={styles.dropInstruction}>
                DRAG + DROP BINARY / CLICK TO BROWSE
              </span>
            </button>
          )}
        </section>

        {file && (
          <button
            type="button"
            className={styles.submitBtn}
            onClick={handleSubmit}
            disabled={isPending}
          >
            {isPending ? 'ANALYZING\u2026' : 'SUBMIT SUBJECT'}
          </button>
        )}
      </section>

      <div className={styles.dashedRule} />

      <section className={styles.pipeline}>
        <span className={styles.pipelineLabel}>ANALYSIS PIPELINE</span>
        <div className={styles.passes}>
          {ANALYSIS_PASSES.map((pass) => (
            <div key={pass.id} className={styles.pass}>
              <span className={styles.passNumber}>{pass.id}</span>
              <span className={styles.passName}>{pass.name}</span>
            </div>
          ))}
        </div>
      </section>

      <div className={styles.rule} />

      <footer className={styles.footer}>
        <span>&copy; ANGELAMOS 2026</span>
        <span className={styles.footerDesignation}>
          SYS AXM-BDE {'//'} SPECIMEN-005
        </span>
        <span>AXUMORTEM</span>
      </footer>
    </div>
  )
}

Component.displayName = 'Landing'
