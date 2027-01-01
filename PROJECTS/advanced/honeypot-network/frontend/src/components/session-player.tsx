// ===================
// ©AngelaMos | 2026
// session-player.tsx
//
// Terminal that replays the recording of an SSH session
//
// castData is an asciicast v2 file. Its first line has the size of the
// terminal, and each of the others is a frame with a time, a kind and text.
// Frames of the kind o are written, and r changes the size. i is skipped. It
// holds a line that was typed, and the output has the echo of that already.
// Pauses last as long as they did, divided by the speed. The bar and the
// counter count frames, also the skipped ones.
//
// Connects to:
//   detail.tsx (sessions) - loads the recording and shows the player
//   recorder.go - writes the recording
//   main.tsx - loads the font
// ===================

import { Terminal } from '@xterm/xterm'
import { useEffect, useMemo, useRef, useState } from 'react'
import '@xterm/xterm/css/xterm.css'
import styles from './session-player.module.scss'

const PLAYBACK_SPEEDS = [0.5, 1, 2, 4] as const
const TERMINAL_FONT_SIZE = 14
const TERMINAL_FONT_FAMILY = 'JetBrains Mono Variable, Fira Code, monospace'

interface CastHeader {
  version: number
  width: number
  height: number
}

type CastFrame = [number, string, string]

interface SessionPlayerProps {
  castData: string
}

function parseCast(raw: string): { header: CastHeader; frames: CastFrame[] } {
  const lines = raw.trim().split('\n')
  const header = JSON.parse(lines[0] ?? '{}') as CastHeader
  const frames = lines.slice(1).map((line) => JSON.parse(line) as CastFrame)
  return { header, frames }
}

function showFrame(term: Terminal, [, type, data]: CastFrame) {
  if (type === 'o') {
    term.write(data)
  }
  if (type === 'r') {
    const [cols, rows] = data.split('x').map(Number)
    if (cols && rows) term.resize(cols, rows)
  }
}

export function SessionPlayer({ castData }: SessionPlayerProps) {
  const containerRef = useRef<HTMLDivElement>(null)
  const terminalRef = useRef<Terminal | null>(null)
  const nextFrameRef = useRef(0)

  const [playing, setPlaying] = useState(false)
  const [speed, setSpeed] = useState<(typeof PLAYBACK_SPEEDS)[number]>(1)
  const [frameIdx, setFrameIdx] = useState(0)

  const { header, frames } = useMemo(() => parseCast(castData), [castData])

  useEffect(() => {
    if (!containerRef.current) return

    const term = new Terminal({
      fontSize: TERMINAL_FONT_SIZE,
      fontFamily: TERMINAL_FONT_FAMILY,
      theme: {
        background: '#1a1a2e',
        foreground: '#e0e0e0',
        cursor: '#e0e0e0',
      },
      cols: header.width,
      rows: header.height,
      disableStdin: true,
      cursorBlink: false,
    })

    term.open(containerRef.current)
    terminalRef.current = term

    return () => {
      term.dispose()
    }
  }, [header.width, header.height])

  useEffect(() => {
    const term = terminalRef.current
    if (!playing || !term) return

    let timer: ReturnType<typeof setTimeout>
    const scheduleNext = () => {
      const frame = frames[nextFrameRef.current]
      if (!frame) {
        setPlaying(false)
        return
      }

      const prevTime = frames[nextFrameRef.current - 1]?.[0] ?? 0
      const delay = ((frame[0] - prevTime) * 1000) / speed

      timer = setTimeout(() => {
        showFrame(term, frame)
        nextFrameRef.current += 1
        setFrameIdx(nextFrameRef.current)
        scheduleNext()
      }, delay)
    }

    scheduleNext()
    return () => clearTimeout(timer)
  }, [playing, speed, frames])

  function rewind() {
    terminalRef.current?.reset()
    terminalRef.current?.resize(header.width, header.height)
    nextFrameRef.current = 0
    setFrameIdx(0)
  }

  function handlePlayPause() {
    if (!playing && frameIdx >= frames.length) rewind()
    setPlaying(!playing)
  }

  function handleReset() {
    setPlaying(false)
    rewind()
  }

  const progress = frames.length > 0 ? (frameIdx / frames.length) * 100 : 0

  return (
    <div className={styles.player}>
      <div className={styles.terminal}>
        <div ref={containerRef} className={styles.screen} />
      </div>

      <div className={styles.controls}>
        <button type="button" className={styles.btn} onClick={handlePlayPause}>
          {playing ? 'Pause' : 'Play'}
        </button>

        <button type="button" className={styles.btn} onClick={handleReset}>
          Reset
        </button>

        <div className={styles.speedGroup}>
          {PLAYBACK_SPEEDS.map((s) => (
            <button
              key={s}
              type="button"
              className={`${styles.speedBtn} ${s === speed ? styles.speedBtnActive : ''}`}
              onClick={() => setSpeed(s)}
            >
              {s}x
            </button>
          ))}
        </div>

        <div className={styles.progress}>
          <div className={styles.progressBar} style={{ width: `${progress}%` }} />
        </div>

        <span className={styles.counter}>
          {frameIdx}/{frames.length}
        </span>
      </div>
    </div>
  )
}
