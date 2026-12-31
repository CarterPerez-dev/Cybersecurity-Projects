// ===================
// © AngelaMos | 2026
// Workspace.tsx
//
// Everything on the page of one challenge: mission, answer form, and five tabs
//
// The functions to choose from are those in the symbol table that have an
// address and a size. If there are none, as in a stripped binary, they are the
// ones that discover.py finds. A file that cannot be read as ELF only affects
// Disassembly, Graph, and Sections, and these three say why.
//
// Key components:
//   Workspace - takes cid
//
// Connects to:
//   index.tsx (workspace) - renders it, with a key for each challenge
//   index.ts (hooks) - loads the challenge, the ELF view, and the progress
//   MissionPanel.tsx, AnswerRunner.tsx - the task, and the form below it
//   HexViewer.tsx, DisasmPane.tsx, CfgPane.tsx and others - the tabs
// ===================

import { useMemo, useState } from 'react'
import { useChallenge, useElf, useProgress } from '@/api/hooks'
import type { Target } from '@/api/types'
import { PREFERRED_FUNCTIONS } from '@/config'
import { ApiErrorCode } from '@/core/api'
import { AnswerRunner } from './AnswerRunner'
import { CfgPane } from './CfgPane'
import { DisasmPane } from './DisasmPane'
import { HexViewer } from './HexViewer'
import { MissionPanel } from './MissionPanel'
import { SectionMap } from './SectionMap'
import { StringsPane } from './StringsPane'
import styles from './Workspace.module.scss'

const TABS = ['hex', 'disasm', 'graph', 'sections', 'strings'] as const
type Tab = (typeof TABS)[number]

const TAB_LABEL: Record<Tab, string> = {
  hex: 'Hex',
  disasm: 'Disassembly',
  graph: 'Graph',
  sections: 'Sections',
  strings: 'Strings',
}

function pickDefault(targets: Target[]): Target | null {
  for (const name of PREFERRED_FUNCTIONS) {
    const hit = targets.find((t) => t.label === name)
    if (hit) {
      return hit
    }
  }
  return targets[0] ?? null
}

export function Workspace({ cid }: { cid: string }): React.ReactElement {
  const [tab, setTab] = useState<Tab>('hex')
  const [targetKey, setTargetKey] = useState('')
  const challenge = useChallenge(cid)
  const elf = useElf(cid)
  const progress = useProgress()

  const targets = useMemo<Target[]>(() => {
    const named = (elf.data?.functions ?? [])
      .filter((f) => f.size > 0 && f.value > 0)
      .map((f) => ({ label: f.name, address: f.value, symbol: f.name }))
    if (named.length > 0) {
      return named
    }
    return (elf.data?.discovered ?? []).map((d) => ({
      label: d.label,
      address: d.address,
    }))
  }, [elf.data])

  if (challenge.isPending) {
    return <div className={styles.state}>Loading challenge...</div>
  }
  if (challenge.isError) {
    return (
      <div className={styles.state}>
        {challenge.error.code === ApiErrorCode.NOT_FOUND
          ? 'Challenge not found'
          : challenge.error.getUserMessage()}
      </div>
    )
  }

  const detail = challenge.data
  const solved = progress.data?.solved.includes(cid) ?? false
  const selected =
    targets.find((t) => t.label === targetKey) ?? pickDefault(targets)
  const needsTarget = tab === 'disasm' || tab === 'graph'
  const needsElf = needsTarget || tab === 'sections'

  return (
    <div className={styles.workspace}>
      <aside className={styles.side}>
        <MissionPanel challenge={detail} solved={solved} />
        <div className={styles.runnerCard}>
          <h3 className={styles.runnerTitle}>Submit answer</h3>
          <AnswerRunner cid={cid} category={detail.category} solved={solved} />
        </div>
      </aside>

      <section className={styles.analysis}>
        <div className={styles.tabs}>
          {TABS.map((item) => (
            <button
              key={item}
              type="button"
              className={`${styles.tab} ${tab === item ? styles.activeTab : ''}`}
              onClick={() => setTab(item)}
            >
              {TAB_LABEL[item]}
            </button>
          ))}
        </div>

        {needsTarget && targets.length > 0 && (
          <label className={styles.picker}>
            <span>Function</span>
            <select
              value={selected?.label ?? ''}
              onChange={(e) => setTargetKey(e.target.value)}
            >
              {targets.map((t) => (
                <option key={t.label} value={t.label}>
                  {t.label}
                </option>
              ))}
            </select>
          </label>
        )}

        <div className={styles.pane}>
          {tab === 'hex' && <HexViewer cid={cid} size={detail.size} />}
          {needsElf && elf.isLoading && (
            <div className={styles.state}>Loading ELF...</div>
          )}
          {needsElf && elf.error && (
            <div className={styles.state}>
              Failed to read the binary: {elf.error.message}
            </div>
          )}
          {tab === 'disasm' && elf.data && (
            <DisasmPane cid={cid} target={selected} />
          )}
          {tab === 'graph' && elf.data && <CfgPane cid={cid} target={selected} />}
          {tab === 'sections' && elf.data && (
            <SectionMap sections={elf.data.sections} />
          )}
          {tab === 'strings' && <StringsPane cid={cid} />}
        </div>
      </section>
    </div>
  )
}
