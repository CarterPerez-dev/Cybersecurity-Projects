// ===================
// © AngelaMos | 2026
// CfgPane.tsx
//
// Graph tab, a list of the basic blocks of a function and where each one leads
//
// A range ends with the address of the last instruction in the block. A block
// is called terminal if no edge leads on from it, as after a ret or a jump that
// leaves the function. The kind of an edge is also the name of its class in
// CfgPane.module.scss, so a new kind in cfg.py needs a class there.
//
// Key components:
//   CfgPane - takes cid, and target, the function to show
//
// Connects to:
//   Workspace.tsx - shows it in the tab Graph
//   index.ts (hooks) - useCfg() loads the blocks and the edges
//   cfg.py - finds them, and names the kinds taken, fallthrough, and jump
//   CfgPane.module.scss - has a class for each kind
// ===================

import { useMemo } from 'react'
import { useCfg } from '@/api/hooks'
import type { Target } from '@/api/types'
import { formatAddr } from '@/lib/format'
import styles from './CfgPane.module.scss'

interface CfgPaneProps {
  cid: string
  target: Target | null
}

export function CfgPane({ cid, target }: CfgPaneProps): React.ReactElement {
  const { data, error } = useCfg(cid, target)

  const outEdges = useMemo(() => {
    const map = new Map<number, { dst: number; kind: string }[]>()
    for (const edge of data?.edges ?? []) {
      const list = map.get(edge.src) ?? []
      list.push({ dst: edge.dst, kind: edge.kind })
      map.set(edge.src, list)
    }
    return map
  }, [data])

  if (target === null) {
    return <div className={styles.state}>No function selected</div>
  }
  if (error) {
    return (
      <div className={styles.state}>Failed to build graph: {error.message}</div>
    )
  }
  if (!data) {
    return <div className={styles.state}>Building graph...</div>
  }

  return (
    <div className={styles.cfg}>
      <p className={styles.summary}>
        {data.blocks.length} basic blocks, {data.edges.length} edges
      </p>
      <div className={styles.blocks}>
        {data.blocks.map((block, index) => {
          const edges = outEdges.get(block.start) ?? []
          return (
            <div className={styles.block} key={block.start}>
              <div className={styles.blockHead}>
                <span className={styles.blockName}>block {index}</span>
                <span className={styles.blockRange}>
                  {formatAddr(block.start)} .. {formatAddr(block.end)}
                </span>
              </div>
              <div className={styles.blockBody}>
                {block.instructions.length} instructions
              </div>
              <div className={styles.edgeRow}>
                {edges.length === 0 ? (
                  <span className={styles.terminal}>terminal</span>
                ) : (
                  edges.map((edge) => (
                    <span
                      className={`${styles.edge} ${styles[edge.kind] ?? ''}`}
                      key={`${block.start}-${edge.dst}-${edge.kind}`}
                    >
                      {edge.kind} to {formatAddr(edge.dst)}
                    </span>
                  ))
                )}
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
