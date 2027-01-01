// ===================
// © AngelaMos | 2026
// edits.ts
//
// What somebody has changed in a form that shows a copy from the server
//
// A form can stay open for days while others save the same program or report. So an
// edit has a base: what the copy said when the edit was made, and when that copy was
// loaded. It counts as long as newer copies say the same. Another value has overtaken
// it, and it stays overtaken even if somebody goes back to the old one. What is typed
// after that is a new edit with a new base.
//
// What was sent is no change by others, so an edit remembers it until the answer or a
// loaded copy settles it. A copy that is older than the base says nothing. A value
// that was sent is as old as the press of Save, and a copy that a hook has changed has
// the time 0. The page remembers what was overtaken and the store does not, because
// each tab loads its own copies. ARCHITECTURE.md goes through all cases.
//
// Key exports:
//   useEdits - what the form shows, what is unsaved or overtaken, and edit and send
//   Edits, EditsChange - the edits by the name of the field, and a change of them
//   fieldsOf - the names of the fields of a form
//
// Connects to:
//   program.form.store.ts, report.form.store.ts - keep the edits of long texts
//   edit.tsx, [id].tsx, index.tsx of reports and settings - the forms that use it
//   changed.fields.ts - finds what a save changes
//   errors.ts - isRefusal, whether the server can have what was sent
//   query.config.ts - NOT_LOADED, the time of a copy that a hook has changed
//   overtaken.tsx - tells what was overtaken
// ===================

import { useEffect, useState } from 'react'
import { isRefusal } from '@/core/api/errors'
import { changedFields } from './changed.fields'

interface Base<Value> {
  value: Value
  at: number
}

interface Edit<Value> {
  value: Value
  base: Base<Value>
  sent: Value[]
  isBaseOlder?: boolean
  endedAt?: number
}

export type Edits<Fields> = { [Field in keyof Fields]?: Edit<Fields[Field]> }

export type EditsChange<Fields> = (edits: Edits<Fields>) => Edits<Fields>

type Checks<Fields> = {
  [Field in keyof Fields]?: (value: Fields[Field]) => boolean
}

interface Copy<Fields> {
  saved: Fields
  loadedAt: number
}

interface Save<Fields> {
  changes: Partial<Fields>
  sentAt: number
}

interface FormSource<Fields> extends Copy<Fields> {
  edits: Edits<Fields>
  changeEdits: (change: EditsChange<Fields>) => void
  checks?: Checks<Fields>
}

interface EditedForm<Fields> {
  values: Fields
  unsaved: (keyof Fields)[]
  overtaken: Partial<Fields>
  edit: (changes: Partial<Fields>) => void
  send: (
    stored: Fields,
    answer: Promise<unknown>,
    named?: (keyof Fields)[]
  ) => Promise<boolean>
}

export const fieldsOf = <T extends object>(values: T): (keyof T)[] =>
  Object.keys(values) as (keyof T)[]

const isSameEdit = <Value>(
  one: Edit<Value> | undefined,
  other: Edit<Value> | undefined
): boolean =>
  one?.value === other?.value &&
  one?.base.value === other?.base.value &&
  one?.base.at === other?.base.at

const isNews = <Value>({ base }: Edit<Value>, loadedAt: number): boolean =>
  loadedAt >= base.at || base.at > Date.now()

const unlessDone = <Value>(edit: Edit<Value>): Edit<Value> | undefined => {
  const possible = [edit.base.value, ...edit.sent]
  return possible.every((value) => value === edit.value) ? undefined : edit
}

function takeCopy<Fields extends object>(
  edits: Edits<Fields>,
  { saved, loadedAt }: Copy<Fields>
): Edits<Fields> {
  let left = edits
  for (const field of fieldsOf(saved)) {
    const edit = edits[field]
    if (!edit || !isNews(edit, loadedAt)) continue

    const value = saved[field]
    const arrived = edit.sent.lastIndexOf(value)
    const isDecided = edit.endedAt !== undefined && edit.endedAt <= loadedAt
    const sent = isDecided ? [] : edit.sent.slice(arrived + 1)
    if (sent.length === edit.sent.length) continue

    const base = arrived < 0 ? edit.base : { value, at: loadedAt }
    left = { ...left, [field]: unlessDone({ ...edit, base, sent }) }
  }
  return left
}

function findOvertaken<Fields extends object>(
  edits: Edits<Fields>,
  announced: Edits<Fields>,
  { saved, loadedAt }: Copy<Fields>,
  checks: Checks<Fields> = {}
): Edits<Fields> {
  const overtaken: Edits<Fields> = {}
  for (const field of fieldsOf(saved)) {
    const edit = edits[field]
    if (!edit) continue

    const isChanged = isNews(edit, loadedAt) && edit.base.value !== saved[field]
    const isPossible = checks[field]?.(edit.value) ?? true
    if (isChanged || !isPossible || isSameEdit(edit, announced[field])) {
      overtaken[field] = edit
    }
  }
  return overtaken
}

function editFields<Fields extends object>(
  edits: Edits<Fields>,
  overtaken: Edits<Fields>,
  { saved, loadedAt }: Copy<Fields>,
  changes: Partial<Fields>
): Edits<Fields> {
  const made = { ...edits }
  for (const field of fieldsOf(changes)) {
    const value = changes[field] as Fields[typeof field]
    const edit = edits[field]

    if (edit && !isSameEdit(edit, overtaken[field])) {
      made[field] = unlessDone({ ...edit, value })
    } else if (value === saved[field]) {
      made[field] = undefined
    } else {
      const base = { value: saved[field], at: loadedAt }
      const { sent = [], endedAt } = edit ?? {}
      made[field] = { value, base, sent, endedAt }
    }
  }
  return made
}

function markSent<Fields extends object>(
  edits: Edits<Fields>,
  overtaken: Edits<Fields>,
  { saved, loadedAt }: Copy<Fields>,
  stored: Fields
): Edits<Fields> {
  const marked = { ...edits }
  for (const field of fieldsOf(saved)) {
    const edit = edits[field]
    const value = stored[field]
    const counts = edit && !overtaken[field]
    const base = counts ? edit.base : { value: saved[field], at: loadedAt }

    if (value !== saved[field]) {
      const sent = [...(edit?.sent ?? []), value]
      marked[field] = { value, base, sent, isBaseOlder: true }
    } else if (edit && (counts || edit.value === value)) {
      marked[field] = unlessDone({ ...edit, value, base })
    }
  }
  return marked
}

function endSave<Fields extends object>(
  edits: Edits<Fields>,
  { changes, sentAt }: Save<Fields>,
  outcome: 'stored' | 'refused' | 'lost'
): Edits<Fields> {
  const left = { ...edits }
  for (const field of fieldsOf(changes)) {
    const value = changes[field] as Fields[typeof field]
    const edit = edits[field]
    if (!edit || edit.sent.at(-1) !== value) continue

    if (outcome === 'stored' && edit.isBaseOlder) {
      const base = { value, at: sentAt }
      left[field] = unlessDone({ ...edit, base, sent: [] })
    } else {
      const sent = outcome === 'refused' ? edit.sent.slice(0, -1) : edit.sent
      left[field] = unlessDone({ ...edit, sent, endedAt: Date.now() })
    }
  }
  return left
}

export function useEdits<Fields extends object>({
  saved,
  loadedAt,
  edits,
  changeEdits,
  checks,
}: FormSource<Fields>): EditedForm<Fields> {
  const [announced, setAnnounced] = useState<Edits<Fields>>({})

  const copy = { saved, loadedAt }
  const takeSaved: EditsChange<Fields> = (now) => takeCopy(now, copy)
  const current = takeSaved(edits)
  const overtakenEdits = findOvertaken(current, announced, copy, checks)

  const isNew = (field: keyof Fields): boolean =>
    !isSameEdit(overtakenEdits[field], announced[field])
  if (fieldsOf(overtakenEdits).some(isNew)) setAnnounced(overtakenEdits)

  useEffect(() => {
    if (current !== edits) changeEdits(takeSaved)
  })

  const values = { ...saved }
  const unsaved: (keyof Fields)[] = []
  const overtaken: Partial<Fields> = {}

  for (const field of fieldsOf(saved)) {
    const edit = current[field]
    if (!edit || edit.value === saved[field]) continue

    unsaved.push(field)
    if (overtakenEdits[field]) overtaken[field] = edit.value
    else values[field] = edit.value
  }

  const edit = (changes: Partial<Fields>): void =>
    changeEdits((now) => editFields(now, overtakenEdits, copy, changes))

  const send = async (
    stored: Fields,
    answer: Promise<unknown>,
    named: (keyof Fields)[] = []
  ): Promise<boolean> => {
    const save = { changes: changedFields(stored, saved), sentAt: Date.now() }
    const marked = markSent(current, overtakenEdits, copy, stored)
    changeEdits(() => marked)

    try {
      await answer
    } catch (error: unknown) {
      const outcome = isRefusal(error) ? 'refused' : 'lost'
      changeEdits((now) => endSave(now, save, outcome))
      return false
    }

    changeEdits((now) => {
      const left = endSave(now, save, 'stored')
      for (const field of named) {
        const isUntouched = isSameEdit(left[field], overtakenEdits[field])
        if (isUntouched) left[field] = undefined
      }
      return left
    })
    return true
  }

  return { values, unsaved, overtaken, edit, send }
}
