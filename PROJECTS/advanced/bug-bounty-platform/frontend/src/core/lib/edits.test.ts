// ===================
// © AngelaMos | 2026
// edits.test.ts
//
// Tests for the edits of a form whose data can change on the server meanwhile
//
// OWN is what somebody types, and OTHERS is what somebody else saves. openForm
// stands in for a page. load gives it a newer copy from the server, and change does
// to its copy what the hooks of the API do after a save. send saves what the form
// shows, as the server stores it, and a test decides if that is answered, lost or
// refused. The edits go through JSON, as in a store that other tabs write. The clock
// goes on after each copy. So every copy has a time of its own, and one that is
// loaded right after the end of a save has the same time as that.
//
// Tests:
//   An edit counts until somebody else has changed the same field, and not again
//   What was sent may arrive before the answer to it, or without one
//   Once it is there, a change back to the old value is one by others as well
//   A value that was refused, or is still missing after a loss, is not expected
//   With the answer goes what was sent, and nothing that was typed since then
//   What is typed on a change by others during a save gives way to their next one
//   A slow answer does not take the place of a newer copy
//   A tab with an older copy does not overtake what is typed in another one
//
// Connects to:
//   edits.ts - under test
//   company.test.tsx, reports.test.tsx - test the forms that use it
// ===================
// @vitest-environment jsdom

import { act, renderHook } from '@testing-library/react'
import { useState } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { HTTP_STATUS } from '@/config'
import { ApiError, ApiErrorCode, NOT_LOADED } from '@/core/api'
import { changedFields } from './changed.fields'
import { type Edits, type EditsChange, useEdits } from './edits'

interface Fields {
  name: string
  rules: string
}

const SAVED: Fields = { name: 'Acme', rules: 'No spam' }
const OLD = SAVED.rules
const OWN = 'No spam, no phishing'
const NEWER = 'No spam, no phishing, no denial of service'
const OTHERS = 'Ask before you scan'
const FORBIDDEN = 'Anything goes'

const withRules = (rules: string): Fields => ({ ...SAVED, rules })

const LOST = new ApiError('Network error', ApiErrorCode.NETWORK_ERROR, 0)
const REFUSED = new ApiError(
  'Not now',
  ApiErrorCode.CONFLICT,
  HTTP_STATUS.CONFLICT
)

const trim = ({ name, rules }: Fields): Fields => ({
  name: name.trim(),
  rules: rules.trim(),
})

interface Copy {
  saved: Fields
  loadedAt: number
}

const HOUR = 1000 * 60 * 60

const loadCopy = (saved: Fields): Copy => {
  const loadedAt = Date.now()
  vi.advanceTimersByTime(1)
  return { saved, loadedAt }
}

const readAgain = (edits: Edits<Fields>): Edits<Fields> =>
  JSON.parse(JSON.stringify(edits))

const useStoredEdits = () => {
  const [edits, setEdits] = useState<Edits<Fields>>({})
  const changeEdits = (change: EditsChange<Fields>): void =>
    setEdits((now) => readAgain(change(now)))
  return { edits, changeEdits }
}

type EndOfSave = (error?: Error) => Promise<void>

const holdSave = (): { answer: Promise<void>; end: EndOfSave } => {
  let settle: { resolve: () => void; reject: (error: Error) => void }
  const answer = new Promise<void>((resolve, reject) => {
    settle = { resolve, reject }
  })
  const end: EndOfSave = (error) =>
    act(async () => (error ? settle.reject(error) : settle.resolve()))
  return { answer, end }
}

interface Save {
  isSaved: Promise<boolean>
  answer: () => Promise<void>
  lose: () => Promise<void>
  refuse: () => Promise<void>
}

const openForm = () => {
  const { result, rerender } = renderHook(
    ({ saved, loadedAt }: Copy) => {
      const store = useStoredEdits()
      const form = useEdits({
        saved,
        loadedAt,
        ...store,
        checks: {
          rules: (rules) => rules !== FORBIDDEN || saved.name !== 'Moderated',
        },
      })
      const writeInOtherTab = (): void => store.changeEdits((edits) => edits)
      return { ...form, saved, writeInOtherTab }
    },
    { initialProps: loadCopy(SAVED) }
  )

  const load = (saved: Fields): void => rerender(loadCopy(saved))

  const change = (changes: Partial<Fields>): void =>
    rerender({
      saved: { ...result.current.saved, ...changes },
      loadedAt: NOT_LOADED.updatedAt,
    })

  const send = (named?: (keyof Fields)[]): Save => {
    const { answer, end } = holdSave()
    const { values, saved } = result.current
    const stored = trim(values)
    let isSaved = Promise.resolve(false)
    act(() => {
      isSaved = result.current.send(stored, answer, named)
    })
    return {
      isSaved,
      answer: () => {
        change(changedFields(stored, saved))
        return end()
      },
      lose: () => end(LOST),
      refuse: () => end(REFUSED),
    }
  }

  return {
    load,
    change,
    send,
    writeInOtherTab: () => act(() => result.current.writeInOtherTab()),
    type: (changes: Partial<Fields>) => act(() => result.current.edit(changes)),
    shown: () => result.current.values.rules,
    values: () => result.current.values,
    unsaved: () => result.current.unsaved,
    overtaken: () => result.current.overtaken,
  }
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] })
})

afterEach(() => {
  vi.useRealTimers()
})

describe('edit of a field', () => {
  it('is shown and unsaved, and the other fields are those of the server', () => {
    const form = openForm()
    form.type({ rules: OWN })

    form.load({ ...SAVED, name: 'Acme Ltd' })

    expect(form.values()).toEqual({ name: 'Acme Ltd', rules: OWN })
    expect(form.unsaved()).toEqual(['rules'])
    expect(form.overtaken()).toEqual({})
  })

  it('is overtaken by another value on the server, which is shown then', () => {
    const form = openForm()
    form.type({ rules: OWN })

    form.load(withRules(OTHERS))

    expect(form.values()).toEqual(withRules(OTHERS))
    expect(form.unsaved()).toEqual(['rules'])
    expect(form.overtaken()).toEqual({ rules: OWN })
  })

  it('stays overtaken when others go back to the old value', () => {
    const form = openForm()
    form.type({ rules: OWN })
    form.load(withRules(OTHERS))

    form.load(SAVED)

    expect(form.values()).toEqual(SAVED)
    expect(form.overtaken()).toEqual({ rules: OWN })
  })

  it('stays overtaken after that when another tab writes the store', () => {
    const form = openForm()
    form.type({ rules: OWN })
    form.load(withRules(OTHERS))
    form.load(SAVED)

    form.writeInOtherTab()

    expect(form.values()).toEqual(SAVED)
    expect(form.overtaken()).toEqual({ rules: OWN })
  })

  it('is overtaken as well if the clock has been set back since then', () => {
    const form = openForm()
    form.type({ rules: OWN })
    vi.setSystemTime(Date.now() - HOUR)

    form.load(withRules(OTHERS))

    expect(form.shown()).toBe(OTHERS)
    expect(form.overtaken()).toEqual({ rules: OWN })
  })

  it.each([
    ['the new value', []],
    ['the old value, after others went back to it', [SAVED]],
  ])('counts again when it is made once more on %s', (_, copies) => {
    const form = openForm()
    form.type({ rules: OWN })
    form.load(withRules(OTHERS))
    for (const copy of copies) form.load(copy)

    form.type({ rules: OWN })

    expect(form.shown()).toBe(OWN)
    expect(form.overtaken()).toEqual({})
  })

  it('counts again when it is made once more on a copy that a hook has changed', () => {
    const form = openForm()
    form.change({ name: 'Acme Ltd' })
    form.type({ rules: OWN })
    form.load(withRules(OTHERS))
    expect(form.overtaken()).toEqual({ rules: OWN })
    form.change({ name: 'Acme Ltd' })

    form.type({ rules: OWN })

    expect(form.shown()).toBe(OWN)
    expect(form.overtaken()).toEqual({})
  })

  it('is nothing to save while others have saved the same', () => {
    const form = openForm()
    form.type({ rules: OWN })

    form.load(withRules(OWN))
    expect(form.unsaved()).toEqual([])
    expect(form.overtaken()).toEqual({})

    form.load(SAVED)
    expect(form.values()).toEqual(SAVED)
    expect(form.overtaken()).toEqual({ rules: OWN })
  })

  it.each([
    ['the server', SAVED],
    ['others', withRules(OTHERS)],
  ])('back to the old value stands in the way of nobody (%s)', (_, copy) => {
    const form = openForm()
    form.type({ rules: OWN })
    form.type({ rules: OLD })

    form.load(copy)

    expect(form.values()).toEqual(copy)
    expect(form.unsaved()).toEqual([])
    expect(form.overtaken()).toEqual({})
  })

  it('is overtaken if a newer copy no longer allows its value', () => {
    const form = openForm()
    form.type({ rules: FORBIDDEN })
    expect(form.shown()).toBe(FORBIDDEN)

    form.load({ ...SAVED, name: 'Moderated' })

    expect(form.shown()).toBe(OLD)
    expect(form.overtaken()).toEqual({ rules: FORBIDDEN })
  })

  const typeWhatItsOwnSaveForbids = (): ReturnType<typeof openForm> => {
    const form = openForm()
    form.type({ rules: OWN })
    form.send()
    form.type({ rules: FORBIDDEN })
    form.load({ name: 'Moderated', rules: OWN })
    expect(form.shown()).toBe(OWN)
    expect(form.overtaken()).toEqual({ rules: FORBIDDEN })
    return form
  }

  it('counts when another value is chosen on the copy that did not allow it', () => {
    const form = typeWhatItsOwnSaveForbids()

    form.type({ rules: NEWER })

    expect(form.shown()).toBe(NEWER)
    expect(form.overtaken()).toEqual({})
  })

  it('counts as well if that is chosen while another field is saved', async () => {
    const form = typeWhatItsOwnSaveForbids()
    form.type({ name: 'Acme Ltd' })
    const save = form.send(['rules'])
    form.type({ rules: NEWER })

    await save.answer()
    form.load({ name: 'Acme Ltd', rules: OWN })

    expect(form.shown()).toBe(NEWER)
    expect(form.overtaken()).toEqual({})
  })
})

describe('edit that was sent', () => {
  const openAndSend = (): ReturnType<typeof openForm> & { save: Save } => {
    const form = openForm()
    form.type({ rules: OWN })
    return { ...form, save: form.send() }
  }

  it('tells the page whether it is saved', async () => {
    const form = openAndSend()
    await form.save.lose()
    const second = form.send()
    await second.answer()

    expect(await form.save.isSaved).toBe(false)
    expect(await second.isSaved).toBe(true)
  })

  it('is shown as the server stores it', () => {
    const form = openForm()
    form.type({ rules: `  ${OWN} ` })

    form.send()

    expect(form.shown()).toBe(OWN)
  })

  it('is settled if the server stores the old value for it', () => {
    const form = openForm()
    form.type({ name: 'Acme Ltd', rules: `${OLD} ` })

    form.send()

    expect(form.values()).toEqual({ name: 'Acme Ltd', rules: OLD })
    expect(form.unsaved()).toEqual(['name'])
  })

  it('goes on counting when the server has it before the answer is here', () => {
    const form = openAndSend()
    form.type({ rules: NEWER })

    form.load(withRules(OWN))

    expect(form.shown()).toBe(NEWER)
    expect(form.unsaved()).toEqual(['rules'])
    expect(form.overtaken()).toEqual({})
  })

  it('can be taken back with the old value while it is under way', () => {
    const form = openAndSend()
    form.type({ rules: OLD })

    form.load(withRules(OWN))

    expect(form.shown()).toBe(OLD)
    expect(form.unsaved()).toEqual(['rules'])
    expect(form.overtaken()).toEqual({})
  })

  it.each([
    ['the first one', OWN],
    ['the second one', NEWER],
    ['none of them', OLD],
  ])(
    'is no change by others if two get lost and %s is stored',
    async (_, rules) => {
      const form = openAndSend()
      await form.save.lose()
      form.type({ rules: NEWER })
      await form.send().lose()

      form.load(withRules(rules))

      expect(form.shown()).toBe(NEWER)
      expect(form.overtaken()).toEqual({})
    }
  )

  it('is no change by others if the one before it is there first', async () => {
    const form = openAndSend()
    await form.save.lose()
    form.type({ rules: NEWER })
    form.send()
    form.type({ rules: OLD })
    form.load(withRules(OWN))

    form.load(withRules(NEWER))

    expect(form.shown()).toBe(OLD)
    expect(form.unsaved()).toEqual(['rules'])
    expect(form.overtaken()).toEqual({})
  })

  it('is gone once a copy has it, also if the answer never comes', async () => {
    const form = openAndSend()
    await form.save.lose()
    form.load(withRules(OWN))
    expect(form.unsaved()).toEqual([])

    form.load(SAVED)

    expect(form.values()).toEqual(SAVED)
    expect(form.unsaved()).toEqual([])
  })

  it('makes the old value one of others once the answer is there', async () => {
    const form = openAndSend()
    form.type({ rules: NEWER })
    await form.save.answer()
    expect(form.shown()).toBe(NEWER)

    form.load(SAVED)

    expect(form.values()).toEqual(SAVED)
    expect(form.overtaken()).toEqual({ rules: NEWER })
  })

  it('makes the old value one of others once a copy has it', async () => {
    const form = openAndSend()
    form.type({ rules: NEWER })
    await form.save.lose()
    form.load(withRules(OWN))
    expect(form.shown()).toBe(NEWER)

    form.load(SAVED)

    expect(form.values()).toEqual(SAVED)
    expect(form.overtaken()).toEqual({ rules: NEWER })
  })

  it.each([
    { typed: 'something newer', rules: NEWER, overtaken: { rules: NEWER } },
    { typed: 'the old value', rules: OLD, overtaken: {} },
  ])(
    'is lost for good if a copy is loaded without it ($typed is typed)',
    async ({ rules, overtaken }) => {
      const form = openAndSend()
      await form.save.lose()
      form.type({ rules })
      form.load(SAVED)
      expect(form.shown()).toBe(rules)

      form.load(withRules(OWN))

      expect(form.shown()).toBe(OWN)
      expect(form.overtaken()).toEqual(overtaken)
    }
  )

  it('is expected once more if it is sent again', async () => {
    const form = openAndSend()
    await form.save.lose()
    form.send()
    form.type({ rules: OLD })
    form.load(SAVED)

    form.load(withRules(OWN))

    expect(form.shown()).toBe(OLD)
    expect(form.unsaved()).toEqual(['rules'])
    expect(form.overtaken()).toEqual({})
  })

  it('may still arrive if only the page has changed its copy', async () => {
    const form = openAndSend()
    await form.save.lose()
    form.type({ rules: OLD })
    form.change({ name: 'Acme Ltd' })

    form.load({ name: 'Acme Ltd', rules: OWN })

    expect(form.values()).toEqual({ name: 'Acme Ltd', rules: OLD })
    expect(form.unsaved()).toEqual(['rules'])
    expect(form.overtaken()).toEqual({})
  })

  it('is not expected any more once the server has refused it', async () => {
    const form = openAndSend()
    form.type({ rules: NEWER })
    await form.save.refuse()
    expect(form.shown()).toBe(NEWER)

    form.load(withRules(OWN))

    expect(form.shown()).toBe(OWN)
    expect(form.overtaken()).toEqual({ rules: NEWER })
  })

  it('may still arrive if the server refuses the next one', async () => {
    const form = openAndSend()
    await form.save.lose()
    form.type({ rules: NEWER })
    await form.send().refuse()

    form.load(withRules(OWN))

    expect(form.shown()).toBe(NEWER)
    expect(form.overtaken()).toEqual({})
  })

  it('leaves nothing behind if a lost one from before arrives first', async () => {
    const form = openAndSend()
    await form.save.lose()
    form.type({ rules: NEWER })
    const second = form.send()
    form.load(withRules(OWN))
    await second.answer()

    form.load(withRules(OTHERS))

    expect(form.values()).toEqual(withRules(OTHERS))
    expect(form.unsaved()).toEqual([])
  })

  it('changes nothing if it is taken back and refused', async () => {
    const form = openAndSend()
    form.type({ rules: OLD })
    await form.save.refuse()

    form.load(withRules(OTHERS))

    expect(form.values()).toEqual(withRules(OTHERS))
    expect(form.unsaved()).toEqual([])
  })

  it('is overtaken by what others save after it', () => {
    const form = openAndSend()
    form.load(withRules(OWN))
    form.type({ rules: NEWER })

    form.load(withRules(OTHERS))

    expect(form.overtaken()).toEqual({ rules: NEWER })
  })

  it('is overtaken by what others have saved when its answer is lost', async () => {
    const form = openAndSend()
    await form.save.lose()

    form.load(withRules(OTHERS))

    expect(form.shown()).toBe(OTHERS)
    expect(form.overtaken()).toEqual({ rules: OWN })
  })

  it('is gone with the answer, but not what was typed since then', async () => {
    const form = openAndSend()
    form.type({ name: 'Acme Ltd' })

    await form.save.answer()
    form.load(withRules(OWN))

    expect(form.values()).toEqual({ name: 'Acme Ltd', rules: OWN })
    expect(form.unsaved()).toEqual(['name'])
  })
})

describe('edit that is made on a change by others while another one is sent', () => {
  it.each([
    { typed: 'something else', by: 'others', rules: NEWER, last: OTHERS },
    { typed: 'something else', by: 'the save', rules: NEWER, last: OWN },
    { typed: 'the same', by: 'others', rules: OWN, last: OTHERS },
  ])('stays ($typed, stored last by $by)', async ({ rules, last }) => {
    const form = openForm()
    form.type({ rules: OWN })
    const save = form.send()
    form.load(withRules(OTHERS))
    expect(form.overtaken()).toEqual({ rules: OWN })
    form.type({ rules })

    await save.answer()
    form.load(withRules(last))

    expect(form.shown()).toBe(rules)
    expect(form.overtaken()).toEqual({})
  })

  const typeDuringSave = (): ReturnType<typeof openForm> & { save: Save } => {
    const form = openForm()
    form.type({ rules: OWN })
    const save = form.send()
    form.load(withRules(OTHERS))
    form.type({ rules: NEWER })
    return { ...form, save }
  }

  const expectToGiveWay = (
    form: ReturnType<typeof openForm>,
    rules: string
  ): void => {
    expect(form.shown()).toBe(NEWER)
    expect(form.overtaken()).toEqual({})

    form.load(withRules(rules))

    expect(form.shown()).toBe(rules)
    expect(form.overtaken()).toEqual({ rules: NEWER })
  }

  it.each(['answer', 'lose'] as const)(
    'gives way when they go back to their value after the save (%s)',
    async (end) => {
      const form = typeDuringSave()
      await form.save[end]()
      form.load(withRules(OWN))

      expectToGiveWay(form, OTHERS)
    }
  )

  it('gives way when they go back to it before the answer', async () => {
    const form = typeDuringSave()
    form.load(withRules(OWN))

    expectToGiveWay(form, OTHERS)
  })

  it.each(['answer', 'lose'] as const)(
    'gives way when they save what was sent, after theirs was the last (%s)',
    async (end) => {
      const form = typeDuringSave()
      await form.save[end]()
      form.load(withRules(OTHERS))

      expectToGiveWay(form, OWN)
    }
  )

  it('gives way when they save what was lost before somebody typed', async () => {
    const form = openForm()
    form.type({ rules: OWN })
    const save = form.send()
    form.load(withRules(OTHERS))
    await save.lose()
    form.type({ rules: NEWER })
    form.load(withRules(OTHERS))

    expectToGiveWay(form, OWN)
  })

  it('gives way when they save what was refused', async () => {
    const form = typeDuringSave()
    await form.save.refuse()

    expectToGiveWay(form, OWN)
  })

  it('stays when it is sent as well and the first one arrives late', async () => {
    const form = typeDuringSave()
    await form.save.lose()
    form.send()

    form.load(withRules(OWN))

    expect(form.shown()).toBe(NEWER)
    expect(form.overtaken()).toEqual({})
  })
})

describe('answer that comes after a newer copy', () => {
  const openWithSlowAnswer = (): ReturnType<typeof openForm> & { save: Save } => {
    const form = openForm()
    form.type({ rules: OWN })
    const save = form.send()
    form.load(withRules(OWN))
    form.load(withRules(OTHERS))
    return { ...form, save }
  }

  it('does not overtake what was typed on that, not even until the next copy', async () => {
    const form = openWithSlowAnswer()
    form.type({ rules: NEWER })

    await form.save.answer()
    expect(form.shown()).toBe(NEWER)
    expect(form.overtaken()).toEqual({})

    form.load(withRules(OTHERS))
    expect(form.shown()).toBe(NEWER)
    expect(form.overtaken()).toEqual({})
  })

  it('is no base for what is sent before the next copy', async () => {
    const form = openWithSlowAnswer()
    form.type({ rules: NEWER })
    await form.save.answer()
    form.send()

    form.load(withRules(OTHERS))

    expect(form.shown()).toBe(NEWER)
    expect(form.overtaken()).toEqual({})
  })

  it('does not protect what is typed on it from the next copy', async () => {
    const form = openWithSlowAnswer()
    await form.save.answer()
    form.type({ rules: NEWER })
    expect(form.shown()).toBe(NEWER)

    form.load(withRules(OTHERS))

    expect(form.shown()).toBe(OTHERS)
    expect(form.overtaken()).toEqual({ rules: NEWER })
  })
})

describe('overtaken edit', () => {
  const overtakeRules = (): ReturnType<typeof openForm> => {
    const form = openForm()
    form.type({ rules: OWN })
    form.load(withRules(OTHERS))
    form.type({ name: 'Acme Ltd' })
    return form
  }
  const STORED = { name: 'Acme Ltd', rules: OTHERS }

  it('waits until somebody decides', async () => {
    const form = overtakeRules()

    await form.send().answer()
    form.load(STORED)

    expect(form.unsaved()).toEqual(['rules'])
    expect(form.overtaken()).toEqual({ rules: OWN })
  })

  it('is forgotten with the next save if the form only names it', async () => {
    const form = overtakeRules()

    await form.send(['rules']).answer()
    form.load(STORED)

    expect(form.unsaved()).toEqual([])
    expect(form.overtaken()).toEqual({})
  })

  it('is settled by the next save if others have saved the same', async () => {
    const form = openForm()
    form.type({ rules: OWN })
    form.load(withRules(OWN))
    form.type({ name: 'Acme Ltd' })
    await form.send().answer()

    form.load({ name: 'Acme Ltd', rules: OLD })

    expect(form.shown()).toBe(OLD)
    expect(form.overtaken()).toEqual({})
  })

  it('leaves nothing behind if it is discarded while it is sent', async () => {
    const form = openForm()
    form.type({ rules: OWN })
    const save = form.send()
    form.load(withRules(OTHERS))
    form.type({ rules: OTHERS })
    await save.answer()
    form.load(withRules(OTHERS))

    form.load(SAVED)

    expect(form.values()).toEqual(SAVED)
    expect(form.unsaved()).toEqual([])
  })

  it('is nothing unsaved if it is discarded and stored after all', async () => {
    const form = openForm()
    form.type({ rules: OWN })
    const save = form.send()
    form.load(withRules(OTHERS))
    form.type({ rules: OTHERS })
    await save.answer()

    form.load(withRules(OWN))

    expect(form.values()).toEqual(withRules(OWN))
    expect(form.unsaved()).toEqual([])
    expect(form.overtaken()).toEqual({})
  })

  it('is still named after a save that has failed', async () => {
    const form = overtakeRules()

    await form.send(['rules']).lose()

    expect(form.overtaken()).toEqual({ rules: OWN })
  })

  it('is not forgotten if it was entered again during the save', async () => {
    const form = overtakeRules()
    const save = form.send(['rules'])
    form.type({ rules: OWN })

    await save.answer()
    form.load(STORED)

    expect(form.values()).toEqual({ ...STORED, rules: OWN })
    expect(form.overtaken()).toEqual({})
  })
})

describe('edit in a store that two tabs share', () => {
  type Tab = 'here' | 'there'

  const openTabs = () => {
    const first = loadCopy(SAVED)
    let copies: Record<Tab, Copy> = { here: first, there: first }
    const { result, rerender } = renderHook(
      ({ here, there }: Record<Tab, Copy>) => {
        const store = useStoredEdits()
        return {
          here: useEdits({ ...here, ...store }),
          there: useEdits({ ...there, ...store }),
        }
      },
      { initialProps: copies }
    )
    const show = (tab: Tab, copy: Copy): void => {
      copies = { ...copies, [tab]: copy }
      rerender(copies)
    }
    const loadIn = (tab: Tab, saved: Fields): void => show(tab, loadCopy(saved))
    const changeIn = (tab: Tab, changes: Partial<Fields>): void =>
      show(tab, {
        saved: { ...copies[tab].saved, ...changes },
        loadedAt: NOT_LOADED.updatedAt,
      })
    const typeIn = (tab: Tab, rules: string): void =>
      act(() => result.current[tab].edit({ rules }))
    const saveIn = (tab: Tab, rules: string): EndOfSave => {
      const { answer, end } = holdSave()
      typeIn(tab, rules)
      act(() => {
        result.current[tab].send(withRules(rules), answer)
      })
      return end
    }

    return { tabs: () => result.current, loadIn, changeIn, typeIn, saveIn }
  }

  it('is not overtaken in a tab that has an older copy, now or later', () => {
    const { tabs, loadIn, typeIn } = openTabs()
    loadIn('here', withRules(OTHERS))

    typeIn('here', OWN)
    expect(tabs().here.values.rules).toBe(OWN)
    expect(tabs().there.values.rules).toBe(OWN)
    loadIn('there', withRules(OTHERS))

    expect(tabs().there.values.rules).toBe(OWN)
    expect(tabs().here.overtaken).toEqual({})
    expect(tabs().there.overtaken).toEqual({})
  })

  it('goes on in a tab with an older copy as what it was before', () => {
    const { tabs, loadIn, typeIn } = openTabs()
    loadIn('here', withRules(OTHERS))
    typeIn('here', OWN)

    typeIn('there', NEWER)
    loadIn('there', withRules(OTHERS))

    expect(tabs().here.values.rules).toBe(NEWER)
    expect(tabs().there.values.rules).toBe(NEWER)
  })

  it('is overtaken only in the tab that has the newer value', () => {
    const { tabs, loadIn, typeIn } = openTabs()
    loadIn('here', withRules(OTHERS))

    typeIn('there', OWN)

    expect(tabs().here.values.rules).toBe(OTHERS)
    expect(tabs().here.overtaken).toEqual({ rules: OWN })
    expect(tabs().there.values.rules).toBe(OWN)
    expect(tabs().there.overtaken).toEqual({})
  })

  it('is overtaken there as well if it is made on a copy that a hook has changed', () => {
    const { tabs, loadIn, changeIn, typeIn } = openTabs()
    loadIn('here', withRules(OTHERS))
    changeIn('there', { name: 'Acme Ltd' })

    typeIn('there', OWN)

    expect(tabs().there.values.rules).toBe(OWN)
    expect(tabs().here.values.rules).toBe(OTHERS)
    expect(tabs().here.overtaken).toEqual({ rules: OWN })
  })

  it('stays overtaken in a tab that has the change when the other one has saved', async () => {
    const { tabs, loadIn, typeIn, saveIn } = openTabs()
    const endHere = saveIn('here', OWN)
    typeIn('here', NEWER)
    loadIn('there', withRules(OTHERS))
    expect(tabs().there.overtaken).toEqual({ rules: NEWER })

    await endHere()

    expect(tabs().there.values.rules).toBe(OTHERS)
    expect(tabs().there.overtaken).toEqual({ rules: NEWER })
  })

  it('counts in that tab once the other one has loaded its save after the change', () => {
    const { tabs, loadIn, typeIn, saveIn } = openTabs()
    saveIn('here', OWN)
    typeIn('here', NEWER)
    loadIn('there', withRules(OTHERS))
    expect(tabs().there.overtaken).toEqual({ rules: NEWER })

    loadIn('here', withRules(OWN))

    expect(tabs().there.values.rules).toBe(NEWER)
    expect(tabs().there.overtaken).toEqual({})
  })

  it('is not overtaken by the tab that has just saved the value it is made on', async () => {
    const { tabs, loadIn, typeIn, saveIn } = openTabs()
    await saveIn('here', OWN)()
    loadIn('here', withRules(OWN))
    typeIn('here', NEWER)
    expect(tabs().there.overtaken).toEqual({})

    loadIn('there', withRules(OWN))

    expect(tabs().there.values.rules).toBe(NEWER)
    expect(tabs().there.overtaken).toEqual({})
  })

  it('is gone in both once one of them has seen what was sent', async () => {
    const { tabs, loadIn, saveIn } = openTabs()
    await saveIn('here', OWN)(LOST)

    loadIn('here', withRules(OWN))

    expect(tabs().here.unsaved).toEqual([])
    expect(tabs().there.values).toEqual(SAVED)
    expect(tabs().there.unsaved).toEqual([])
  })

  it('may still arrive if the server refuses the one of the other tab', async () => {
    const { tabs, loadIn, typeIn, saveIn } = openTabs()
    const endThere = saveIn('there', OWN)
    saveIn('here', NEWER)
    await endThere(REFUSED)
    typeIn('here', OLD)

    loadIn('here', withRules(NEWER))

    expect(tabs().here.values.rules).toBe(OLD)
    expect(tabs().here.overtaken).toEqual({})
  })
})
