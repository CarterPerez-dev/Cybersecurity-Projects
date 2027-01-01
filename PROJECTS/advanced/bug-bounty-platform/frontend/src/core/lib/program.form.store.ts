// ===================
// ©AngelaMos | 2026
// program.form.store.ts
//
// Store for programs and assets that somebody is writing
//
// There is one draft of a new program. The changed texts of a program and the form
// for a new asset are kept under the ID of the program. All of it is kept in
// localStorage, so a text survives a reload and a session that ends while somebody
// writes. Nobody else may see it on the same browser, so a logout clears it, and
// so does a login by another user. Once the server has a text, it is cleared as far
// as it still is what was sent.
//
// The status, the visibility and the response time of a program that exists are
// not here, because its page should start with what is in force.
//
// Key exports:
//   useProgramFormStore - the draft, the edits and the assets, with their changes
//   ProgramTexts - the texts of a program
//   AssetDraft, EMPTY_ASSET - the form for a new asset, and what it starts with
//
// Connects to:
//   new.tsx, edit.tsx - show and change them
//   usePrograms.ts - clears the draft or an asset that the server has
//   edits.ts - useEdits changes the edits, and clears those that the server has
//   changed.fields.ts - tells whether a draft still is what was sent
//   auth.store.ts - clears everything when the user changes
//   share.between.tabs.ts - keeps it the same in all tabs
// ===================

import { create } from 'zustand'
import { devtools, persist } from 'zustand/middleware'
import { AssetType, ProgramVisibility } from '@/api/types'
import { PROGRAM_CONSTRAINTS, STORAGE_KEYS } from '@/config'
import { isUnchanged } from './changed.fields'
import type { Edits, EditsChange } from './edits'
import { shareBetweenTabs } from './share.between.tabs'

export interface ProgramTexts {
  name: string
  description: string
  rules: string
}

interface ProgramDraft extends ProgramTexts {
  slug: string
  responseSlaHours: string
  visibility: ProgramVisibility
}

export interface AssetDraft {
  isOpen: boolean
  type: AssetType
  identifier: string
  isInScope: boolean
  description: string
}

type ById<T> = Partial<Record<string, T>>

interface ProgramFormState extends ProgramDraft {
  edits: ById<Edits<ProgramTexts>>
  assets: ById<AssetDraft>
  setName: (name: string) => void
  setSlug: (slug: string) => void
  setDescription: (description: string) => void
  setRules: (rules: string) => void
  setResponseSlaHours: (hours: string) => void
  setVisibility: (visibility: ProgramVisibility) => void
  clearForm: (sent: ProgramDraft) => void
  changeEdits: (id: string, change: EditsChange<ProgramTexts>) => void
  setAsset: (id: string, asset: AssetDraft) => void
  clearAsset: (id: string, sent: AssetDraft | undefined) => void
  forgetProgram: (id: string) => void
  clearForms: () => void
}

const EMPTY_PROGRAM: ProgramDraft = {
  name: '',
  slug: '',
  description: '',
  rules: '',
  responseSlaHours: String(PROGRAM_CONSTRAINTS.SLA_HOURS_DEFAULT),
  visibility: ProgramVisibility.PUBLIC,
}

export const EMPTY_ASSET: AssetDraft = {
  isOpen: false,
  type: AssetType.DOMAIN,
  identifier: '',
  isInScope: true,
  description: '',
}

const initialState = {
  ...EMPTY_PROGRAM,
  edits: {},
  assets: {},
}

const getDraft = ({
  name,
  slug,
  description,
  rules,
  responseSlaHours,
  visibility,
}: ProgramDraft): ProgramDraft => ({
  name,
  slug,
  description,
  rules,
  responseSlaHours,
  visibility,
})

const hasSameText = (
  one: AssetDraft | undefined,
  other: AssetDraft | undefined
): boolean =>
  one?.identifier === other?.identifier && one?.description === other?.description

export const useProgramFormStore = create<ProgramFormState>()(
  devtools(
    persist(
      (set) => ({
        ...initialState,

        setName: (name) => set({ name }, false, 'programForm/setName'),

        setSlug: (slug) => set({ slug }, false, 'programForm/setSlug'),

        setDescription: (description) =>
          set({ description }, false, 'programForm/setDescription'),

        setRules: (rules) => set({ rules }, false, 'programForm/setRules'),

        setResponseSlaHours: (hours) =>
          set(
            { responseSlaHours: hours },
            false,
            'programForm/setResponseSlaHours'
          ),

        setVisibility: (visibility) =>
          set({ visibility }, false, 'programForm/setVisibility'),

        clearForm: (sent) =>
          set(
            (state) => (isUnchanged(getDraft(state), sent) ? EMPTY_PROGRAM : {}),
            false,
            'programForm/clearForm'
          ),

        changeEdits: (id, change) =>
          set(
            ({ edits }) => ({
              edits: { ...edits, [id]: change(edits[id] ?? {}) },
            }),
            false,
            'programForm/changeEdits'
          ),

        setAsset: (id, asset) =>
          set(
            ({ assets }) => ({ assets: { ...assets, [id]: asset } }),
            false,
            'programForm/setAsset'
          ),

        clearAsset: (id, sent) =>
          set(
            ({ assets }) =>
              hasSameText(assets[id], sent)
                ? { assets: { ...assets, [id]: undefined } }
                : {},
            false,
            'programForm/clearAsset'
          ),

        forgetProgram: (id) =>
          set(
            ({ edits, assets }) => ({
              edits: { ...edits, [id]: undefined },
              assets: { ...assets, [id]: undefined },
            }),
            false,
            'programForm/forgetProgram'
          ),

        clearForms: () => set(initialState, false, 'programForm/clearForms'),
      }),
      {
        name: STORAGE_KEYS.PROGRAM_FORM,
      }
    ),
    { name: 'ProgramFormStore' }
  )
)

shareBetweenTabs(useProgramFormStore)
