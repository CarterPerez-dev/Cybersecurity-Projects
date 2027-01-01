// ===================
// ©AngelaMos | 2026
// report.form.store.ts
//
// Store for reports and comments that somebody is writing
//
// A new report is kept under the ID of its program, and what is changed in a sent
// one under the ID of the report. A comment is kept under the address of its page,
// because a company can open a report on two pages, and only one of them has
// internal notes. They are kept in localStorage, so the text survives a reload and
// a session that ends while somebody writes. Nobody else may see it on the same
// browser, so a logout clears it, and so does a login by another user. Once the
// server has a text, its draft is cleared if it still is what was sent.
//
// The form for a sent report is open as long as the report has an entry in edits, be
// it an empty one. An answer that arrives after it was closed does not open it.
//
// Key exports:
//   useReportFormStore - the drafts, with what changes and clears them
//   ReportDraft - the fields of a report
//   EMPTY_REPORT, EMPTY_COMMENT - what a form starts with if there is no draft
//
// Connects to:
//   submit.tsx - shows and changes the draft for a program
//   reports/[id]/index.tsx - edits a report as long as it has edits here
//   comments.tsx - keeps the comment that has not been posted yet
//   useReports.ts - clears a draft or a comment that the server has
//   edits.ts - useEdits changes the edits, and clears those that the server has
//   changed.fields.ts - tells whether a draft still is what was sent
//   auth.store.ts - clears all of them when the user changes
//   share.between.tabs.ts - keeps them the same in all tabs
// ===================

import { create } from 'zustand'
import { devtools, persist } from 'zustand/middleware'
import { Severity } from '@/api/types'
import { STORAGE_KEYS } from '@/config'
import { isUnchanged } from './changed.fields'
import type { Edits, EditsChange } from './edits'
import { shareBetweenTabs } from './share.between.tabs'

export interface ReportDraft {
  title: string
  description: string
  stepsToReproduce: string
  impact: string
  severity: Severity
}

interface CommentDraft {
  content: string
  isInternal: boolean
}

type Drafts<T> = Partial<Record<string, T>>

interface ReportFormState {
  reports: Drafts<ReportDraft>
  edits: Drafts<Edits<ReportDraft>>
  comments: Drafts<CommentDraft>
  setReport: (programId: string, draft: ReportDraft) => void
  clearReport: (programId: string, sent: ReportDraft | undefined) => void
  setEdits: (reportId: string, edits: Edits<ReportDraft> | undefined) => void
  changeEdits: (reportId: string, change: EditsChange<ReportDraft>) => void
  closeIfSaved: (reportId: string) => void
  setComment: (address: string, draft: CommentDraft) => void
  clearComment: (address: string, sent: CommentDraft | undefined) => void
  clearForms: () => void
}

export const EMPTY_REPORT: ReportDraft = {
  title: '',
  description: '',
  stepsToReproduce: '',
  impact: '',
  severity: Severity.MEDIUM,
}

export const EMPTY_COMMENT: CommentDraft = {
  content: '',
  isInternal: false,
}

const initialState = {
  reports: {},
  edits: {},
  comments: {},
}

const withoutSent = <T extends object>(
  drafts: Drafts<T>,
  id: string,
  sent: T | undefined
): Drafts<T> => {
  const draft = drafts[id]
  const isNewer = draft && sent && !isUnchanged(draft, sent)
  return isNewer ? drafts : { ...drafts, [id]: undefined }
}

export const useReportFormStore = create<ReportFormState>()(
  devtools(
    persist(
      (set) => ({
        ...initialState,

        setReport: (programId, draft) =>
          set(
            ({ reports }) => ({ reports: { ...reports, [programId]: draft } }),
            false,
            'reportForm/setReport'
          ),

        clearReport: (programId, sent) =>
          set(
            ({ reports }) => ({ reports: withoutSent(reports, programId, sent) }),
            false,
            'reportForm/clearReport'
          ),

        setEdits: (reportId, edits) =>
          set(
            (state) => ({ edits: { ...state.edits, [reportId]: edits } }),
            false,
            'reportForm/setEdits'
          ),

        changeEdits: (reportId, change) =>
          set(
            ({ edits }) => {
              const made = edits[reportId]
              return { edits: { ...edits, [reportId]: made && change(made) } }
            },
            false,
            'reportForm/changeEdits'
          ),

        closeIfSaved: (reportId) =>
          set(
            ({ edits }) =>
              isUnchanged(edits[reportId] ?? {}, {})
                ? { edits: { ...edits, [reportId]: undefined } }
                : {},
            false,
            'reportForm/closeIfSaved'
          ),

        setComment: (address, draft) =>
          set(
            ({ comments }) => ({ comments: { ...comments, [address]: draft } }),
            false,
            'reportForm/setComment'
          ),

        clearComment: (address, sent) =>
          set(
            ({ comments }) => ({
              comments: withoutSent(comments, address, sent),
            }),
            false,
            'reportForm/clearComment'
          ),

        clearForms: () => set(initialState, false, 'reportForm/clearForms'),
      }),
      {
        name: STORAGE_KEYS.REPORT_FORM,
      }
    ),
    { name: 'ReportFormStore' }
  )
)

shareBetweenTabs(useReportFormStore)
