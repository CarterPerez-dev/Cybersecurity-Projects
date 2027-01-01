// ===================
// © AngelaMos | 2026
// comments.tsx
//
// Comments on a report, with the form for a new one
//
// The API sends the newest comments first. Each page is turned around, so that
// the latest one is next to the form. The text in the form is a draft in the
// store. It is still there after a reload or a login, and also if the API refuses
// the comment, for which useAddComment shows the reason. If the answer is lost, the
// comment can be in the list already, and the form says so. canWriteNotes only
// offers the checkbox for internal notes, the server decides who may write and
// read them. A company can open a report on both pages. Each has a draft of its
// own, so neither the tick nor the text of a note gets to the page without the
// checkbox, where the researcher would read it.
//
// Key components:
//   Comments - the list with its pages and the form, for one report
//
// Connects to:
//   useReports.ts - useComments loads a page, useAddComment sends a comment
//   report.form.store.ts - keeps the draft until it is posted, or until a logout
//   config.ts - ROUTES, the address of the page is the name of its draft
//   errors.ts, notice.tsx - whether a comment can be posted already, and what then
//   pagination.tsx, load-error.tsx - Newer and Older, and a list that is missing
//   reports/[id]/index.tsx, company/reports/[id].tsx - show it below a report
// ===================

import { useState } from 'react'
import { useAddComment, useComments } from '@/api/hooks'
import { type Comment, getCommentAuthor, type Report } from '@/api/types'
import { PAGINATION, REPORT_CONSTRAINTS, ROUTES } from '@/config'
import { mayBeStored } from '@/core/api'
import { EMPTY_COMMENT, useReportFormStore, useUser } from '@/core/lib'
import styles from './comments.module.scss'
import { LoadError } from './load-error'
import { Notice } from './notice'
import { Pagination } from './pagination'

function formatDate(dateString: string): string {
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  }).format(new Date(dateString))
}

function CommentItem({
  comment,
  author,
}: {
  comment: Comment
  author: string
}): React.ReactElement {
  return (
    <div
      className={styles.comment}
      data-internal={comment.is_internal ? 'true' : undefined}
    >
      <div className={styles.header}>
        <span className={styles.author}>{author}</span>
        <span className={styles.date}>{formatDate(comment.created_at)}</span>
        {comment.is_internal && <span className={styles.badge}>Internal</span>}
      </div>
      <div className={styles.content}>{comment.content}</div>
    </div>
  )
}

interface CommentFormProps {
  reportId: string
  canWriteNotes: boolean
  onPosted: () => void
}

function CommentForm({
  reportId,
  canWriteNotes,
  onPosted,
}: CommentFormProps): React.ReactElement {
  const addComment = useAddComment()
  const { comments, setComment } = useReportFormStore()
  const address = canWriteNotes
    ? ROUTES.COMPANY.REPORT(reportId)
    : ROUTES.REPORTS.DETAIL(reportId)
  const draft = comments[address] ?? EMPTY_COMMENT

  const handleSubmit = (e: React.FormEvent): void => {
    e.preventDefault()
    if (!draft.content.trim()) return

    addComment.mutate(
      {
        reportId,
        address,
        data: { content: draft.content, is_internal: draft.isInternal },
      },
      { onSuccess: onPosted }
    )
  }

  return (
    <form onSubmit={handleSubmit} className={styles.form}>
      <textarea
        value={draft.content}
        onChange={(e) =>
          setComment(address, { ...draft, content: e.target.value })
        }
        className={styles.input}
        placeholder="Add a comment..."
        rows={3}
        maxLength={REPORT_CONSTRAINTS.COMMENT_MAX_LENGTH}
      />
      {mayBeStored(addComment.error) && (
        <Notice>
          Your comment may have been posted anyway. Look at the comments above
          before you post it again.
        </Notice>
      )}
      <div className={styles.actions}>
        {canWriteNotes && (
          <label className={styles.internalCheck}>
            <input
              type="checkbox"
              checked={draft.isInternal}
              onChange={(e) =>
                setComment(address, { ...draft, isInternal: e.target.checked })
              }
            />
            Internal note (hidden from researcher)
          </label>
        )}
        <button
          type="submit"
          className={styles.button}
          disabled={addComment.isPending || !draft.content.trim()}
        >
          {addComment.isPending ? 'Posting...' : 'Post Comment'}
        </button>
      </div>
    </form>
  )
}

interface CommentsProps {
  report: Report
  canWriteNotes?: boolean
}

export function Comments({
  report,
  canWriteNotes = false,
}: CommentsProps): React.ReactElement {
  const user = useUser()
  const [page, setPage] = useState<number>(PAGINATION.DEFAULT_PAGE)
  const { data, error, refetch } = useComments(report.id, page)

  const comments = [...(data?.items ?? [])].reverse()

  return (
    <>
      <h2 className={styles.title}>Comments{data && ` (${data.total})`}</h2>
      <div className={styles.list}>
        {!data &&
          (error ? (
            <LoadError subject="comments" error={error} onRetry={refetch} />
          ) : (
            <p className={styles.empty}>Loading comments...</p>
          ))}
        {data?.total === 0 && <p className={styles.empty}>No comments yet</p>}
        {comments.map((comment) => (
          <CommentItem
            key={comment.id}
            comment={comment}
            author={getCommentAuthor(comment, report, user?.id)}
          />
        ))}
      </div>
      {data && (
        <Pagination
          page={page}
          total={data.total}
          size={data.size}
          previous="Newer"
          next="Older"
          onChange={setPage}
        />
      )}
      <CommentForm
        reportId={report.id}
        canWriteNotes={canWriteNotes}
        onPosted={() => setPage(PAGINATION.DEFAULT_PAGE)}
      />
    </>
  )
}
