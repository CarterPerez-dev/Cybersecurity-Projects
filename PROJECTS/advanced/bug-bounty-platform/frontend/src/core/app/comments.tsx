// ===================
// © AngelaMos | 2026
// comments.tsx
//
// Comments on a report, with the form for a new one
//
// The API sends the newest comments first. Each page is turned around, so that
// the latest one is next to the form. If the API refuses a comment,
// useAddComment shows the reason and the text stays in the form, so the catch
// block has nothing to do. canWriteNotes only offers the checkbox for internal
// notes, the server decides who may write and read them.
//
// Key components:
//   Comments - the list with its pages and the form, for one report
//
// Connects to:
//   useReports.ts - useComments loads a page, useAddComment sends a comment
//   pagination.tsx - the buttons Newer and Older
//   reports/[id]/index.tsx, company/reports/[id].tsx - show it below a report
// ===================

import { useState } from 'react'
import { useAddComment, useComments } from '@/api/hooks'
import { type Comment, getCommentAuthor, type Report } from '@/api/types'
import { PAGINATION, REPORT_CONSTRAINTS } from '@/config'
import { useUser } from '@/core/lib'
import styles from './comments.module.scss'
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
  const [content, setContent] = useState('')
  const [isInternal, setIsInternal] = useState(false)
  const addComment = useAddComment()

  const handleSubmit = async (e: React.FormEvent): Promise<void> => {
    e.preventDefault()
    if (!content.trim()) return

    try {
      await addComment.mutateAsync({
        reportId,
        data: { content, is_internal: isInternal },
      })
      setContent('')
      setIsInternal(false)
      onPosted()
    } catch {}
  }

  return (
    <form onSubmit={handleSubmit} className={styles.form}>
      <textarea
        value={content}
        onChange={(e) => setContent(e.target.value)}
        className={styles.input}
        placeholder="Add a comment..."
        rows={3}
        maxLength={REPORT_CONSTRAINTS.COMMENT_MAX_LENGTH}
      />
      <div className={styles.actions}>
        {canWriteNotes && (
          <label className={styles.internalCheck}>
            <input
              type="checkbox"
              checked={isInternal}
              onChange={(e) => setIsInternal(e.target.checked)}
            />
            Internal note (hidden from researcher)
          </label>
        )}
        <button
          type="submit"
          className={styles.button}
          disabled={addComment.isPending || !content.trim()}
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
  const { data, error } = useComments(report.id, page)

  const comments = [...(data?.items ?? [])].reverse()

  return (
    <>
      <h2 className={styles.title}>Comments{data && ` (${data.total})`}</h2>
      <div className={styles.list}>
        {!data && (
          <p className={styles.empty}>
            {error ? 'Failed to load comments' : 'Loading comments...'}
          </p>
        )}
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
