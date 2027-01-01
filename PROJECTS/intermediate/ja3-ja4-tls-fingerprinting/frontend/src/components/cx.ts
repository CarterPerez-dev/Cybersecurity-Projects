// ===================
// ©AngelaMos | 2026
// cx.ts
//
// Joins class names, and leaves out what is false, null or undefined
// ===================

export function cx(...parts: Array<string | false | undefined | null>): string {
  return parts.filter(Boolean).join(' ')
}
