# ©AngelaMos | 2026
# terminal.nim
#
# ANSI terminal renderer with box-drawing output
#
# Renders the full credential enumeration report for the terminal
# using Unicode box-drawing characters for bordered sections.
# visualLen computes display width by skipping ANSI escape
# sequences and UTF-8 continuation bytes so padding aligns
# correctly despite embedded color codes. truncateVisual truncates
# strings at a visual-width boundary without splitting escape
# sequences. sevBadge produces colored severity labels using the
# SeverityColors and SeverityLabels maps from config. Three box
# helpers (boxTop, boxBottom, boxMid) draw top, bottom, and
# mid-section borders at a fixed 78-column width, and boxRow closes a
# line of content at the same width.
# renderModuleHeader builds a bordered header with the module name,
# category description, finding count, and duration. renderFinding
# shows a severity badge, truncated description, file path with
# permissions and modification date, and an optional credential
# preview. renderSummary totals findings across all modules and
# displays a severity badge breakdown. renderTerminal assembles
# the full output sequence: banner, target and module metadata,
# per-module sections (with verbose also those without findings, and
# the paths each module scanned), and the summary footer. Every string
# that comes from the scanned home passes printableText on its way in.
# Nothing here writes to stdout, the caller does and can tell whether
# the report got there.
#
# Connects to:
#   types.nim       - Severity, Finding, Report, CollectorResult,
#                      Credential, ReportMetadata
#   config.nim      - BoxVertical, BoxTopLeft, BoxTopRight, BoxBottomLeft,
#                      BoxBottomRight, BoxHorizontal, BoxTeeRight,
#                      BoxTeeLeft, SeverityColors, SeverityLabels,
#                      ColorBold, ColorReset, ColorDim, ColorCyan,
#                      ColorBoldRed, Banner, BannerTagline, AppVersion,
#                      Arrow, CrossMark, ModuleDescriptions
#   output/text.nim - printableText

{.push raises: [].}

import std/[strutils, options]
import ../types
import ../config
import text

const
  BoxWidth = 78
  InnerWidth = BoxWidth - 2

proc visualLen(s: string): int =
  var i = 0
  while i < s.len:
    if s[i] == '\e':
      while i < s.len and s[i] != 'm':
        inc i
      if i < s.len:
        inc i
    elif (s[i].ord and 0xC0) == 0x80:
      inc i
    else:
      inc result
      inc i

proc truncateVisual(s: string, maxLen: int): string =
  var vLen = 0
  var i = 0
  while i < s.len:
    if s[i] == '\e':
      let start = i
      while i < s.len and s[i] != 'm':
        inc i
      if i < s.len:
        inc i
      result.add(s[start ..< i])
    elif (s[i].ord and 0xC0) == 0x80:
      result.add(s[i])
      inc i
    else:
      if vLen >= maxLen - 3:
        result.add("...")
        return
      result.add(s[i])
      inc vLen
      inc i

proc boxRow(content: string): string =
  let padding = BoxWidth - visualLen(content) - 1
  content & " ".repeat(max(padding, 0)) & BoxVertical & "\n"

proc sevBadge(sev: Severity): string =
  SeverityColors[sev] & ColorBold & " " & SeverityLabels[sev] & " " & ColorReset

proc boxTop(): string =
  BoxTopLeft & BoxHorizontal.repeat(InnerWidth) & BoxTopRight & "\n"

proc boxBottom(): string =
  BoxBottomLeft & BoxHorizontal.repeat(InnerWidth) & BoxBottomRight & "\n"

proc boxMid(): string =
  BoxTeeRight & BoxHorizontal.repeat(InnerWidth) & BoxTeeLeft & "\n"

proc renderBanner(report: Report): string =
  ColorBoldRed & Banner & "\n" & ColorReset & "\n  " & ColorDim & BannerTagline & " v" &
    AppVersion & ColorReset & "\n\n" & ColorDim & "  Target: " & ColorReset &
    printableText(report.metadata.target) & "\n" & ColorDim & "  Modules: " & ColorReset &
    report.metadata.modules.join(", ") & "\n\n"

proc renderModuleHeader(res: CollectorResult): string =
  let desc = ModuleDescriptions[res.category]
  let label =
    BoxVertical & " " & ColorBold & ColorCyan & res.name.toUpperAscii() & ColorReset &
    ColorDim & " " & Arrow & " " & desc & ColorReset
  let stats =
    $res.findings.len & " findings" & ColorDim & " (" & $res.durationMs & "ms)" &
    ColorReset
  let gap = BoxWidth - visualLen(label) - visualLen(stats) - 2
  result =
    boxTop() & label & " ".repeat(max(gap, 1)) & stats & " " & BoxVertical & "\n" &
    boxMid()

proc renderTargets(targets: seq[string]): string =
  for target in targets:
    result.add(
      boxRow(
        BoxVertical & "   " & ColorDim & "scanned " & printableText(target) & ColorReset
      )
    )

proc renderFinding(f: Finding): string =
  let descLine =
    BoxVertical & " " & sevBadge(f.severity) & " " &
    truncateVisual(printableText(f.description), InnerWidth - 14)
  result.add(boxRow(descLine))

  var detail =
    BoxVertical & "   " & ColorDim & printableText(f.path) & "  [" & f.permissions & "]"
  if f.modified != "unknown":
    detail &= "  mod:" & f.modified
  detail &= ColorReset
  result.add(boxRow(detail))

  if f.credential.isSome:
    let cred = f.credential.get()
    if cred.preview.len > 0:
      let previewLine =
        BoxVertical & "   " & ColorDim & Arrow & " " & printableText(cred.preview) &
        ColorReset
      result.add(boxRow(previewLine))

proc renderModuleErrors(errors: seq[string]): string =
  for err in errors:
    let errLine =
      BoxVertical & " " & ColorBoldRed & CrossMark & ColorReset & " " & ColorDim &
      printableText(err) & ColorReset
    result.add(boxRow(errLine))

proc renderSummary(report: Report): string =
  var totalFindings = 0
  for sev in Severity:
    totalFindings += report.summary[sev]

  let countLine =
    BoxVertical & " " & ColorBold & $totalFindings & ColorReset & " findings across " &
    ColorBold & $report.results.len & ColorReset & " modules" & ColorDim & " (" &
    $report.metadata.durationMs & "ms)" & ColorReset

  var badgeLine = BoxVertical & " "
  for sev in countdown(svCritical, svInfo):
    let count = report.summary[sev]
    if count > 0:
      badgeLine &= sevBadge(sev) & " " & $count & "  "

  result =
    "\n" & boxTop() & boxRow(BoxVertical & " " & ColorBold & "SUMMARY" & ColorReset) &
    boxMid() & boxRow(countLine) & boxRow(badgeLine) & boxBottom() & "\n"

proc renderTerminal*(report: Report, quiet: bool, verbose: bool): string =
  if not quiet:
    result.add(renderBanner(report))

  for res in report.results:
    if res.findings.len == 0 and res.errors.len == 0 and not verbose:
      continue

    result.add(renderModuleHeader(res))
    if verbose:
      result.add(renderTargets(res.targets))
    for finding in res.findings:
      result.add(renderFinding(finding))
    result.add(renderModuleErrors(res.errors))
    result.add(boxBottom())

  result.add(renderSummary(report))
