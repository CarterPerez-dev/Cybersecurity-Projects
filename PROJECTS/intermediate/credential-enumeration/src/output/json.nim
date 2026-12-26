# ©AngelaMos | 2026
# json.nim
#
# JSON report serializer
#
# Converts the Report object tree into a structured JSON document
# using std/json's JsonNode builders. credentialToJson serializes a
# Credential with source, type, preview, and a metadata key-value
# map. findingToJson serializes a Finding with path, category,
# severity, description, permissions, modified timestamp, file
# size, and an optional nested credential object.
# collectorResultToJson wraps a module's findings array alongside
# its name, category, duration, and error list.  reportToJson
# assembles the top-level structure: metadata block (timestamp,
# target directory, version, duration, module list), a modules
# array of collector results, and a summary object mapping each
# Severity level to its finding count. Every string that comes from the
# scanned home passes validText, so the document is always valid UTF-8,
# and the document passes printableJson, so it is safe on a terminal.
# renderJson pretty-prints the JSON tree. saveJson writes it to a file
# that only its owner can read, because the report lists where the
# credentials are, and returns the system's reason when the file could
# not be written completely, or an empty string.
# All builder procs use {.cast(raises: []).} to suppress exception
# tracking within the JSON construction blocks.
#
# Connects to:
#   types.nim       - Credential, Finding, CollectorResult, Report,
#                      Severity, ReportMetadata
#   config.nim      - OwnerOnlyFilePerms
#   output/text.nim - validText, printableJson, writeText

{.push raises: [].}

import std/[json, options, posix, tables]
import ../types
import ../config
import text

proc credentialToJson(cred: Credential): JsonNode =
  result = newJObject()
  {.cast(raises: []).}:
    result["source"] = newJString(validText(cred.source))
    result["type"] = newJString(cred.credType)
    result["preview"] = newJString(validText(cred.preview))
    let meta = newJObject()
    for key, val in cred.metadata:
      meta[key] = newJString(validText(val))
    result["metadata"] = meta

proc findingToJson(f: Finding): JsonNode =
  result = newJObject()
  {.cast(raises: []).}:
    result["path"] = newJString(validText(f.path))
    result["category"] = newJString($f.category)
    result["severity"] = newJString($f.severity)
    result["description"] = newJString(validText(f.description))
    result["permissions"] = newJString(f.permissions)
    result["modified"] = newJString(f.modified)
    result["size"] = newJInt(f.size)
    if f.credential.isSome:
      result["credential"] = credentialToJson(f.credential.get())

proc collectorResultToJson(res: CollectorResult): JsonNode =
  result = newJObject()
  {.cast(raises: []).}:
    result["name"] = newJString(res.name)
    result["category"] = newJString($res.category)
    let findings = newJArray()
    for f in res.findings:
      findings.add(findingToJson(f))
    result["findings"] = findings
    result["duration_ms"] = newJInt(res.durationMs)
    let errors = newJArray()
    for e in res.errors:
      errors.add(newJString(validText(e)))
    result["errors"] = errors

proc reportToJson*(report: Report): JsonNode =
  result = newJObject()
  {.cast(raises: []).}:
    let metadata = newJObject()
    metadata["timestamp"] = newJString(report.metadata.timestamp)
    metadata["target"] = newJString(validText(report.metadata.target))
    metadata["version"] = newJString(report.metadata.version)
    metadata["duration_ms"] = newJInt(report.metadata.durationMs)
    let modules = newJArray()
    for m in report.metadata.modules:
      modules.add(newJString(m))
    metadata["modules"] = modules
    result["metadata"] = metadata

    let results = newJArray()
    for res in report.results:
      results.add(collectorResultToJson(res))
    result["modules"] = results

    let summary = newJObject()
    for sev in Severity:
      summary[$sev] = newJInt(report.summary[sev])
    result["summary"] = summary

proc renderJson*(report: Report): string =
  printableJson(reportToJson(report).pretty(2)) & "\n"

proc saveJson*(report: Report, path: string): string =
  const ownerOnly = Mode(OwnerOnlyFilePerms)
  let fd = posix.open(path.cstring, O_WRONLY or O_CREAT, ownerOnly)
  if fd < 0:
    return $strerror(errno)

  var statBuf: Stat
  let isFile = fstat(fd, statBuf) == 0 and S_ISREG(statBuf.st_mode)
  if isFile and (fchmod(fd, ownerOnly) != 0 or ftruncate(fd, 0) != 0):
    result = $strerror(errno)
  else:
    result = writeText(fd, renderJson(report))

  if posix.close(fd) != 0 and result.len == 0:
    result = $strerror(errno)
