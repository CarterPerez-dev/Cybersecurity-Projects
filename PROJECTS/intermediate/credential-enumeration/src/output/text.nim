# ©AngelaMos | 2026
# text.nim
#
# Text on its way out of the program
#
# File names, configuration values and history lines may hold any byte,
# and the owner of the scanned home chooses them. characters takes a
# text apart. A character counts as valid when decoding and encoding it
# gives the same bytes back, which rules out overlong forms. Surrogates
# and codes past the last one would pass that test, so they are ruled
# out by their number. A byte that belongs to no valid character stands
# for itself. validText spells out those bytes as \xNN and leaves the
# rest alone, so a report about such a file is still a valid document
# and the name stays recognizable.
#
# A terminal acts on control characters. An escape sequence in a file
# name can clear the screen above it, a line break can forge a finding
# and a bidirectional override can turn a name around. printableText
# spells those out as \xNN as well. printableJson writes them as \uNNNN
# in a finished JSON document, where the standard library escapes only
# the first 32, so the document prints safely and means the same.
#
# writeText writes a finished text completely and returns the system's
# reason when it could not, or an empty string. stdio would keep a short
# text in its buffer and lose the error of a full disk when it closes.
#
# Connects to:
#   collectors/base.nim - characters, to cut a preview between two of them
#   output/json.nim     - validText for every scanned string, printableJson
#                          for the document, writeText for the report file
#   output/terminal.nim - printableText for every scanned string
#   harvester.nim       - writeText for stdout, printableText for the dry
#                          run and error messages

{.push raises: [].}

import std/[posix, strutils, unicode]

const
  C0Controls = 0x00 .. 0x1F
  DeleteAndC1Controls = 0x7F .. 0x9F
  BidiEmbeddings = 0x202A .. 0x202E
  BidiIsolates = 0x2066 .. 0x2069
  Surrogates = 0xD800 .. 0xDFFF
  LastCodePoint = 0x10FFFF

proc isControl(rune: Rune): bool =
  let code = rune.int
  code in C0Controls or code in DeleteAndC1Controls or code in BidiEmbeddings or
    code in BidiIsolates

proc spellOut(bytes: string): string =
  for c in bytes:
    result.add("\\x" & toHex(c.ord, 2))

iterator characters*(text: string): tuple[bytes: string, isValid: bool] =
  var i = 0
  while i < text.len:
    let rune = text.runeAt(i)
    let encoded = $rune
    let isValid =
      rune.int <= LastCodePoint and rune.int notin Surrogates and
      text.continuesWith(encoded, i)
    let length = if isValid: encoded.len else: 1
    yield (text[i ..< i + length], isValid)
    i += length

proc validText*(text: string): string =
  for bytes, isValid in text.characters:
    if isValid:
      result.add(bytes)
    else:
      result.add(spellOut(bytes))

proc printableText*(text: string): string =
  for rune in validText(text).runes:
    if isControl(rune):
      result.add(spellOut($rune))
    else:
      result.add(rune)

proc printableJson*(document: string): string =
  for rune in document.runes:
    if isControl(rune) and rune.int != '\n'.ord:
      result.add("\\u" & toHex(rune.int, 4))
    else:
      result.add(rune)

proc writeText*(fd: cint, text: string): string =
  var written = 0
  while written < text.len:
    let count = posix.write(fd, addr text[written], text.len - written)
    if count <= 0:
      return $strerror(errno)
    written += count
