<!-- ©AngelaMos | 2026 -->
<!-- 03-IMPLEMENTATION.md -->

# crypha: Implementation

This chapter walks the code. It starts with the envelope every carrier shares, moves through the four simpler carriers to build intuition, and then spends most of its length on the showpiece: the QR carrier, which reimplements QR module geometry and Reed-Solomon decoding from ISO/IEC 18004 because no Go library exposes what the covert channel needs. Function names are given so you can find each piece; there are no line-number references, since those rot the moment the file changes.

## The envelope: `payload.Pack` and `payload.Unpack`

Everything hidden by any carrier is first built by `Pack` in `internal/payload/envelope.go`. `Pack` takes the raw payload and an `Options` struct and returns the framed envelope bytes. The body of the function is the order of operations from the concepts chapter, made literal:

```go
if opts.Compress {
    body, _ = compress(body)          // flate, sets flagCompressed
    flags |= flagCompressed
}
header.Write(magic[:])
header.WriteByte(currentVersion)
if len(opts.Passphrase) > 0 {
    flags |= flagEncrypted
    header.WriteByte(flags)
    // salt, params, cipher id, nonce all written into the header ...
    body = aead.Seal(nil, nonce, body, header.Bytes())   // header IS the AAD
} else {
    header.WriteByte(flags)
}
```

A nil passphrase means plaintext. An empty one that is not nil means that somebody asked for encryption and the key got lost on the way, so `Pack` returns `ErrEmptyPassphrase` instead of an envelope.

The single most important line is `aead.Seal(nil, nonce, body, header.Bytes())`. The fourth argument is the associated data. By passing the entire header, magic, version, flags, cipher id, Argon2id parameters, salt, and nonce, `Pack` binds all of that metadata to the ciphertext's authentication tag. Nothing in the header is secret, but nothing in the header can be changed without invalidating the tag.

`parse` reads the layout back and, crucially, records the exact header slice it consumed as `p.aad`. `Unpack` then calls `aead.Open(nil, p.nonce, body, p.aad)` with that same slice. If an attacker switched the cipher, edited the KDF parameters, or flipped the compressed flag, the `aad` no longer matches what was sealed and `Open` returns an error. crypha maps that to `ErrDecrypt`, "decryption failed (wrong passphrase or tampered data)," and exits non-zero. It never returns partially-decrypted garbage.

The encrypted flag is the exception. In an envelope that does not set it, there is nothing to open and no tag to check, so `Unpack` cannot tell a harmless plaintext file from one that replaced an encrypted original. The `reveal` command closes that gap in `reportUnusedKey`: with `-k` an unencrypted payload is an error.

The Argon2id parameters travel in the envelope precisely so `reveal` needs no flags. `parse` reads `params` into a `kdfParams` struct, `Unpack` calls `deriveKey(passphrase, p.salt, p.params)`, and the exact same key falls out. `parse` also validates the parameters before use (`p.params.valid()`), for two reasons. `argon2.IDKey` panics rather than errors on a zero time cost or an impossible memory-to-threads ratio, and a hostile envelope must not be able to trigger that panic. And the time cost is a `uint32` that comes straight from the file: four billion passes would keep `reveal` busy for more than a year. `valid` refuses anything above 16 passes or 2 GiB, which covers both profiles that `Pack` writes.

Decompression needs the same suspicion. DEFLATE shrinks a run of zeros about a thousandfold, so a 600 KB file can unpack to 600 MB, and an unencrypted envelope needs no passphrase to do that. `decompress` reads through an `io.LimitReader` that stops one byte past 256 MiB, and returns `ErrOverCompressLimit` if it gets that far. `compress` refuses the same size up front, so `Pack` never builds an envelope that `Unpack` would reject.

## The image carrier: one pixel layout

`internal/carrier/image/image.go` is short, and its one real decision is the pixel layout. Go decodes covers to different types: a gray PNG to `*image.Gray`, an opaque PNG or a 24-bit BMP to `*image.RGBA`, and an image with an alpha channel to `*image.NRGBA`. `toNRGBA` turns all of them into `*image.NRGBA` first, so that one loop can hide bits in every cover:

```go
func toNRGBA(src stdimage.Image) *stdimage.NRGBA {
    if n, ok := src.(*stdimage.NRGBA); ok && n.Rect.Min == (stdimage.Point{}) {
        return n
    }
    b := src.Bounds()
    dst := stdimage.NewNRGBA(stdimage.Rect(0, 0, b.Dx(), b.Dy()))
    draw.Draw(dst, dst.Bounds(), src, b.Min, draw.Src)
    return dst
}
```

`*image.RGBA` has four bytes per pixel as well and looks like the natural choice, but it is a trap. It stores color **premultiplied**, which means already multiplied by alpha, and a PNG file does not. For a half-transparent pixel `png.Encode` has to divide by alpha, and a reader that uses the same layout multiplies again. The rounding on the way changes a third to a half of the low bits, and the payload is gone. Opaque pixels are copied unchanged, so a test with an ordinary photo would pass, and only a cover with transparency would lose its payload. `*image.NRGBA` is not premultiplied, so `png.Encode` copies its bytes in both cases.

`TestOnlyTheLowColorBitsChangeInAnyPixelLayout` hides a full payload in a cover of each kind. To see the trap, let `Hide` encode the same pixels as an `*image.RGBA`: the test then fails for the translucent PNG and still passes for the opaque ones.

The conversion is lossless for every cover that crypha accepts, so it costs nothing but a copy. `Hide` then walks payload bits into the low bit of each channel with `pixOffset`, which is where the alpha channel gets protected:

```go
func pixOffset(slot int) int {
    return bytesPerPixel*(slot/channelsPerPixel) + (slot % channelsPerPixel)
}
```

The NRGBA pixel buffer is laid out `[R G B A R G B A ...]`, four bytes per pixel. By mapping slot `n` to pixel `n/3` and channel `n%3`, `pixOffset` visits only R, G, and B and steps over every A. The alpha byte is never written, because a pixel at alpha 254 instead of 255 shows as a faint fringe on a composited background and is a direct steganalysis tell.

Before any of this, `inspect` decides whether crypha can use the image at all. It reads only the header, with `image.DecodeConfig`, and checks two things:

- **The color model.** `rejectLossy` refuses covers that cannot round-trip: palettes (editing a palette index jumps to a whole different color) and the 16-bit models (eight bytes per pixel, a different layout). crypha would rather refuse a cover than silently mangle it, which is why the DEMO forces `-depth 8 PNG24:` for its synthetic gradient.
- **The number of pixels.** The dimensions in a header are only a claim. A 54-byte BMP can say that it is ten million pixels wide and just as high, and the decoder would ask for 400 TB before it reads the first pixel. Anything above `maxPixels` is refused.

`Capacity` needs nothing but the header, so it calls `inspect` and is done. `Hide` and `Reveal` go through `decode`, which calls `inspect` first: an `io.TeeReader` keeps a copy of the bytes that were read, and an `io.MultiReader` plays them back in front of the rest for the real decoder. All three share one answer, so `capacity` never reports room in a kind of image that `hide` turns down.

A `frame` helper prefixes the payload with a big-endian `uint32` length so `Reveal` reads the length first, then exactly that many payload bytes, and stops. The result always goes through `png.Encode`, also when the cover was a BMP.

## The zero-width text carrier: finding the right frame

`internal/carrier/text/text.go` maps bits to the two invisible runes and back. `Hide` builds a frame of `[magic][length][payload]`, walks it bit by bit with the shared `bitio.NewReader`, appends `zeroRune` (U+200B) for a 0 and `oneRune` (U+2060) for a 1, and writes the visible cover followed by the invisible run. Reading is the mirror: `extractBits` ranges over the runes and collects a 0 or 1 for each of the two carrier characters, ignoring everything else.

The interesting part is `findFrame`, because more than one thing in the text can look like a frame. A stego text can be used as a cover again, so an older payload may stand in front of the new one, whole or cut in half. The payload can contain the magic itself. And the text may have been pasted next to other text that has zero-width characters of its own. `findFrame` therefore looks at every place where the magic occurs. `payloadRange` reads the length behind it, and refuses a length of zero or one that runs past the last bit. Of the frames that are left, the one that ends last wins, and of two that end at the same place the one that starts first:

```go
from, to, ok := payloadRange(bits, at+len(textMagicBits))
if ok && to > end {
    start, end = from, to
}
```

Both halves of that rule have a job. `Hide` always appends, so the newest frame is the one that ends last, and stray characters behind it do not move its end. A frame inside a payload ends before that payload does, or together with it, so the outer frame wins. `TestOtherFramesDoNotShadowTheNewestPayload` has a case for each of these texts.

## The audio carrier: reading and writing WAV

`internal/carrier/audio` reads 16-bit PCM samples, sets the low bit of each sample the same way the image carrier sets a channel LSB, and writes the samples out as a WAV. Both directions are in `wav.go`, without a library. The usual one, `go-audio/wav`, believes the header of the file: it allocates whatever length a chunk claims, and its encoder reserves a minute of sound at the claimed sample rate. A file of a few dozen bytes can ask for gigabytes that way.

A WAV file is a list of chunks, each with a four-byte name and a four-byte length, and crypha needs two of them: `fmt ` describes the samples and `data` holds them. `wavChunk` walks the list without trusting the lengths. A chunk ends where it says it does or where the file ends, whichever comes first, so a header cannot claim more samples than the file holds. This also makes a recording readable that was written into a pipe, where the program could not know the length yet and wrote 0xFFFFFFFF. `readWAVHeader` handles the one trap in the format code. Files above 48 kHz or with more than two channels usually say 0xFFFE, "extensible", instead of 1 for PCM, and name the real format in a GUID at the end of the chunk. crypha compares that GUID with the one for PCM. Samples are then taken in whole frames, one sample for every channel. An incomplete frame at the end is not valid audio, so other programs drop it, and payload bits in it would go with it.

`encodeWAV` is the way back. The lengths stand in front of the samples, so an encoder that gets its samples piece by piece has to seek back at the end and fill them in. crypha has all samples in memory. It knows the lengths before it starts and writes the file from front to back, to any `io.Writer`. `TestWAVFilesMatchThoseOfGoAudio` compares the result byte for byte with a file that `go-audio/wav` wrote.

A FLAC cover is decoded to the same PCM samples with `mewkiz/flac` and then re-emitted as WAV. The sample count in its header is a claim like any other, so `decodeFLAC` uses it only to size the first allocation, and never for more samples than the file has bytes. That is not enough on its own, because the frames are compressed: a frame that repeats one value for 65,535 samples takes a few dozen bytes, and 35 KB of such frames unpack to a gigabyte. `decodeFLAC` therefore counts what it has unpacked and stops with `ErrTooManySamples` above `maxSamples`. Native FLAC output is deferred because the only Go FLAC encoder emits frames that strict parsers reject.

## The PDF carrier: leaning on a library, carefully

Attachments and metadata need a real PDF parser, so `internal/carrier/pdf/pdf.go` leaves both to `pdfcpu`. A parser that reads files from strangers will sooner or later meet one that it cannot handle, and three habits keep that from becoming the user's problem.

- **A crash is an error.** A PDF that points to a missing object is legal, and some of them still make the library panic. Every call into it goes through `guard`, which recovers from a panic and returns it as an error. `reveal` then moves on to the next technique, and `capacity` prints the reason in one row and still reports the other carriers.
- **A number in the file is a claim.** The library's work grows with the highest object number, not with the number of objects, so a file of 300 bytes can keep it busy until the memory runs out. `openPDF` refuses numbers above the limit that the library has for well-formed files.
- **A payload counts as hidden when it has been read back.** Some damaged covers can be read and rewritten, but the result can no longer be opened. The library also reads only so much of an attachment or of the Info dictionary. `Hide` knows those limits as `maxAttachment` and `maxMetadata`, and refuses a larger payload at once. Then it runs `reveal` on every PDF it has built and compares the result with the payload. Only if both are equal does it hand the file over.

`revealAttachment` lists the attachments first and extracts the newest crypha payload alone. If it unpacked all of them, an attachment of somebody else's that is damaged would make the payload unreadable, and a very large one would cost memory for nothing.

The append technique needs the parser only to find a payload that an earlier run left in the document. If the cover cannot be read, there is nothing to find with `reveal` either, so the cover stays as it is, byte for byte, and the payload goes behind it.

## The showpiece: QR Reed-Solomon error injection

Now the main event. The QR carrier hides a payload as deliberate, correctable errors in a QR code's data codewords, so an ordinary phone scanner reads the visible cover and silently repairs the injected errors away, while crypha reads them back as the secret. This is the highest-effort carrier in the project, because the Go ecosystem gives you almost nothing to work with.

### The problem: `skip2` only hands you a finished bitmap

`github.com/skip2/go-qrcode` can generate a QR code and, via `NewWithForcedVersion`, pin its version and error-correction level. But its public surface exposes only `Bitmap() [][]bool`: the final, masked, fully-assembled matrix with function patterns baked in. The codewords, the block structure, and the chosen data mask are all unexported. To inject errors into specific data codewords and later read them back, crypha has to take that finished bitmap apart and reconstruct everything the library hid, from the spec. That reconstruction lives across `qr.go`, `matrix.go`, `blocks.go`, `gf.go`, and `rs.go`. crypha fixes the error-correction level at H and supports versions 1 through 10.

Here is the whole `Hide` pipeline, then each stage.

```go
coverText, _ := readCover(cover)                                    //    no more than could ever fit
code, version, _ := selectVersion(coverText, len(payload))          // 1. clean QR
clean, _ := matrixFromBitmap(code.Bitmap(), version)                // 2. bitmap -> matrix
maskID, level, ok := parseFormat(clean)                             // 3. read format info
isFunc := functionModules(version)                                  // 4. function map
order := placementOrder(version, isFunc)                            // 5. zigzag order
serial := readSerial(clean, order, maskID, spec.totalCodewords())   //    unmask + read codewords
dataBlocks, ecBlocks, _ := spec.deinterleave(serial)               // 6. split into blocks
framed := frame(payload)
injectFramed(dataBlocks, spec, framed)                              // 7. inject errors
stego := clean.clone()
writeSerial(stego, order, maskID, spec.interleave(dataBlocks, ecBlocks))  // 8. re-lay + write
renderPNG(stego, out)                                              //    encode PNG
```

### Stage 1: a clean cover matrix

`readCover` reads at most 293 bytes. The densest QR encoding packs three digits into ten bits, so the data codewords of a version 10-H symbol cannot hold more than 292 characters, and a longer text does not fit no matter how it continues. Without that limit, `capacity` on a 60 MB recording would have `skip2` encode the whole file ten times to learn the same thing.

`selectVersion` asks `skip2` for the smallest supported version (1 to 10) whose H-level capacity holds the payload, and whose cover text fits. It disables the library's quiet-zone border so crypha controls the geometry. `matrixFromBitmap` copies the returned `[][]bool` into crypha's `matrix` type, checking that the dimensions match the version's expected `symbolSize` (21 modules for version 1, growing by 4 per version).

### Stage 3: reading the format information

The format information is a 15-bit field stored twice in the code, encoding the mask id and error-correction level under a BCH error-correcting code. `parseFormat` reads the 15 module cells listed in `formatBitCells`, then recovers the intended value the way a real decoder does, by nearest codeword:

```go
for d := 0; d < formatCodeCount; d++ {
    dist := bits.OnesCount(uint(stored ^ formatCode(d)))
    if dist < bestDist { bestDist, bestData = dist, d }
}
if bestData < 0 || bestDist > formatMaxDistance { return 0, 0, false }
```

`formatCode` recomputes the BCH encoding of each of the 32 possible format values (including the mandatory mask `0x5412`), and the loop picks whichever is closest in Hamming distance to what was read, rejecting anything more than the code's 3-bit correction radius away. crypha then insists the level is H; any other level means this is not a crypha QR.

### Stage 4: the function map

Payload can only ride in data modules, never in the fixed patterns a scanner uses to orient itself. `functionModules` builds a boolean grid marking every non-data module for the given version: the three finder patterns and their separators, the two timing lines, the alignment patterns (looked up per version in `alignmentCenters`, skipping any that collide with a finder block), and, for version 7 and up, the two version-information blocks. This mask is what the placement walk consults to know which cells to skip.

One subtlety worth calling out is the size of the corner blocks. A finder pattern is 7 modules across, and its separator makes that 8. The format information adds one more row and one more column at the top left, but only a row at the top right and only a column at the bottom left. So the first block is 9 by 9, and the other two are 8 wide and 9 high, and 9 wide and 8 high. One edge that is off by a single module shifts every codeword placed after it and turns the rest into garbage. `TestCleanBlocksAreValidRSCodewords`, described at the end of this section, catches that.

### Stage 5: the zigzag placement and mask reversal

QR modules are filled in a serpentine order: two columns at a time, starting from the bottom-right, snaking up then down, skipping function modules and the vertical timing line. `placementOrder` reproduces that walk exactly, appending each data-module coordinate to an ordered slice until it has visited every data module the version has:

```go
x := size - 2; y := size - 1; dirUp := true; xOffset := 1
for i := 0; i < count; i++ {
    order = append(order, point{x: x + xOffset, y: y})
    // toggle between the two columns, step up or down, bounce at the edges,
    // hop over the timing column, and skip any function module
}
```

With that ordering in hand, `readSerial` walks it one codeword (8 modules) at a time and reads the bits, but with a mask reversal baked in. A QR code XORs a checkerboard-like mask over its data region so no large blank areas confuse a scanner. To recover the true codeword bits you must XOR the same mask back off:

```go
v := m.grid[p.y][p.x]
if maskBit(maskID, p.y, p.x) {
    v = !v            // undo the data mask
}
```

`maskBit` implements all eight ISO mask formulas. Skipping this step is not a subtle error; it turns every codeword into noise. `writeSerial` is the exact inverse, re-applying the mask as it lays codewords back down.

### Stage 6: de-interleaving into blocks

A QR code does not store its blocks end to end; it interleaves their codewords so a physical smudge damages a little of each block rather than destroying one entirely. `blocks.go` holds the per-version, level-H block tables (`versionTable`), and `deinterleave` reverses the interleave to recover the individual data and error-correction blocks, using `blockLayout` to know each block's data and EC lengths. `interleave` is its inverse for the write path. These tables are transcribed from the ISO block-structure tables; they are the least glamorous and most error-prone part of the whole carrier, which is why the differential test against `skip2`'s clean bitmap matters so much.

### Stage 7: injecting the payload

This is the actual hiding, and it is nine lines. `injectFramed` distributes the framed payload bytes across the blocks round-robin, XORing each payload byte into one data codeword:

```go
for t := 0; t < len(framed); t++ {
    block := t % nb          // spread across blocks round-robin
    slot := t / nb           // next free slot within the block
    if slot >= inject || slot >= len(dataBlocks[block]) {
        return ErrPayloadTooLarge
    }
    dataBlocks[block][slot] ^= framed[t]
}
```

The budget is `inject := spec.injectPerBlock()`, which is `correctable() / 2`, which is `(ecPerBlock / 2) / 2`. The first halving is the Reed-Solomon limit itself, `t = floor((n - k) / 2)` correctable errors per block. The second halving is a deliberate safety margin (`injectionSafetyRatio = 2`): crypha injects only half the errors the code can correct, so the visible content still decodes with comfortable margin on a real scanner. This is exactly why capacity is honest and small. A version-10 code has 8 blocks, 28 EC codewords per block, so `correctable` is 14 and `injectPerBlock` is 7; `8 x 7` is 56 codewords, minus the 4-byte frame prefix, gives the **52**-byte envelope capacity you see in `capacity`.

Because a corrupted data codeword differs from the clean one, and the clean one is recoverable by Reed-Solomon, XOR is the perfect channel: `stego = clean XOR payload`, so `payload = clean XOR stego`, and the receiver recovers `clean` for free by decoding.

### Stage 8: writing it back out

`interleave` re-serializes the now-corrupted data blocks with the untouched EC blocks, `writeSerial` lays them back into a clone of the clean matrix (re-applying the mask), and `renderPNG` scales each module to an 8x8 pixel block, adds a 4-module quiet zone, and encodes a grayscale PNG. The result scans as the cover on any phone.

### Reveal: correcting the errors to read them

`readGrid` turns the picture back into a matrix. Like the image carrier it reads the header first, and it decodes the pixels only if the size is that of a supported symbol, because auto-detect runs it on every image. `Reveal` then reverses the geometry, exactly the same `parseFormat` to `deinterleave` chain, and `extractFramed` does the cryptographically-satisfying part: it recovers each block's clean data by Reed-Solomon decoding, and XOR-diffs it against what was received.

```go
recv := append(append([]byte(nil), dataBlocks[b]...), ecBlocks[b]...)
corrected, err := rsDecode(recv, ec)          // repair the injected errors
clean[b] = corrected[:len(dataBlocks[b])]
// ... then framed[t] = clean[block][slot] ^ dataBlocks[block][slot]
```

`rsDecode`, in `rs.go`, is a from-scratch systematic Reed-Solomon decoder over GF(2^8). It is worth understanding because it is the machinery a phone scanner runs too:

1. **Syndromes** (`rsSyndromes`). Evaluate the received block as a polynomial at successive powers of the field generator. If every syndrome is zero, there are no errors and the block is returned as-is.
2. **Error locator** (`rsErrorLocator`). The Berlekamp-Massey algorithm builds the error-locator polynomial from the syndromes. Its degree is the number of errors; if that exceeds the correctable budget, the block is declared uncorrectable.
3. **Error positions** (`rsErrorPositions`). A Chien search evaluates the locator at every position to find the roots, which point at the corrupted codewords. If the root count does not match the locator degree, it fails cleanly.
4. **Error magnitudes** (`rsSolveMagnitudes`). With positions known, crypha solves a small Vandermonde linear system by Gaussian elimination over the field to find each error's value, then verifies the solution reproduces the syndromes before trusting it.

The field arithmetic underneath, in `gf.go`, is the standard log/exp-table trick: `init` walks the powers of the generator under the QR primitive polynomial `0x11D` to fill `gfExp` and `gfLog`, so multiplication becomes an addition of logarithms and inversion becomes a subtraction. This is the same GF(2^8) every QR implementation uses.

The Chien search has a trap of its own: the mapping from a root of the locator polynomial back to a codeword index depends on a position convention, and getting that convention backward finds the right number of errors at the wrong places. The `(len(recv)-1-p)` term in both `rsErrorPositions` and the magnitude setup takes care of it; it aligns the locator's root positions with the codeword ordering the encoder used.

### The two oracles that keep it honest

crypha reimplemented a spec, and a spec reimplementation is exactly where silent, plausible-looking bugs breed. The defense is differential testing against two independent reference implementations:

- **Generation oracle: `skip2/go-qrcode`.** `skip2` draws a clean symbol for every version, and two tests take it apart. `TestCleanBlocksAreValidRSCodewords` reads the blocks out of the bitmap and checks that each one is a valid Reed-Solomon codeword. That only comes out right if the function map, the placement order, the mask, and the block tables are all right. `TestSymbolRebuiltFromItsDataMatchesSkip2` goes the opposite way. It keeps nothing but the data codewords, computes the error correction again, inverts every data module so that none is right by accident, and writes the codewords back. The result must equal `skip2`'s `Bitmap()` module for module.
- **Scan oracle: `makiuchi-d/gozxing`.** After injection, the stego PNG must still decode, via a completely independent QR decoder, back to the original cover content. This proves the injection stayed inside the correction budget and the code genuinely self-heals. If crypha ever injected one error too many, `gozxing` would fail to recover the cover and the test would catch it.

`gozxing` is a test-only dependency. `skip2` is part of the program as well, because `hide` lets it draw the clean symbol, but it cannot read one. Taking the symbol apart and decoding the errors is crypha's own work. That independence is the whole point: a bug in crypha's decoder cannot hide behind the same bug in its encoder, because the encoder is `skip2` and the scan check is `gozxing`.

## Where to go next

[04-CHALLENGES.md](./04-CHALLENGES.md) turns the reader loose: add a sixth carrier, build a variable-density LSB mode, implement a chi-square detector against crypha's own output, or push the QR carrier past version 10.
