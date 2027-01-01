# ===================
# ©AngelaMos | 2026
# envelope.cr
#
# Envelope encryption: every secret has a key of its own, wrapped by the KEK
#
# open needs the AAD that seal was given, and the same KEK under the same
# version. Every stored secret depends on the order in pack and on the text of
# wrap_aad. If one of them changes, a new secret still opens, but none that is
# already in the database. The KEK is used first, so an error there is about the
# KEK, and one behind it about the secret or its AAD.
#
# Key exports:
#   Envelope - seal and open
#   Envelope::KekError - the KEK does not open the key of a secret
#   SealedSecret - what has to be stored to open the secret again
#   ALGORITHM_AES_256_GCM - the number that is stored with each secret
#
# Connects to:
#   aead.cr, kek.cr, random.cr - the cipher, the KEK and the random keys
#   secret_store.cr - builds the AAD and stores the result
#   bootstrap.cr - creates it with the KEK from CRE_KEK_HEX
# ===================

require "./aead"
require "./kek"
require "./random"

module CRE::Crypto
  ALGORITHM_AES_256_GCM = 1_i16

  struct SealedSecret
    getter ciphertext : Bytes
    getter dek_wrapped : Bytes
    getter kek_version : Int32
    getter algorithm_id : Int16

    def initialize(@ciphertext, @dek_wrapped, @kek_version, @algorithm_id)
    end
  end

  class Envelope
    class KekError < Exception; end

    def initialize(@kek : Kek::Kek)
    end

    def seal(plaintext : Bytes, aad : Bytes) : SealedSecret
      dek = Random.bytes(Aead::KEY_SIZE)
      ct, nonce, tag = Aead.encrypt(plaintext, dek, aad)
      packed_ct = pack(nonce, tag, ct)

      wrapped_ct, wrap_nonce, wrap_tag = Aead.encrypt(dek, @kek.bytes, wrap_aad)
      packed_wrap = pack(wrap_nonce, wrap_tag, wrapped_ct)

      SealedSecret.new(
        ciphertext: packed_ct,
        dek_wrapped: packed_wrap,
        kek_version: @kek.version,
        algorithm_id: ALGORITHM_AES_256_GCM,
      )
    end

    def open(sealed : SealedSecret, aad : Bytes) : Bytes
      raise "unsupported algorithm_id #{sealed.algorithm_id}" unless sealed.algorithm_id == ALGORITHM_AES_256_GCM
      raise KekError.new("kek version mismatch (sealed=#{sealed.kek_version}, kek=#{@kek.version})") unless sealed.kek_version == @kek.version

      dek = unwrap(sealed.dek_wrapped)
      nonce, tag, ct = unpack(sealed.ciphertext)
      Aead.decrypt(ct, dek, aad, nonce, tag)
    end

    private def unwrap(dek_wrapped : Bytes) : Bytes
      nonce, tag, wrapped = unpack(dek_wrapped)
      Aead.decrypt(wrapped, @kek.bytes, wrap_aad, nonce, tag)
    rescue Aead::AuthenticationError
      raise KekError.new("the KEK does not open the key of this secret: it is another one than the secret was stored under as version #{@kek.version}, or somebody has changed the stored row")
    end

    private def wrap_aad : Bytes
      "kek-wrap|v#{@kek.version}".to_slice
    end

    private def pack(nonce : Bytes, tag : Bytes, body : Bytes) : Bytes
      io = IO::Memory.new(nonce.size + tag.size + body.size)
      io.write(nonce); io.write(tag); io.write(body)
      io.to_slice
    end

    private def unpack(packed : Bytes) : {Bytes, Bytes, Bytes}
      n = Aead::NONCE_SIZE
      t = Aead::TAG_SIZE
      raise "packed too small" if packed.size < n + t
      nonce = packed[0, n]
      tag = packed[n, t]
      body = packed[n + t, packed.size - n - t]
      {nonce, tag, body}
    end
  end
end
