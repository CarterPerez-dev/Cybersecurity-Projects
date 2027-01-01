# ===================
# ©AngelaMos | 2026
# hmac_ratchet.cr
#
# HMAC-SHA256 over the hashes of audit entries, with a key that keeps changing
#
# After a set number of entries, 1024 in cre, the next key is derived from the
# current one. This stops somebody who can write to the database but does not
# have the seed. It is no forward security: the daemon keeps the seed in its
# environment and every key follows from the seed, so whoever can read the
# process can sign older entries anew.
#
# Key exports:
#   HmacRatchet - sign for new entries, accepts? for stored ones, and resume
#
# Connects to:
#   audit_log.cr - signs and verifies every entry with it
#   random.cr - compares HMACs in constant time
# ===================

require "openssl/hmac"
require "openssl/digest"
require "../crypto/random"

module CRE::Audit
  class HmacRatchet
    getter version : Int32

    @key : Bytes

    def initialize(@key : Bytes, @version : Int32, @ratchet_every : Int32, @counter : Int32 = 0)
      raise ArgumentError.new("key must be 32 bytes") unless @key.size == 32
    end

    def self.resume(seed : Bytes, version : Int32, signed : Int32, ratchet_every : Int32) : HmacRatchet
      key = (2..version).reduce(seed) { |previous, v| next_key(previous, v) }
      new(key, version, ratchet_every, signed)
    end

    def self.next_key(key : Bytes, version : Int32) : Bytes
      d = OpenSSL::Digest.new("SHA256")
      d.update(key)
      d.update("ratchet-v#{version}".to_slice)
      d.final
    end

    def self.verify(payload : Bytes, expected : Bytes, key : Bytes) : Bool
      h = OpenSSL::HMAC.digest(:sha256, key, payload)
      CRE::Crypto::Random.constant_time_equal?(h, expected)
    end

    def sign(payload : Bytes) : Bytes
      advance if @counter >= @ratchet_every
      h = OpenSSL::HMAC.digest(:sha256, @key, payload)
      @counter += 1
      h
    end

    def accepts?(version : Int32, payload : Bytes, hmac : Bytes) : Bool
      advance if version == @version + 1
      version == @version && HmacRatchet.verify(payload, hmac, @key)
    end

    private def advance : Nil
      @version += 1
      @key = HmacRatchet.next_key(@key, @version)
      @counter = 0
    end
  end
end
