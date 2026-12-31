# ===================
# ©AngelaMos | 2026
# hash_chain.cr
#
# SHA-256 chain that links each audit entry to the one before
#
# A hash covers the previous hash and the record of the entry. So nobody can
# change an entry, or take one out of the middle, without computing every hash
# from there on again. The chain starts from 32 zero bytes.
#
# Key exports:
#   HashChain - genesis, next_hash and verify
#
# Connects to:
#   audit_log.cr - extends the chain and verifies it
#   verify_bundle.cr - walks the chain of an exported bundle
#   random.cr - compares hashes in constant time
# ===================

require "openssl/digest"
require "../crypto/random"

module CRE::Audit
  module HashChain
    GENESIS_SIZE = 32

    def self.genesis : Bytes
      Bytes.new(GENESIS_SIZE, 0_u8)
    end

    def self.next_hash(prev_hash : Bytes, payload : Bytes) : Bytes
      d = OpenSSL::Digest.new("SHA256")
      d.update(prev_hash)
      d.update(payload)
      d.final
    end

    def self.verify(pairs : Array({Bytes, Bytes}), payloads : Array(Bytes)) : Bool
      return false unless pairs.size == payloads.size
      link = genesis
      pairs.each_with_index do |entry, i|
        prev, current = entry
        return false unless CRE::Crypto::Random.constant_time_equal?(prev, link)
        return false unless CRE::Crypto::Random.constant_time_equal?(next_hash(prev, payloads[i]), current)
        link = current
      end
      true
    end
  end
end
