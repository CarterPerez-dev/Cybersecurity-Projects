# ===================
# ©AngelaMos | 2026
# random.cr
#
# Random bytes from the system, and a comparison in constant time
#
# If both slices have the same size, constant_time_equal? looks at every byte
# even after it has found a difference. So the time it takes does not tell how
# much of a hash was right.
#
# Connects to:
#   envelope.cr, aws_secrets.cr, env_file.cr - get keys and secrets from here
#   hash_chain.cr, hmac_ratchet.cr, batch_chain.cr - compare hashes
# ===================

require "random/secure"

module CRE::Crypto
  module Random
    def self.bytes(n : Int32) : Bytes
      ::Random::Secure.random_bytes(n)
    end

    def self.hex(n : Int32) : String
      bytes(n).hexstring
    end

    def self.constant_time_equal?(a : Bytes, b : Bytes) : Bool
      return false unless a.size == b.size
      diff = 0_u8
      a.size.times { |i| diff |= a[i] ^ b[i] }
      diff == 0_u8
    end
  end
end
