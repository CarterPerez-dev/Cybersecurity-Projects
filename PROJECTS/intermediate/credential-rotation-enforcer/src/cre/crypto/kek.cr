# ===================
# ©AngelaMos | 2026
# kek.cr
#
# The key that wraps the keys of all stored secrets
#
# EnvKek reads it from an environment variable, as 64 hex characters. There is
# no other source, such as a KMS. The version is stored with every secret and
# has to go up with a new key, so that open can say 'kek version mismatch' when
# it has the wrong one. Under the same version it fails as well, but with the
# 'AEAD authentication failed' of a row that somebody has changed.
#
# Key exports:
#   Kek - abstract class with bytes, version and source
#   EnvKek - the key from an environment variable
#   InvalidKekError - the variable is missing or not 64 characters long
#
# Connects to:
#   envelope.cr - wraps and unwraps keys with it
#   bootstrap.cr - creates it from CRE_KEK_HEX and CRE_KEK_VERSION
# ===================

module CRE::Crypto
  module Kek
    class InvalidKekError < Exception; end

    abstract class Kek
      abstract def bytes : Bytes
      abstract def version : Int32
      abstract def source : String
    end

    class EnvKek < Kek
      getter bytes : Bytes
      getter version : Int32
      getter source : String

      def initialize(env_var : String, @version : Int32)
        @source = "env:#{env_var}"
        hex = ENV[env_var]? || raise InvalidKekError.new("ENV[#{env_var}] not set")
        raise InvalidKekError.new("expected 64-char hex (32 bytes), got #{hex.size}") unless hex.size == 64
        @bytes = hex.hexbytes
      end

      protected def bytes_writer=(b : Bytes) : Nil
        @bytes = b
      end
    end
  end
end
