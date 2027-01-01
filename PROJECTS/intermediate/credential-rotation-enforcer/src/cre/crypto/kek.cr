# ===================
# ©AngelaMos | 2026
# kek.cr
#
# The key that wraps the keys of all stored secrets
#
# EnvKek reads it from an environment variable, as 64 hex characters. There is
# no other source, such as a KMS. The version is stored with every secret and
# has to go up with a new key, so that open can say 'kek version mismatch' when
# it has the wrong one. Under the same version it fails as well, but it cannot
# tell another key from a row that somebody has changed. No error quotes the
# value of the variable.
#
# Key exports:
#   Kek - abstract class with bytes and version
#   EnvKek - the key from an environment variable
#   InvalidKekError - the variable is missing or not 64 hex characters
#
# Connects to:
#   envelope.cr - wraps and unwraps keys with it
#   bootstrap.cr - creates it from CRE_KEK_HEX and CRE_KEK_VERSION
# ===================

module CRE::Crypto
  module Kek
    KEY_SIZE = 32

    class InvalidKekError < Exception; end

    abstract class Kek
      abstract def bytes : Bytes
      abstract def version : Int32
    end

    class EnvKek < Kek
      getter bytes : Bytes
      getter version : Int32

      def initialize(env_var : String, @version : Int32)
        hex = ENV[env_var]? || raise InvalidKekError.new("#{env_var} is not set")
        key = hex.hexbytes?
        raise InvalidKekError.new("#{env_var} must be #{KEY_SIZE * 2} hex characters (#{KEY_SIZE} bytes)") unless key && key.size == KEY_SIZE
        @bytes = key
      end
    end
  end
end
