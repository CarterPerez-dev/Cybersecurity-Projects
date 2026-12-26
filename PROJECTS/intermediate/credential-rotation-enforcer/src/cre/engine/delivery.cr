# ===================
# ©AngelaMos | 2026
# delivery.cr
# ===================

require "../domain/credential"
require "../domain/new_secret"
require "../rotators/staged_file"

module CRE::Engine
  # The file that the deliver_to tag names has to exist already: its mode and group are what lets the
  # consumer read it, and a secret in a file the consumer cannot open would lock it out once the old
  # one is revoked.
  module Delivery
    TAG = "deliver_to"

    class Error < Exception; end

    def self.deliver(c : Domain::Credential, secret : Domain::NewSecret) : Nil
      path = c.tag(TAG)
      replace(path, secret.ciphertext) if path
    end

    # The rename has to stay the last step: the caller withdraws the new secret when this raises.
    private def self.replace(path : String, content : Bytes) : Nil
      live = File.info?(path, follow_symlinks: false)
      raise Error.new("#{TAG} file #{path} does not exist; create it with the group and mode its reader needs") if live.nil?
      raise Error.new("#{TAG} target #{path} is not a regular file") unless live.type.file?

      staged = Rotators::StagedFile.write(path, content, live)
      begin
        File.rename(staged, path)
      ensure
        File.delete?(staged)
      end
    rescue ex : IO::Error
      raise Error.new("cannot replace #{TAG} file #{path} and keep its owner, group and mode (see 'Files that cre replaces' in CONFIGURATION.md): #{ex.message}", cause: ex)
    end
  end
end
