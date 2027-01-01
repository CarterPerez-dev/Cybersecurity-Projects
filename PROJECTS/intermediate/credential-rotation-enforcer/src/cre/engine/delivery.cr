# ===================
# ©AngelaMos | 2026
# delivery.cr
#
# Hands a new secret to its consumer by replacing a file
#
# The file is the one in the deliver_to tag. It has to exist already, because
# its owner, group and mode decide who can read the new secret. deliver writes
# the new version beside it and gives its block the rename, which the caller has
# to make while no other process can take over the rotation. That has to stay
# the last step: when deliver raises, the orchestrator withdraws the new secret,
# and a consumer that has read it by then would be locked out.
#
# Key exports:
#   Delivery - deliver does nothing without the tag, TAG is its name
#   Delivery::Error - names the file that could not be replaced
#
# Connects to:
#   staged_file.cr - writes the new version next to the live file
#   rotation_orchestrator.cr - delivers between verify and commit
#   rotation_worker.cr, rotate.cr - check whether a credential has the tag
# ===================

require "../domain/credential"
require "../domain/new_secret"
require "../rotators/staged_file"

module CRE::Engine
  module Delivery
    TAG = "deliver_to"

    class Error < Exception; end

    def self.deliver(c : Domain::Credential, secret : Domain::NewSecret, & : (-> Nil) ->) : Nil
      path = c.tag(TAG)
      return if path.nil?

      staged = Rotators::StagedFile.write(path, secret.plaintext, live_file(path))
      begin
        yield -> { File.rename(staged, path) }
      ensure
        File.delete?(staged)
      end
    rescue ex : IO::Error
      raise Error.new("cannot replace #{TAG} file #{path} and keep its owner, group and mode (see 'Files that cre replaces' in CONFIGURATION.md): #{ex.message}", cause: ex)
    end

    private def self.live_file(path : String) : File::Info
      live = File.info?(path, follow_symlinks: false)
      raise Error.new("#{TAG} file #{path} does not exist; create it with the group and mode its reader needs") if live.nil?
      raise Error.new("#{TAG} target #{path} is not a regular file") unless live.type.file?
      live
    end
  end
end
