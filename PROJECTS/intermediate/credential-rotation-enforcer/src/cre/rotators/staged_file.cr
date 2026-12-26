# ===================
# ©AngelaMos | 2026
# staged_file.cr
# ===================

require "log"
require "./rotator"

module CRE::Rotators
  # The next version of a file has to be written next to the live one, so that a rename can put it in
  # place and nobody ever reads half a file.
  module StagedFile
    Log = ::Log.for("cre.staged_file")

    # The application may be able to write to the directory. So the name is random and has to be new,
    # and owner and mode are set through the open file: under a name that somebody can guess or
    # swap, both would be a way to reach files of cre's own.
    def self.write(path : String, content : Bytes, live : File::Info?) : String
      directory, prefix = File.dirname(path), "#{File.basename(path)}.pending."
      discard_abandoned(directory, prefix)
      staged = File.tempfile(prefix, nil, dir: directory)
      begin
        if live
          staged.chown(live.owner_id.to_i, live.group_id.to_i)
          staged.chmod(live.permissions)
        end
        staged.write(content)
        staged.fsync
      rescue ex
        File.delete?(staged.path)
        raise ex
      ensure
        staged.close
      end
      staged.path
    end

    # A rotation that was cut off leaves its staged file behind, with the new secret in it. A younger
    # one may belong to another process that is rotating right now. The next rotation has to go on
    # even when it cannot clean up.
    private def self.discard_abandoned(directory : String, prefix : String) : Nil
      Dir.children(directory).select(&.starts_with?(prefix)).each do |name|
        file = File.join(directory, name)
        info = File.info?(file, follow_symlinks: false)
        File.delete?(file) if info && info.modification_time < Time.utc - Rotator::TIME_LIMIT
      end
    rescue ex : File::Error
      Log.warn(exception: ex) { "cannot remove abandoned files #{prefix}* from #{directory}; they may hold a secret" }
    end
  end
end
