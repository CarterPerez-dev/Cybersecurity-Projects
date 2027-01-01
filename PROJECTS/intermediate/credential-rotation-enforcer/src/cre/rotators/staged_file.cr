# ===================
# ©AngelaMos | 2026
# staged_file.cr
#
# Writes the next version of a file beside the live one, ready for a rename
#
# The caller renames it into place, so nobody ever reads half a file. The
# application may be able to write to that directory. So the new file gets a
# random name that must not exist yet, and owner and mode are set through the
# open file. By a name that somebody can guess or swap, both could reach a file
# of cre itself. What a rotation left behind when it was cut off is deleted, but
# only after TIME_LIMIT: a younger file may belong to another process.
#
# Key exports:
#   StagedFile.write - returns the path, mode 0600 if there is no live file
#
# Connects to:
#   env_file.cr, delivery.cr - rename the result into place
#   rotator.cr - has TIME_LIMIT
# ===================

require "log"
require "./rotator"

module CRE::Rotators
  module StagedFile
    Log = ::Log.for("cre.staged_file")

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
