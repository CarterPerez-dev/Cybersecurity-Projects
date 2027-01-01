# ===================
# ©AngelaMos | 2026
# staged_file_spec.cr
#
# Tests for writing a new version of a file next to the live one
#
# Only root can create a file that somebody else owns, and the tests must not
# need root. So owned_by_root only changes the owner in the file's info.
#
# Tests:
#   Every staged file gets a new name, the content and mode 0600
#   Nothing stays behind when the owner cannot be kept or the disk is full
#
# Connects to:
#   staged_file.cr - the code under test
#   full_disk.cr - makes the write fail
# ===================

require "file_utils"
require "../../spec_helper"
require "../../support/full_disk"
require "../../../src/cre/rotators/staged_file"

private alias StagedFile = CRE::Rotators::StagedFile

private SECRET = "API_KEY=new\n".to_slice

private def in_directory(& : String ->) : Nil
  directory = File.tempname("cre_staged_")
  Dir.mkdir(directory)
  yield directory
ensure
  FileUtils.rm_rf(directory) if directory
end

private def owned_by_root(path : String) : File::Info
  stat = uninitialized LibC::Stat
  Crystal::System::File.lstat(path, pointerof(stat))
  stat.st_uid = 0
  File::Info.new(stat)
end

describe StagedFile do
  it "writes next to the live file, under a name that was not there before" do
    in_directory do |directory|
      path = File.join(directory, ".env")
      staged = Array.new(2) { StagedFile.write(path, SECRET, nil) }

      staged.uniq.size.should eq 2
      staged.each do |file|
        file.should start_with "#{path}.pending."
        File.read(file).to_slice.should eq SECRET
        File.info(file).permissions.value.should eq 0o600
      end
      File.exists?(path).should be_false
    end
  end

  it "fails and leaves nothing behind when it may not keep the owner" do
    next if LibC.getuid == 0
    in_directory do |directory|
      path = File.join(directory, ".env")
      File.write(path, "API_KEY=old\n")

      expect_raises(File::Error, "Operation not permitted") { StagedFile.write(path, SECRET, owned_by_root(path)) }

      Dir.children(directory).should eq [".env"]
    end
  end

  it "leaves nothing behind when the disk is full" do
    in_directory do |directory|
      path = File.join(directory, ".env")
      expect_raises(IO::Error) { FullDisk.simulate { StagedFile.write(path, SECRET, nil) } }
      Dir.children(directory).should be_empty
    end
  end
end
