# ===================
# ©AngelaMos | 2026
# delivery_spec.cr
#
# Tests for handing a new secret to its consumer in a file
#
# Tests:
#   The content is replaced, while mode and group stay
#   Without a deliver_to tag nothing happens
#   A missing file, a link, a full disk or a closed folder is an error
#   After an error the old secret is still there, and no copy of the new one
#   What an interrupted delivery left behind is removed once it is old enough
#
# Connects to:
#   delivery.cr - the code under test
#   full_disk.cr - makes every write fail
# ===================

require "file_utils"
require "../../spec_helper"
require "../../support/full_disk"
require "../../../src/cre/engine/delivery"

private alias Delivery = CRE::Engine::Delivery

private SECRET = CRE::Domain::NewSecret.new("new secret".to_slice)

private def credential(path : String?) : CRE::Domain::Credential
  CRE::Domain::Credential.new(
    id: UUID.random, external_id: "x", kind: :vault_dynamic, name: "x",
    tags: path ? {"deliver_to" => path} : {} of String => String,
  )
end

private def in_directory(& : String ->) : Nil
  directory = File.tempname("cre_delivery_")
  Dir.mkdir(directory)
  yield directory
ensure
  FileUtils.rm_rf(directory) if directory
end

describe Delivery do
  it "replaces the file's content and keeps its mode and group" do
    in_directory do |directory|
      path = File.join(directory, "login.json")
      File.write(path, "old secret, longer than the new one")
      File.chmod(path, 0o640)
      other_group = `id -G`.split.find { |gid| gid != File.info(path).group_id }
      File.chown(path, gid: other_group.to_i) if other_group
      before = File.info(path)

      Delivery.deliver(credential(path), SECRET)

      File.read(path).should eq "new secret"
      File.info(path).permissions.should eq before.permissions
      File.info(path).group_id.should eq before.group_id
      Dir.children(directory).should eq ["login.json"]
    end
  end

  it "does nothing for a credential without a deliver_to tag" do
    Delivery.deliver(credential(nil), SECRET)
  end

  it "asks for the file to be created rather than guessing who may read it" do
    in_directory do |directory|
      expect_raises(Delivery::Error, "does not exist") { Delivery.deliver(credential("#{directory}/login.json"), SECRET) }
      Dir.children(directory).should be_empty
    end
  end

  it "does not follow or replace a symbolic link" do
    in_directory do |directory|
      File.write("#{directory}/elsewhere", "untouched")
      File.symlink("#{directory}/elsewhere", "#{directory}/login.json")
      expect_raises(Delivery::Error, "not a regular file") { Delivery.deliver(credential("#{directory}/login.json"), SECRET) }
      File.read("#{directory}/elsewhere").should eq "untouched"
      File.symlink?("#{directory}/login.json").should be_true
    end
  end

  it "leaves the old secret and no copy of the new one when the disk is full" do
    in_directory do |directory|
      path = File.join(directory, "login.json")
      File.write(path, "old secret")
      expect_raises(Delivery::Error, path) { FullDisk.simulate { Delivery.deliver(credential(path), SECRET) } }
      File.read(path).should eq "old secret"
      Dir.children(directory).should eq ["login.json"]
    end
  end

  it "removes what a delivery that was cut off left behind, and nothing younger" do
    in_directory do |directory|
      File.write("#{directory}/login.json", "old secret")
      abandoned, running, unrelated = "#{directory}/login.json.pending.1", "#{directory}/login.json.pending.2", "#{directory}/other.json.pending.1"
      [abandoned, running, unrelated].each { |file| File.write(file, "a secret") }
      [abandoned, unrelated].each { |file| File.utime(Time.utc, Time.utc - 1.hour, file) }

      Delivery.deliver(credential("#{directory}/login.json"), SECRET)

      Dir.children(directory).sort!.should eq ["login.json", "login.json.pending.2", "other.json.pending.1"]
    end
  end

  it "stages the new secret under a name that a later delivery recognizes" do
    in_directory do |directory|
      path = File.join(directory, "login.json")
      File.write(path, "old secret")
      error = expect_raises(Delivery::Error) { FullDisk.simulate { Delivery.deliver(credential(path), SECRET) } }
      error.message.to_s.should contain "#{directory}/login.json.pending."
    end
  end

  it "leaves the old secret in place when the directory cannot be written" do
    next if LibC.getuid == 0
    in_directory do |directory|
      path = File.join(directory, "login.json")
      File.write(path, "old secret")
      File.chmod(directory, 0o500)
      expect_raises(Delivery::Error, path) { Delivery.deliver(credential(path), SECRET) }
      File.read(path).should eq "old secret"
      Dir.children(directory).should eq ["login.json"]
    ensure
      File.chmod(directory, 0o700)
    end
  end
end
