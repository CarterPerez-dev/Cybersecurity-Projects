# ===================
# ©AngelaMos | 2026
# env_file_spec.cr
#
# Tests for the rotator that replaces one value in a .env file
#
# Tests:
#   The live file changes at commit, and only in lines that set the key
#   A value that may go on in the next line is refused
#   Owner, group and mode are kept, and a failed write leaves the file alone
#   A link or a pipe is refused, and a link planted beside it is not followed
#   A change that somebody makes between apply and commit is kept
#   Files that a cut-off rotation left behind are removed
#   The value has as many random bytes as the tag says, and never below 16
#
# Connects to:
#   env_file.cr - the code under test, which RestlessFile extends
#   full_disk.cr - makes a write fail
# ===================

require "file_utils"
require "../../spec_helper"
require "../../support/full_disk"
require "../../../src/cre/rotators/env_file"

private alias EnvFileRotator = CRE::Rotators::EnvFileRotator

private KEY = "API_KEY"

private def with_env_file(content : String?, & : String ->) : Nil
  directory = File.tempname("cre_env_")
  Dir.mkdir(directory)
  path = File.join(directory, ".env")
  File.write(path, content) if content
  yield path
ensure
  FileUtils.rm_rf(directory) if directory
end

private def credential_for(path : String, key : String = KEY) : CRE::Domain::Credential
  CRE::Domain::Credential.new(
    id: UUID.random, external_id: "#{path}::#{key}", kind: :env_file, name: key,
    tags: {"path" => path, "key" => key},
  )
end

private def rotate(path : String, key : String = KEY, rotator : EnvFileRotator = EnvFileRotator.new) : String
  credential = credential_for(path, key)
  secret = rotator.generate(credential)
  rotator.apply(credential, secret)
  rotator.verify(credential, secret).should be_true
  rotator.commit(credential, secret)
  String.new(secret.plaintext)
end

private def files_beside(path : String) : Array(String)
  Dir.children(File.dirname(path)).sort!
end

private class RestlessFile < EnvFileRotator
  def apply(c : CRE::Domain::Credential, s : CRE::Domain::NewSecret) : Nil
    super
    File.open(c.tag("path").not_nil!, "a", &.puts("# seen"))
  end
end

describe EnvFileRotator do
  it "leaves the live file alone until commit" do
    with_env_file("API_KEY=old\nOTHER=keep\n") do |path|
      rotator, credential = EnvFileRotator.new, credential_for(path)
      rotator.can_rotate?(credential).should be_true

      secret = rotator.generate(credential)
      rotator.apply(credential, secret)
      File.read(path).should eq "API_KEY=old\nOTHER=keep\n"
      rotator.verify(credential, secret).should be_true

      rotator.commit(credential, secret)
      File.read(path).should eq "API_KEY=#{String.new(secret.plaintext)}\nOTHER=keep\n"
      files_beside(path).should eq [".env"]
    end
  end

  it "rollback_apply removes what apply staged" do
    with_env_file("API_KEY=old\n") do |path|
      rotator, credential = EnvFileRotator.new, credential_for(path)
      secret = rotator.generate(credential)
      rotator.apply(credential, secret)
      files_beside(path).size.should eq 2

      rotator.rollback_apply(credential, secret)

      files_beside(path).should eq [".env"]
      File.read(path).should eq "API_KEY=old\n"
    end
  end

  it "does not verify a staged file that is gone or holds another value" do
    with_env_file("API_KEY=old\n") do |path|
      rotator, credential = EnvFileRotator.new, credential_for(path)
      secret = rotator.generate(credential)
      rotator.verify(credential, secret).should be_false

      rotator.apply(credential, secret)
      staged = File.join(File.dirname(path), files_beside(path).last)
      File.write(staged, "API_KEY=other\n")
      rotator.verify(credential, secret).should be_false
      File.delete(staged)
      rotator.verify(credential, secret).should be_false
    end
  end

  {
    "a line in the middle"                      => {"A=1\nAPI_KEY=old\nB=2\n", "A=1\nAPI_KEY=NEW\nB=2\n"},
    "an export line"                            => {"  export API_KEY=old\nB=2\n", "  export API_KEY=NEW\nB=2\n"},
    "every line that sets the key"              => {"API_KEY=old\nB=2\nAPI_KEY = older\n", "API_KEY=NEW\nB=2\nAPI_KEY =NEW\n"},
    "a quoted value and the comment behind it"  => {"API_KEY=\"old # it's\" # note\nB=2\n", "API_KEY=NEW\nB=2\n"},
    "a value with escaped quotes"               => {"API_KEY=\"{\\\"a\\\": 1}\"\nB=2\n", "API_KEY=NEW\nB=2\n"},
    "a value in two kinds of quotes"            => {"API_KEY=\"it's\"'\"old\"'\nB=2\n", "API_KEY=NEW\nB=2\n"},
    "a value with a comment that has a quote"   => {"API_KEY=old # don't touch\nB=2\n", "API_KEY=NEW\nB=2\n"},
    "a value that ends with a plain backslash"  => {"API_KEY=old\\\\\nB=2\n", "API_KEY=NEW\nB=2\n"},
    "a value with a '#' and a '$' in it"        => {"API_KEY=old#1$2${A}\nB=2\n", "API_KEY=NEW\nB=2\n"},
    "a value that a command prints"             => {"API_KEY=\"$(cat /run/secret)\"\nB=2\n", "API_KEY=NEW\nB=2\n"},
    "an empty value"                            => {"API_KEY=\nB=2\n", "API_KEY=NEW\nB=2\n"},
    "a line in a file with Windows line ends"   => {"API_KEY=old\r\nB=2\r\n", "API_KEY=NEW\r\nB=2\r\n"},
    "a last line that has no line end"          => {"B=2\nAPI_KEY=old", "B=2\nAPI_KEY=NEW"},
    "a line behind text that is not UTF-8"      => {"# caf\xE9\nAPI_KEY=old\n", "# caf\xE9\nAPI_KEY=NEW\n"},
    "an old value that is not UTF-8"            => {"API_KEY=caf\xE9\nB=2\n", "API_KEY=NEW\nB=2\n"},
    "nothing but adds the key when it is unset" => {"# API_KEY=a\nMY_API_KEY=b\nAPI_KEY_ID=c", "# API_KEY=a\nMY_API_KEY=b\nAPI_KEY_ID=c\nAPI_KEY=NEW\n"},
  }.each do |what, (before, after)|
    it "changes #{what}" do
      with_env_file(before) do |path|
        value = rotate(path)
        File.read(path).should eq after.gsub("NEW", value)
      end
    end
  end

  it "keeps a later line that refers to the key working" do
    with_env_file("DB_PASS=old\nDATABASE_URL=postgres://app:${DB_PASS}@db/app\n") do |path|
      database_url = -> do
        output = IO::Memory.new
        Process.run("bash", ["-c", %(. "$1"; printf %s "$DATABASE_URL"), "bash", path], output: output, clear_env: true, env: {"PATH" => ENV["PATH"]})
        output.to_s
      end
      database_url.call.should eq "postgres://app:old@db/app"

      value = rotate(path, "DB_PASS")

      database_url.call.should eq "postgres://app:#{value}@db/app"
    end
  end

  {
    "a quoted value"                             => %(API_KEY="first\nsecond"\n),
    "a value with a line continuation"           => "API_KEY=first\\\nsecond\n",
    "a value with escaped quotes"                => %(API_KEY="{\\"type\\": \\"service_account\\",\n \\"private_key\\": \\"second\\"}"\n),
    "a value with an escaped quote at the end"   => %(API_KEY="first \\"b\\"\nsecond"\n),
    "a value with a quote in the middle"         => %(API_KEY=first" b\nsecond"\n),
    "a value in two kinds of quotes"             => %(API_KEY="a"'first\nsecond'\n),
    "a value in $'...'"                          => "API_KEY=$'first\nsecond'\n",
    "a value in $'...' with an escaped quote"    => "API_KEY=$'first\\'\nsecond'\n",
    "a value with a quote that only some escape" => %(API_KEY="first\\\\"\nsecond"\n),
    "a value in backticks"                       => "API_KEY=`printf first\nprintf second`\n",
    "a quoted value in backticks"                => %(API_KEY="`printf "first\nsecond"`"\n),
    "a value that a command prints"              => "API_KEY=$(printf first\nprintf second)\n",
    "a quoted value that a command prints"       => %(API_KEY="$(printf "first\nsecond")"\n),
    "a value with a default"                     => "API_KEY=${A:-first\nsecond}\n",
    "a list"                                     => "API_KEY=(first\nsecond)\n",
  }.each do |what, content|
    it "refuses #{what} that spans lines, because a part of it would stay in the file" do
      with_env_file(content) do |path|
        expect_raises(CRE::Rotators::RotatorError, "more than one line") { rotate(path) }
        File.read(path).should eq content
        files_beside(path).should eq [".env"]
      end
    end
  end

  it "keeps the mode and the group that let the application read the file" do
    with_env_file("API_KEY=old\n") do |path|
      File.chmod(path, 0o640)
      `id -G`.split.each { |gid| File.chown(path, gid: gid.to_i) rescue nil }
      before = File.info(path)

      rotate(path)

      File.info(path).permissions.should eq before.permissions
      File.info(path).group_id.should eq before.group_id
      File.info(path).owner_id.should eq before.owner_id
    end
  end

  it "names the file that it cannot replace, and leaves it as it was" do
    with_env_file("API_KEY=old\n") do |path|
      expect_raises(CRE::Rotators::RotatorError, "cannot replace #{path}") { FullDisk.simulate { rotate(path) } }
      File.read(path).should eq "API_KEY=old\n"
      files_beside(path).should eq [".env"]
    end
  end

  it "creates a missing file that only cre can read" do
    with_env_file(nil) do |path|
      value = rotate(path)
      File.read(path).should eq "API_KEY=#{value}\n"
      File.info(path).permissions.value.should eq 0o600
    end
  end

  it "refuses a symbolic link and leaves it and the file behind it alone" do
    with_env_file(nil) do |path|
      real = File.join(File.dirname(path), "real.env")
      File.write(real, "API_KEY=old\n")
      File.symlink(real, path)

      expect_raises(CRE::Rotators::RotatorError, "symbolic link") { rotate(path) }

      File.symlink?(path).should be_true
      File.read(real).should eq "API_KEY=old\n"
      files_beside(path).should eq [".env", "real.env"]
    end
  end

  it "refuses a named pipe instead of waiting for somebody to write to it" do
    with_env_file(nil) do |path|
      Process.run("mkfifo", [path]).success?.should be_true
      expect_raises(CRE::Rotators::RotatorError, "not a regular file") { rotate(path) }
    end
  end

  {".env.lock", ".env.pending.#{Process.pid}"}.each do |planted|
    it "does not write through a link that somebody planted as #{planted.sub(Process.pid.to_s, "<pid>")}" do
      with_env_file("API_KEY=old\n") do |path|
        directory = File.dirname(path)
        File.write("#{directory}/cre.db", "the audit log")
        File.symlink("#{directory}/cre.db", "#{directory}/#{planted}")

        rotate(path)

        File.read("#{directory}/cre.db").should eq "the audit log"
      end
    end
  end

  it "keeps a change that somebody made to another line between apply and commit" do
    with_env_file("API_KEY=old\nOTHER=old\n") do |path|
      rotator, credential = EnvFileRotator.new, credential_for(path)
      secret = rotator.generate(credential)
      rotator.apply(credential, secret)
      other = rotate(path, "OTHER")

      rotator.commit(credential, secret)

      File.read(path).should eq "API_KEY=#{String.new(secret.plaintext)}\nOTHER=#{other}\n"
      files_beside(path).should eq [".env"]
    end
  end

  it "gives up on a file that never stops changing, and leaves no copy of the secret behind" do
    with_env_file("API_KEY=old\n") do |path|
      expect_raises(CRE::Rotators::RotatorError, "keeps changing") { rotate(path, rotator: RestlessFile.new) }

      File.read(path).should start_with "API_KEY=old\n"
      files_beside(path).should eq [".env"]
    end
  end

  it "removes the staged file of a rotation that was cut off, and no younger one" do
    with_env_file("API_KEY=old\n") do |path|
      abandoned, running, unrelated = "#{path}.pending.1", "#{path}.pending.2", "#{path}.local.pending.1"
      [abandoned, running, unrelated].each { |file| File.write(file, "API_KEY=a secret\n") }
      [abandoned, unrelated].each { |file| File.utime(Time.utc, Time.utc - 1.hour, file) }

      rotate(path)

      files_beside(path).should eq [".env", ".env.local.pending.1", ".env.pending.2"]
    end
  end

  it "rotates a file in a directory that it cannot list" do
    next if LibC.getuid == 0
    with_env_file("API_KEY=old\n") do |path|
      File.chmod(File.dirname(path), 0o300)
      value = rotate(path)
      File.read(path).should eq "API_KEY=#{value}\n"
    ensure
      File.chmod(File.dirname(path), 0o700)
    end
  end

  {"0", "15", "-32", "32 bytes", ""}.each do |size|
    it "writes no value of #{size.inspect} random bytes" do
      with_env_file("API_KEY=old\n") do |path|
        credential = credential_for(path)
        credential.tags["bytes"] = size

        expect_raises(CRE::Rotators::RotatorError, "'bytes' tag has to be a whole number from 16 on") { EnvFileRotator.new.generate(credential) }
      end
    end
  end

  {nil => 32, "16" => 16, "64" => 64}.each do |tag, size|
    it "makes a value of #{size} random bytes when the tag is #{tag.inspect}" do
      with_env_file("API_KEY=old\n") do |path|
        credential = credential_for(path)
        credential.tags["bytes"] = tag if tag

        value = String.new(EnvFileRotator.new.generate(credential).plaintext)

        Base64.decode(value).size.should eq size
      end
    end
  end

  it "can_rotate? returns false without required tags" do
    credential = CRE::Domain::Credential.new(id: UUID.random, external_id: "x", kind: :env_file, name: "x", tags: {} of String => String)
    EnvFileRotator.new.can_rotate?(credential).should be_false
  end
end
