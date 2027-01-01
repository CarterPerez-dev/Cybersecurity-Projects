# ===================
# ©AngelaMos | 2026
# justfile_spec.cr
#
# Tests that the just recipes hand on their arguments exactly as they are
#
# cre and demo.sh are stand-ins that print what they get. AWKWARD has blanks,
# quotes and two commands in it, and if a shell ever ran them, there would be a
# file named planted. Without just the tests are pending.
#
# Tests:
#   Every recipe that takes an argument
#   version shows a tag of this project and none of its neighbour
#
# Connects to:
#   justfile - the recipes under test
#   shell.cr - runs just in a temporary folder
# ===================

require "../../spec_helper"
require "../../support/shell"

private AWKWARD = %q(a b'c"d $(touch planted); touch planted)

private GIT = <<-SH
  case "$*" in
    *"--match v[0-9]*"*) echo v1.2.3 ;;
    *) echo neighbour-v9.9.9 ;;
  esac
  SH

private def just(arguments : Array(String), & : ShellSpec::Result, String ->) : Nil
  pending!("needs just") unless Process.find_executable("just")
  ShellSpec.with_directory do |directory|
    FileUtils.cp("justfile", "#{directory}/justfile")
    ShellSpec.install("#{directory}/tools/shards", ":")
    ShellSpec.install("#{directory}/tools/git", GIT)
    {"bin/cre", "docker/demo/demo.sh"}.each { |program| ShellSpec.install("#{directory}/#{program}", %(printf '%s\\n' "$@")) }

    environment = {"PATH" => "#{directory}/tools:#{ENV["PATH"]}", "HOME" => directory}
    yield ShellSpec.run(["just"] + arguments, env: environment, chdir: directory), directory
  end
end

describe "justfile" do
  {
    ["run", AWKWARD]                            => ["run", "--db=#{AWKWARD}"],
    ["watch", AWKWARD]                          => ["watch", "--db=#{AWKWARD}"],
    ["check", AWKWARD]                          => ["check", "--db=#{AWKWARD}"],
    ["rotate", "id"]                            => ["rotate", "id", "--db=sqlite:cre.db"],
    ["rotate", AWKWARD, AWKWARD]                => ["rotate", AWKWARD, "--db=#{AWKWARD}"],
    ["secret-show", AWKWARD, AWKWARD]           => ["secret", "show", AWKWARD, "--db=#{AWKWARD}"],
    ["migrate", AWKWARD]                        => ["migrate", "--db=#{AWKWARD}"],
    ["audit-verify", AWKWARD]                   => ["audit", "verify", "--db=#{AWKWARD}"],
    ["policy-show", AWKWARD]                    => ["policy", "show", AWKWARD],
    ["export", AWKWARD, "my file.zip", AWKWARD] => ["export", "--framework=#{AWKWARD}", "--out=my file.zip", "--db=#{AWKWARD}"],
    ["tui-demo", AWKWARD]                       => ["tui-demo", "--seconds=#{AWKWARD}"],
    ["demo-cre", "audit", AWKWARD, "x y"]       => ["cre", "audit", AWKWARD, "x y"],
  }.each do |arguments, received|
    it "'just #{arguments.first}' hands on what it is given (#{arguments.size - 1}) as it is" do
      just(arguments) do |result, directory|
        result.output.lines.should eq received
        result.code.should eq 0
        File.exists?("#{directory}/planted").should be_false
      end
    end
  end

  it "takes its version from a tag of this project, not of its neighbour" do
    just(["version"]) { |result, _directory| result.output.should contain "v1.2.3" }
  end
end
