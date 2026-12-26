# ===================
# ©AngelaMos | 2026
# install_spec.cr
# ===================

require "../../spec_helper"
require "../../support/shell"

private SYSTEM_TOOLS = %w[awk basename bash cat chmod cp cut dirname du grep head id install mkdir sort uname]

private GIT = <<-SH
  for target in "$@"; do :; done
  project="$target/PROJECTS/intermediate/credential-rotation-enforcer"
  mkdir -p "$project"
  : > "$project/shard.yml"
  SH

# The tools for development do not have to work with every Crystal, so the installer may not ask for them.
private SHARDS = <<-'SH'
  case " $* " in *" --production "*) ;; *) exit 1 ;; esac
  [ "$1" = build ] || exit 0
  mkdir -p bin
  printf '#!/bin/sh\necho 0.1.0\n' > bin/cre
  chmod +x bin/cre
  SH

# Has to talk on stdout and to read its stdin, because the real one does and the installer must cope.
private APT_GET = <<-SH
  cat > /dev/null
  echo "Reading package lists..."
  tools="$(dirname "$0")"
  case "$*" in "install "*" git") cp "$tools/../git" "$tools/git" ;; esac
  SH

private class Machine
  getter home : String

  def initialize(directory : String, with_git : Bool = true, shards : String = SHARDS)
    @tools, @home = "#{directory}/tools", "#{directory}/home"
    Dir.mkdir_p(@home)
    ShellSpec.install("#{@tools}/apt-get", APT_GET)
    ShellSpec.install("#{@tools}/crystal", %(echo "Crystal 1.20.0 [stub]"))
    ShellSpec.install("#{@tools}/shards", shards)
    ShellSpec.install(with_git ? "#{@tools}/git" : "#{directory}/git", GIT)
    SYSTEM_TOOLS.each { |tool| File.symlink(Process.find_executable(tool).not_nil!, "#{@tools}/#{tool}") }
  end

  def install(arguments = [] of String, shell : String = "bash") : ShellSpec::Result
    bash(["-s", "--"] + arguments, shell, File.read("scripts/install.sh"))
  end

  def ask_login_shell(command : String) : Array(String)
    bash(["-lc", command]).output.lines
  end

  private def bash(arguments : Array(String), shell : String = "bash", input : String = "") : ShellSpec::Result
    environment = {"PATH" => @tools, "HOME" => @home, "SHELL" => "/bin/#{shell}"}
    ShellSpec.run(["#{@tools}/bash"] + arguments, env: environment, input: input, chdir: @home)
  end
end

private def on_a_machine(**options, & : Machine ->) : Nil
  ShellSpec.with_directory { |directory| yield Machine.new(directory, **options) }
end

describe "scripts/install.sh, piped into bash" do
  {"brings git along on a machine that has none" => false, "uses the git that is there" => true}.each do |outcome, with_git|
    it outcome do
      on_a_machine(with_git: with_git) do |machine|
        result = machine.install
        result.errors.should contain "cre is ready"
        result.code.should eq 0
        File::Info.executable?("#{machine.home}/.local/bin/cre").should be_true
      end
    end
  end

  it "says that it failed when a step fails" do
    on_a_machine(shards: "exit 3") do |machine|
      result = machine.install
      result.code.should_not eq 0
      result.errors.should contain "install failed"
      result.errors.should_not contain "cre is ready"
    end
  end

  {".bash_profile", ".bash_login", ".profile"}.each do |existing|
    it "lets a login shell find cre and still read its #{existing}" do
      on_a_machine do |machine|
        File.write("#{machine.home}/#{existing}", "export FROM_BEFORE=kept\n")
        machine.install.code.should eq 0
        machine.ask_login_shell(%(echo "$FROM_BEFORE"; command -v cre)).should eq ["kept", "#{machine.home}/.local/bin/cre"]
      end
    end
  end

  it "lets a login shell find cre in a home that has none of these files" do
    on_a_machine do |machine|
      machine.install.code.should eq 0
      machine.ask_login_shell("command -v cre").should eq ["#{machine.home}/.local/bin/cre"]
      Dir.children(machine.home).should contain ".profile"
    end
  end

  it "adds one line to .bashrc, however often it runs, and is not misled by a line that only mentions the directory" do
    on_a_machine do |machine|
      bashrc = "#{machine.home}/.bashrc"
      File.write(bashrc, "alias rotate='#{machine.home}/.local/bin/cre rotate'\n")
      2.times { machine.install.code.should eq 0 }

      File.read_lines(bashrc).count(%(export PATH="#{machine.home}/.local/bin:$PATH")).should eq 1
      Dir.children(machine.home).select(&.matches?(/profile|login/)).should be_empty
    end
  end

  it "takes a relative --prefix from the directory it is started in" do
    on_a_machine do |machine|
      machine.install(["--prefix", "my tools"]).code.should eq 0
      File::Info.executable?("#{machine.home}/my tools/cre").should be_true
      machine.ask_login_shell("command -v cre").should eq ["#{machine.home}/my tools/cre"]
    end
  end

  it "quotes the directory for fish" do
    on_a_machine do |machine|
      machine.install(["--prefix=my tools"], shell: "fish").code.should eq 0
      File.read("#{machine.home}/.config/fish/conf.d/cre.fish").should eq %(fish_add_path "#{machine.home}/my tools"\n)
    end
  end

  it "asks for the directory when --prefix has none" do
    on_a_machine do |machine|
      result = machine.install(["--prefix"])
      result.code.should_not eq 0
      result.errors.should contain "--prefix needs a directory"
    end
  end
end
