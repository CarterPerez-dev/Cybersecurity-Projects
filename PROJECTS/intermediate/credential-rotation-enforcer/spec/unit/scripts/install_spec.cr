# ===================
# ©AngelaMos | 2026
# install_spec.cr
# ===================

require "../../spec_helper"
require "../../support/shell"

private INSTALLER    = File.read("scripts/install.sh")
private SYSTEM_TOOLS = %w[awk basename bash cat chmod cp cut dirname du grep gzip head id install mkdir mktemp rm sed sort tar uname]

private PINNED_CRYSTAL  = INSTALLER.match!(/CRYSTAL_VERSION="([0-9.]+)"/)[1]
private PINNED_CHECKSUM = INSTALLER.scan(/CRYSTAL_SHA256="([0-9a-f]{64})"/)[{{ flag?(:aarch64) ? 1 : 0 }}][1]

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
  for word in "$@"; do
    case "$word" in
      git|pkg-config) cp "$tools/../$word" "$tools/$word" ;;
      libsqlite3-dev) : > "$tools/../libraries" ;;
    esac
  done
  SH

private CC = <<-SH
  cat > /dev/null
  [ -e "$(dirname "$0")/../libraries" ]
  SH

private CURL = <<-SH
  for target in "$@"; do :; done
  cp "$(dirname "$0")/../crystal.tar.gz" "$target"
  SH

private class Machine
  getter home : String
  getter temporary : String

  def initialize(@directory : String, *, crystal : String? = "1.20.0", with_git : Bool = true, with_pkg_config : Bool = true,
                 with_libraries : Bool = true, with_shards : Bool = true, package_manager : String = "apt-get",
                 checksum : String = PINNED_CHECKSUM, shards : String = SHARDS)
    @tools, @home, @temporary = "#{@directory}/tools", "#{@directory}/home", "#{@directory}/temporary"
    Dir.mkdir_p(@home)
    Dir.mkdir_p(@temporary)
    ShellSpec.install("#{@tools}/#{package_manager}", APT_GET)
    ShellSpec.install("#{@tools}/cc", CC)
    ShellSpec.install("#{@tools}/curl", CURL)
    ShellSpec.install("#{@tools}/sha256sum", %(echo "#{checksum}  $1"))
    ShellSpec.install(with_git ? "#{@tools}/git" : "#{@directory}/git", GIT)
    ShellSpec.install(with_pkg_config ? "#{@tools}/pkg-config" : "#{@directory}/pkg-config", "exit 0")
    File.touch("#{@directory}/libraries") if with_libraries
    install_crystal(@tools, crystal, shards) if crystal
    File.delete("#{@tools}/shards") unless with_shards
    pack_crystal(shards)
    SYSTEM_TOOLS.each { |tool| File.symlink(Process.find_executable(tool).not_nil!, "#{@tools}/#{tool}") }
  end

  def unpack_project : Nil
    Dir.mkdir_p("#{@home}/src")
    File.touch("#{@home}/shard.yml")
    File.touch("#{@home}/src/cre.cr")
  end

  def install(arguments = [] of String, shell : String = "bash") : ShellSpec::Result
    bash(["-s", "--"] + arguments, shell, INSTALLER)
  end

  def ask_login_shell(command : String) : Array(String)
    bash(["-lc", command]).output.lines
  end

  def ask_terminal(command : String) : Array(String)
    bash(["-ic", command]).output.lines
  end

  def has_libraries? : Bool
    File.exists?("#{@directory}/libraries")
  end

  def has_pkg_config? : Bool
    File.exists?("#{@tools}/pkg-config")
  end

  private def install_crystal(directory : String, version : String, shards : String) : Nil
    ShellSpec.install("#{directory}/crystal", %(echo "Crystal #{version} [stub]"))
    ShellSpec.install("#{directory}/shards", shards)
  end

  private def pack_crystal(shards : String) : Nil
    name = "crystal-#{PINNED_CRYSTAL}-1"
    install_crystal("#{@directory}/#{name}/bin", PINNED_CRYSTAL, shards)
    Process.run("tar", ["-czf", "#{@directory}/crystal.tar.gz", "-C", @directory, name]).success?.should be_true
  end

  private def bash(arguments : Array(String), shell : String = "bash", input : String = "") : ShellSpec::Result
    environment = {"PATH" => @tools, "HOME" => @home, "TMPDIR" => @temporary, "SHELL" => "/bin/#{shell}"}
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

  it "brings git along for shards when it is started in a folder that was downloaded without it" do
    on_a_machine(with_git: false, shards: "command -v git > /dev/null || exit 1\n#{SHARDS}") do |machine|
      machine.unpack_project
      result = machine.install
      result.errors.should_not contain "cloning"
      result.errors.should contain "cre is ready"
      result.code.should eq 0
    end
  end

  it "builds with the Crystal that is there" do
    on_a_machine(crystal: "1.21.0") do |machine|
      result = machine.install
      result.code.should eq 0
      result.errors.should contain "Crystal 1.21.0"
      result.errors.should_not contain "downloading"
    end
  end

  {"there is none" => nil, "it is too old" => "1.19.1"}.each do |reason, crystal|
    it "downloads Crystal for the build when #{reason}" do
      on_a_machine(crystal: crystal) do |machine|
        result = machine.install
        result.errors.should contain "downloading Crystal #{PINNED_CRYSTAL} for this build only"
        result.errors.should contain "cre is ready"
        result.code.should eq 0
      end
    end
  end

  it "downloads Crystal when the one that is there comes without shards" do
    on_a_machine(crystal: "1.21.0", with_shards: false) do |machine|
      result = machine.install
      result.errors.should contain "downloading Crystal #{PINNED_CRYSTAL} for this build only"
      result.code.should eq 0
    end
  end

  it "links the libraries of Alpine and not those of the download" do
    linked = %([ "$1" = install ] || [ "$CRYSTAL_LIBRARY_PATH" = /usr/lib ] || exit 1\n#{SHARDS})
    on_a_machine(crystal: nil, package_manager: "apk", shards: linked) do |machine|
      result = machine.install
      result.errors.should contain "cre is ready"
      result.code.should eq 0
    end
  end

  it "leaves nothing of the download behind" do
    on_a_machine(crystal: nil) do |machine|
      machine.install.code.should eq 0
      Dir.children(machine.temporary).should be_empty
    end
  end

  it "does not unpack a download that has another checksum" do
    on_a_machine(crystal: nil, checksum: "0" * 64) do |machine|
      result = machine.install
      result.code.should_not eq 0
      result.errors.should contain "does not match its checksum"
    end
  end

  it "installs the libraries that cre is linked with" do
    on_a_machine(with_libraries: false) do |machine|
      machine.install.code.should eq 0
      machine.has_libraries?.should be_true
    end
  end

  it "installs pkg-config where only that is missing" do
    on_a_machine(with_pkg_config: false) do |machine|
      machine.install.code.should eq 0
      machine.has_pkg_config?.should be_true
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

  it "lets a terminal and a login shell find cre in a home that has none of these files" do
    on_a_machine do |machine|
      machine.install.code.should eq 0
      machine.ask_terminal("command -v cre").should eq ["#{machine.home}/.local/bin/cre"]
      machine.ask_login_shell("command -v cre").should eq ["#{machine.home}/.local/bin/cre"]
      Dir.children(machine.home).select(&.starts_with?(".bash_")).should be_empty
    end
  end

  it "adds one line to .bashrc, however often it runs, and is not misled by a line that only mentions the directory" do
    on_a_machine do |machine|
      bashrc = "#{machine.home}/.bashrc"
      File.write(bashrc, "alias rotate='#{machine.home}/.local/bin/cre rotate'\n")
      2.times { machine.install.code.should eq 0 }

      File.read_lines(bashrc).count(%(export PATH="#{machine.home}/.local/bin:$PATH")).should eq 1
    end
  end

  it "names the line to add when it cannot write to .bashrc" do
    on_a_machine do |machine|
      Dir.mkdir("#{machine.home}/.bashrc")
      result = machine.install
      result.code.should eq 0
      result.errors.should contain "cannot write to #{machine.home}/.bashrc"
      result.errors.should contain %(export PATH="#{machine.home}/.local/bin:$PATH")
      machine.ask_login_shell("command -v cre").should eq ["#{machine.home}/.local/bin/cre"]
    end
  end

  it "leaves a login file alone that reads .bashrc" do
    on_a_machine do |machine|
      profile = "#{machine.home}/.bash_profile"
      File.write(profile, "[ -f ~/.bashrc ] && . ~/.bashrc\n")
      machine.install.code.should eq 0
      File.read(profile).should eq "[ -f ~/.bashrc ] && . ~/.bashrc\n"
      machine.ask_login_shell("command -v cre").should eq ["#{machine.home}/.local/bin/cre"]
    end
  end

  it "tells the user of another shell to log in again" do
    on_a_machine do |machine|
      machine.install(shell: "ksh").errors.should contain "log in again"
      File.read("#{machine.home}/.profile").should contain "#{machine.home}/.local/bin"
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
