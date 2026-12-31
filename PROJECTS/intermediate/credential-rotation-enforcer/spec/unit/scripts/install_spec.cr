# ===================
# ©AngelaMos | 2026
# install_spec.cr
#
# Tests for install.sh on machines that are made up of stand-ins
#
# A Machine is a temporary folder with a home and a PATH of its own, on which
# git, curl, apt-get, shards and others are small scripts, so nothing is
# downloaded or compiled. BASH_ENV makes HOME read-only there, because after
# sudo the installer can switch to the real home of whoever runs this. A test
# that installs with a BASH_ENV of its own has to keep that line.
#
# Tests:
#   Missing tools, libraries and a Crystal that works are brought along
#   A folder of somebody else is named with the command that gives it back
#   Ctrl-C and other signals end it, and nothing half done stays behind
#   The clone is updated or replaced, and the policies in it are kept
#   Each shell finds cre, or the missing line is named, also after sudo
#
# Connects to:
#   install.sh - the script under test
#   shell.cr - runs it in a temporary folder
# ===================

require "../../spec_helper"
require "../../support/shell"

private INSTALLER    = File.read("scripts/install.sh")
private SYSTEM_TOOLS = %w[awk basename bash cat chmod cp cut date dirname du grep gzip head install mkdir mktemp mv rm sed sort tar uname]
private PROJECT      = "PROJECTS/intermediate/credential-rotation-enforcer"
private CLONE        = ".cache/cre-src/#{PROJECT}"

private OF_SOMEBODY_ELSE  = "/usr"
private SOMEBODY_ELSE     = `stat -Lc %U #{OF_SOMEBODY_ELSE}`.chomp
private STOPPED_BY_CTRL_C = 130

private KEEP_HOME        = "readonly HOME\n"
private LAST_LINE        = "main </dev/null\n"
private SHOW_FOLDERS     = %(CACHE_DIR="$CACHE_DIR" CONFIG_DIR="$CONFIG_DIR" INSTALL_DIR="$INSTALL_DIR" /usr/bin/env)
private FOLDER_VARIABLES = %w[XDG_CACHE_HOME XDG_CONFIG_HOME ZDOTDIR CRYSTAL_CACHE_DIR SHARDS_CACHE_PATH]
private SETTINGS         = %w[CC CRYSTAL_PATH CRYSTAL_LIBRARY_PATH CRYSTAL_OPTS SHARDS_OPTS SHARDS_OVERRIDE]

private PINNED_CRYSTAL  = INSTALLER.match!(/CRYSTAL_VERSION="([0-9.]+)"/)[1]
private PINNED_CHECKSUM = INSTALLER.scan(/CRYSTAL_SHA256="([0-9a-f]{64})"/)[{{ flag?(:aarch64) ? 1 : 0 }}][1]

private GIT = <<-SH
  [ -d "$PWD" ] || exit 128
  [ -z "$NO_NETWORK" ] || exit 1
  case "$*" in *" pull "*) echo 0.2.0 > "$2/#{PROJECT}/version" ;; esac
  case "$NO_SPARSE_CLONES$*" in yes*" sparse-checkout "*) exit 1 ;; esac
  [ "$1" = clone ] || exit 0
  for target in "$@"; do :; done
  [ ! -e "$target" ] || exit 128
  case "$*" in *" --sparse "*) ;; *) mkdir -p "$target/PROJECTS/beginner" ;; esac
  case "$*" in *" core.autocrlf=false "*) end= ;; *) end='\\r' ;; esac
  mkdir -p "$target/.git" "$target/#{PROJECT}/src" "$target/#{PROJECT}/policies"
  cd "$target/#{PROJECT}"
  printf "name: cre$end\\n" > shard.yml
  [ -n "$WITHOUT_THE_PROJECT" ] || : > src/cre.cr
  : > shard.lock
  SH

private INTERRUPTED_GIT = GIT.sub(": > shard.lock", "kill -KILL $PPID")

private CRYSTAL = <<-SH
  [ "$1" != env ] || { echo "$CRYSTAL_PATH"; exit; }
  echo "Crystal %s [stub]"
  SH

private SHARDS = <<-'SH'
  case " $* " in *" --production "*) ;; *) exit 1 ;; esac
  case "$CC$CRYSTAL_PATH$CRYSTAL_LIBRARY_PATH$CRYSTAL_OPTS$SHARDS_OPTS$SHARDS_OVERRIDE" in *broken*) exit 1 ;; esac
  [ ! -e "$CRYSTAL_CACHE_DIR/of another" ] && [ ! -e "$SHARDS_INSTALL_PATH/of another" ] || exit 1
  [ -e shard.lock ] && [ -d "$TMPDIR" ] || exit 1
  caches="${XDG_CACHE_HOME:-$HOME/.cache}"
  if [ "$1" = install ]; then mkdir -p "${SHARDS_CACHE_PATH:-$caches/shards}" "${SHARDS_INSTALL_PATH:-lib}/db"; exit; fi
  libraries="${CRYSTAL_PATH:-lib}" programs="${SHARDS_BIN_PATH:-bin}"
  [ -d "${libraries%%:*}/db" ] || exit 1
  mkdir -p "${CRYSTAL_CACHE_DIR:-$caches/crystal}" "$programs"
  printf '#!/bin/sh\necho %s\n' "$(cat version 2> /dev/null || echo 0.1.0)" > "$programs/cre"
  chmod +x "$programs/cre"
  SH

private FAILING_SHARDS = <<-SH
  mkdir -p "$CRYSTAL_CACHE_DIR/of another" "$SHARDS_INSTALL_PATH/of another"
  exit 1
  SH

private ID      = %(case "$1" in -un\) echo owner ;; UNKNOWN\) exit 1 ;; *\) echo 1000 ;; esac)
private ROOT_ID = %(case "$1" in -un\) echo root ;; UNKNOWN\) exit 1 ;; *\) echo 0 ;; esac)
private CHOWN   = %(printf '%s\\n' "$@")

private STAT = <<-SH
  for path; do :; done
  case ":$THEIRS:$SHARED:" in *":$path:"*) echo "${OWNER:-root}"; exit ;; esac
  PATH=/usr/bin:/bin
  exec stat "$@"
  SH

private GETENT = <<-SH
  [ "$*" = "passwd newcomer" ] || exit 2
  echo "newcomer:x:1001:1001::${0%/tools/*}/newcomer:/bin/bash"
  SH

private DOAS = <<-SH
  echo "$*" >> "$(dirname "$0")/../doas.log"
  exec "$@"
  SH

private TAKES_CTRL_C_FOR_ITSELF = "trap '' INT; kill -INT 0"

private DOAS_AT_ITS_PASSWORD = DOAS.sub(%(exec "$@"), "#{TAKES_CTRL_C_FOR_ITSELF}; exit 1")

private ONLY_FOR_THE_OWNER = <<-TEXT
  cre is installed for owner only; to use it as newcomer, run the installer again without %s
    ! if a terminal of owner does not find cre, run:
  TEXT

private ZSH = <<-SH
  echo "a greeting of .zshenv"
  ZDOTDIR="$HOME/settings of zsh"
  eval "$2"
  SH

private JUST = "[ -e shard.yml ]"

private INTERRUPTED_RM = <<-SH
  kill $$
  PATH=/usr/bin:/bin
  exec rm "$@"
  SH

private STOPPING_SHARDS = <<-SH
  [ "$1" != build ] || kill -"$SIGNAL" $PPID
  SH

private CUT_OFF_COPY = %(for copy; do :; done; echo part > "$copy")

private SIGNAL_BEFORE_TRAP = <<-SH
  #{KEEP_HOME}
  trap() {
    if [ -d "${TMPDIR:-}" ]; then unset -f trap; kill -"$SIGNAL" $$; fi
    builtin trap "$@"
  }
  SH

private SEVERAL_OWNERS = <<-SH
  #{KEEP_HOME}
  [() {
    case $1:${THEIRS-}: in
      !:*) shift; ! [ "$@"; return ;;
      -[Ow]*":$2:"*) return 1 ;;
    esac
    case $1:${SHARED-}: in -O*":$2:"*) return 1 ;; esac
    builtin [ "$@"
  }
  SH

private BELONGS  = "belongs to %s; run this %s or choose another directory with --prefix"
private NAMELESS = "belongs to somebody without a name on this system; choose another directory with --prefix"

private CANNOT_INSTALL = "  x cannot write to %s; choose another directory with --prefix\nx install failed\n"

private APT_GET = <<-SH
  cat > /dev/null
  echo "Reading package lists..."
  tools="$(dirname "$0")"
  for word in "$@"; do
    case "$word" in
      git|curl|tar|gzip|pkg-config) cp "$tools/../$word" "$tools/$word" ;;
      libsqlite3-dev) : > "$tools/../libraries" ;;
    esac
  done
  SH

private CC = <<-SH
  cat > /dev/null
  [ -e "$(dirname "$0")/../libraries" ]
  SH

private APT_GET_WITH_A_BROKEN_PACKAGE = "#{APT_GET}\nexit 100"

private CURL_OF_A_SNAP = <<-SH
  write_out=200
  while [ $# -gt 1 ]; do
    case "$1" in -o) exit 23 ;; -w) write_out="$2"; shift ;; esac
    shift
  done
  cat "$(dirname "$0")/../crystal.tar.gz"
  printf %s "$write_out"
  SH

private class Machine
  getter directory : String
  getter home : String
  getter tools : String

  def initialize(@directory : String, *, crystal : String? = "1.20.0", with_git : Bool = true, with_pkg_config : Bool = true,
                 with_libraries : Bool = true, with_shards : Bool = true, doas : String? = nil, just : String? = nil,
                 missing : Array(String) = [] of String, package_manager : String = "apt-get", checksum : String = PINNED_CHECKSUM,
                 shards : String = SHARDS, id : String = ID)
    @tools, @home = "#{@directory}/tools", "#{@directory}/home"
    Dir.mkdir_p(@home)
    File.write(keep_home, KEEP_HOME)
    ShellSpec.install("#{@tools}/#{package_manager}", APT_GET)
    ShellSpec.install("#{@tools}/id", id)
    ShellSpec.install("#{@tools}/stat", STAT)
    ShellSpec.install("#{@tools}/chown", CHOWN)
    ShellSpec.install("#{@tools}/cc", CC)
    ShellSpec.install("#{@tools}/curl", CURL_OF_A_SNAP)
    ShellSpec.install("#{@tools}/getent", GETENT)
    ShellSpec.install("#{@tools}/sha256sum", %(gzip -t "$1" && echo "#{checksum}  $1"))
    ShellSpec.install(with_git ? "#{@tools}/git" : "#{@directory}/git", GIT)
    ShellSpec.install(with_pkg_config ? "#{@tools}/pkg-config" : "#{@directory}/pkg-config", "exit 0")
    File.touch("#{@directory}/libraries") if with_libraries
    install_crystal(@tools, crystal, shards) if crystal
    File.delete("#{@tools}/shards") unless with_shards
    pack_crystal(shards)
    SYSTEM_TOOLS.each { |tool| File.symlink(Process.find_executable(tool).not_nil!, "#{@tools}/#{tool}") }
    missing.each { |tool| File.rename("#{@tools}/#{tool}", "#{@directory}/#{tool}") }
    ShellSpec.install("#{@tools}/just", just) if just
    ShellSpec.install("#{@tools}/doas", doas) if doas
  end

  def unpack_project(directory : String = @home) : Nil
    Dir.mkdir_p("#{directory}/src")
    File.touch("#{directory}/shard.yml")
    File.touch("#{directory}/shard.lock")
    File.touch("#{directory}/src/cre.cr")
  end

  def install(arguments = [] of String, shell : String = "bash", settings = {} of String => String) : ShellSpec::Result
    bash(["-s", "--"] + arguments, shell, INSTALLER, settings)
  end

  def install_from(project : String, settings = {} of String => String) : ShellSpec::Result
    unpacked = File.expand_path(project, @home)
    unpack_project(unpacked)
    ShellSpec.install("#{unpacked}/scripts/install.sh", INSTALLER)
    bash(["#{project}/scripts/install.sh"], settings: settings)
  end

  def install_with_a_script_from_elsewhere(project : String) : ShellSpec::Result
    unpack_project("#{@home}/#{project}")
    File.write("#{@home}/install.sh", INSTALLER)
    bash(["-c", "cd #{project}; exec bash ../install.sh"])
  end

  def install_from_a_folder_that_is_gone : ShellSpec::Result
    bash(["-c", "mkdir gone; cd gone; rm -r ../gone; exec bash -s"], input: INSTALLER)
  end

  def install_and_interrupt_the_clone : ShellSpec::Result
    ShellSpec.install("#{@tools}/git", INTERRUPTED_GIT)
    install.tap { ShellSpec.install("#{@tools}/git", GIT) }
  end

  def install_with(tool : String, script : String) : ShellSpec::Result
    File.delete("#{@tools}/#{tool}")
    ShellSpec.install("#{@tools}/#{tool}", script)
    install
  end

  def install_and_press_ctrl_c_in_apt_get : ShellSpec::Result
    ShellSpec.install("#{@tools}/apt-get", "#{APT_GET}\n#{TAKES_CTRL_C_FOR_ITSELF}")
    install
  end

  def install_for_a_zsh_with_a_folder_of_its_own : ShellSpec::Result
    ShellSpec.install("#{@tools}/zsh", ZSH)
    install(shell: "zsh")
  end

  def run_instead_of_installing(commands : String, settings = {} of String => String, prefix : String = "tools", without : String? = nil) : Array(String)
    INSTALLER.should end_with LAST_LINE
    script = INSTALLER.rchop(LAST_LINE) + commands
    result = bash(["-c", script, "install.sh", "--prefix", prefix], settings: {"BASH_ENV" => ""}.merge(settings), without: without)
    result.code.should eq 0
    result.output.lines
  end

  def leave_to_somebody_else(folders : Array(String), variable : String = "THEIRS") : Hash(String, String)
    folders.each { |folder| Dir.mkdir_p(folder) }
    startup = "#{@directory}/several-owners"
    File.write(startup, SEVERAL_OWNERS)
    {"BASH_ENV" => startup, variable => folders.join(':')}
  end

  def run(command : String) : Array(String)
    bash(["-c", command]).output.lines
  end

  def keep_a_copy_of_the_caller(folder : String) : String
    "#{@directory}/newcomer/#{folder}/cre".tap { |path| ShellSpec.install(path, "echo an older cre") }
  end

  def ran_with_doas : Array(String)
    File.read_lines("#{@directory}/doas.log")
  end

  def add_another_cre : String
    "#{@tools}/cre".tap { |path| ShellSpec.install(path, "echo another cre") }
  end

  def ask_login_shell(command : String) : Array(String)
    bash(["-lc", command]).output.lines
  end

  def ask_terminal(command : String) : Array(String)
    bash(["-ic", command]).output.lines
  end

  def real_home : String
    bash(["-c", "unset HOME; echo ~"], settings: {"BASH_ENV" => ""}).output.chomp
  end

  def has_libraries? : Bool
    File.exists?("#{@directory}/libraries")
  end

  def has_pkg_config? : Bool
    File.exists?("#{@tools}/pkg-config")
  end

  private def install_crystal(directory : String, version : String, shards : String) : Nil
    ShellSpec.install("#{directory}/crystal", CRYSTAL % version)
    ShellSpec.install("#{directory}/shards", shards)
  end

  private def pack_crystal(shards : String) : Nil
    name = "crystal-#{PINNED_CRYSTAL}-1"
    install_crystal("#{@directory}/#{name}/bin", PINNED_CRYSTAL, shards)
    Process.run("tar", ["-czf", "#{@directory}/crystal.tar.gz", "-C", @directory, name]).success?.should be_true
  end

  private def keep_home : String
    "#{@directory}/keep-home"
  end

  private def bash(arguments : Array(String), shell : String = "bash", input : String = "", settings = {} of String => String, without : String? = nil) : ShellSpec::Result
    environment = {"PATH" => @tools, "HOME" => @home, "TMPDIR" => "#{@directory}/missing", "SHELL" => "/bin/#{shell}", "BASH_ENV" => keep_home}
    environment = environment.merge(settings)
    environment.delete(without) if without
    in_a_session_of_its_own = [Process.find_executable("setsid").not_nil!, "--wait", "#{@tools}/bash"]
    ShellSpec.run(in_a_session_of_its_own + arguments, env: environment, input: input, chdir: @home)
  end
end

private def on_a_machine(**options, & : Machine ->) : Nil
  ShellSpec.with_directory { |directory| yield Machine.new(directory, **options) }
end

private def line_for_fish(directory : String) : String
  %(contains -- "#{directory}" $PATH; or set -gx PATH "#{directory}" $PATH)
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

  {"to download Crystal" => %w[curl], "to unpack Crystal" => %w[tar gzip]}.each do |purpose, missing|
    it "brings along what it needs #{purpose}" do
      on_a_machine(crystal: nil, missing: missing) do |machine|
        result = machine.install
        result.errors.should contain "cre is ready"
        result.code.should eq 0
      end
    end
  end

  it "goes on where the package manager cannot configure some other package" do
    on_a_machine(crystal: nil, with_git: false, with_libraries: false, missing: %w[curl tar gzip]) do |machine|
      machine.unpack_project
      result = machine.install_with("apt-get", APT_GET_WITH_A_BROKEN_PACKAGE)
      result.errors.should contain "cre is ready"
      result.code.should eq 0
    end
  end

  {"tar and gzip" => "install them", "git" => "install it"}.each do |missing, advice|
    it "says so when it can neither find nor install #{missing}" do
      on_a_machine(crystal: nil, missing: missing.split(" and ")) do |machine|
        machine.unpack_project
        result = machine.install_with("apt-get", "exit 100")
        result.code.should eq 1
        result.errors.should contain "  x could not install #{missing}; #{advice} then re-run\n"
      end
    end
  end

  it "takes a Crystal of its own when the one that is there fails" do
    on_a_machine(just: JUST) do |machine|
      result = machine.install_with("shards", FAILING_SHARDS)
      result.errors.should contain "  ! the build with your Crystal failed; trying again with one for this build only\n"
      result.errors.should contain "cre is ready"
      result.errors.should_not contain "dev commands"
      result.code.should eq 0
    end
  end

  SETTINGS.each do |setting|
    it "takes a Crystal of its own when #{setting} breaks the one that is there" do
      on_a_machine do |machine|
        result = machine.install(settings: {setting => "broken"})
        result.errors.should contain "trying again with one for this build only"
        result.code.should eq 0
      end
    end
  end

  it "gives up when its own Crystal fails as well" do
    on_a_machine(shards: FAILING_SHARDS) do |machine|
      result = machine.install
      result.code.should eq 1
      result.errors.should end_with "  x the build failed\nx install failed\n"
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

  it "leaves nothing but the clone behind" do
    on_a_machine(crystal: nil) do |machine|
      machine.install.code.should eq 0
      Dir.children("#{machine.home}/.cache").should eq ["cre-src"]
    end
  end

  {"USER" => "", "SUDO_USER" => " after sudo"}.each do |variable, situation|
    it "takes a relative cache folder from where it starts#{situation}" do
      on_a_machine do |machine|
        machine.install(settings: {"XDG_CACHE_HOME" => "cache", variable => "newcomer"}).code.should eq 0
        Dir.children("#{machine.home}/cache").should eq ["cre-src"]
      end
    end
  end

  it "names a cache folder that it cannot write to" do
    on_a_machine do |machine|
      File.touch("#{machine.home}/.cache")
      result = machine.install
      result.code.should eq 1
      result.errors.should contain "cannot write to #{machine.home}/.cache; give the folder back"
    end
  end

  {
    "one for the program"                       => {"root", %w[.local], "root", "sudo", %w[.local]},
    "one for the build"                         => {"root", %w[.cache], "root", "sudo", %w[.cache]},
    "one with others in it"                     => {"root", %w[.local .local/bin .cache .cache/shards], "root", "sudo", %w[.local .cache]},
    "every folder that it needs"                => {"root", %w[.cache/cre-src .cache/crystal .cache/shards .local/bin], "root", "doas", %w[.local/bin .cache/shards .cache/crystal .cache/cre-src]},
    "one inside of the clone, where git writes" => {"root", %w[.cache/cre-src/.git/objects/.theirs], "somebody else", "sudo", %w[.cache/cre-src]},
    "one of somebody without a name"            => {"UNKNOWN", %w[.local], "somebody else", "sudo", %w[.local]},
    "one that nobody here can give back"        => {"root", %w[.local], "root", "as root:", %w[.local]},
  }.each do |what, (owner, theirs, whose, tool, needed)|
    it "asks in one command for the folders of the home that it needs back: #{what}" do
      on_a_machine do |machine|
        home = "#{machine.directory}/my home"
        %w[cre-src crystal shards].each { |folder| Dir.mkdir_p("#{home}/.cache/#{folder}") }
        ShellSpec.install("#{machine.tools}/#{tool}", DOAS) unless tool == "as root:"
        settings = machine.leave_to_somebody_else(theirs.map { |folder| "#{home}/#{folder}" })
        result = machine.install(settings: settings.merge({"HOME" => home, "OWNER" => owner}))
        result.code.should eq 1

        asked = "  x parts of your home belong to #{whose}. Run this installer again after:  #{tool} "
        result.errors.should contain asked
        command = result.errors.partition(asked).last.lines.first
        machine.run(command).should eq ["-R", "owner"] + needed.map { |folder| "#{home}/#{folder}" }
      end
    end
  end

  {
    "its own clone, when it is started in another one" => {".cache/cre-src", "THEIRS", "project"},
    "what others leave in the clone"                   => {"#{CLONE}/bin", "THEIRS", nil},
    "a neighbor in the cache"                          => {".cache/other", "THEIRS", nil},
    "a folder that others share with it"               => {".cache", "SHARED", nil},
    "a folder in the clone that others share with it"  => {".cache/cre-src/.git/objects", "SHARED", nil},
  }.each do |what, (folder, variable, project)|
    it "is not stopped by #{what}" do
      on_a_machine do |machine|
        machine.unpack_project("#{machine.home}/#{CLONE}")
        git = "#{machine.home}/.cache/cre-src/.git"
        Dir.mkdir(git)
        File.write("#{git}/read-only", "", perm: 0o400)
        File.symlink(OF_SOMEBODY_ELSE, "#{git}/link")
        settings = machine.leave_to_somebody_else(["#{machine.home}/#{folder}"], variable)
        result = project ? machine.install_from(project, settings) : machine.install(settings: settings)
        result.code.should eq 0
      end
    end
  end

  it "does not name a link, because chown does not follow it" do
    on_a_machine do |machine|
      link = "#{machine.home}/.local"
      File.symlink(machine.tools, link)
      result = machine.install(settings: machine.leave_to_somebody_else([link]))
      result.code.should eq 1
      result.errors.should contain CANNOT_INSTALL % "#{link}/bin"
    end
  end

  it "tells nobody to use sudo because the home is not theirs" do
    on_a_machine do |machine|
      result = machine.install(settings: machine.leave_to_somebody_else([machine.home]))
      result.code.should eq 1
      result.errors.should contain CANNOT_INSTALL % "#{machine.home}/.local/bin"
    end
  end

  it "cleans up even when it is stopped twice" do
    on_a_machine do |machine|
      machine.unpack_project
      machine.install_with("rm", INTERRUPTED_RM).code.should eq 0
      Dir.children("#{machine.home}/.cache").should be_empty
    end
  end

  {"HUP" => 129, "INT" => STOPPED_BY_CTRL_C, "TERM" => 143}.each do |signal, code|
    it "cleans up when SIG#{signal} comes twice in a row" do
      on_a_machine(shards: STOPPING_SHARDS) do |machine|
        machine.unpack_project
        startup = "#{machine.home}/signal"
        File.write(startup, SIGNAL_BEFORE_TRAP)
        machine.install(settings: {"SIGNAL" => signal, "BASH_ENV" => startup}).code.should eq code
        Dir.children("#{machine.home}/.cache").should be_empty
      end
    end
  end

  it "starts no clone after a Ctrl-C that apt-get takes for itself" do
    on_a_machine(with_git: false) do |machine|
      machine.install_and_press_ctrl_c_in_apt_get.code.should eq STOPPED_BY_CTRL_C
      Dir.children("#{machine.home}/.cache").should be_empty
    end
  end

  it "installs nothing after a Ctrl-C while cre is compiled" do
    on_a_machine(shards: "#{SHARDS}\n#{TAKES_CTRL_C_FOR_ITSELF}") do |machine|
      machine.install.code.should eq STOPPED_BY_CTRL_C
      Dir.exists?("#{machine.home}/.local").should be_false
    end
  end

  {"git" => {false, true}, "the libraries" => {true, false}}.each do |packages, (with_git, with_libraries)|
    it "ends with the first Ctrl-C at the password for #{packages}" do
      on_a_machine(with_git: with_git, with_libraries: with_libraries, doas: DOAS_AT_ITS_PASSWORD) do |machine|
        machine.install.code.should eq STOPPED_BY_CTRL_C
        machine.ran_with_doas.should eq ["apt-get update -y"]
      end
    end
  end

  it "names the just recipes to those who have a Crystal for them" do
    on_a_machine(just: JUST) do |machine|
      machine.install.errors.should contain "cd #{machine.home}/#{CLONE} && just"
    end
    on_a_machine(crystal: nil, just: JUST) do |machine|
      machine.install.errors.should_not contain "dev commands"
    end
  end

  it "does not name the recipes where just cannot read them" do
    on_a_machine(just: "exit 1") do |machine|
      machine.install.errors.should_not contain "dev commands"
    end
  end

  it "installs packages with doas where there is no sudo" do
    on_a_machine(with_libraries: false, doas: DOAS) do |machine|
      machine.install.code.should eq 0
      machine.ran_with_doas.should contain "apt-get update -y"
      machine.has_libraries?.should be_true
    end
  end

  it "builds what is new in the repository when it updates the clone" do
    on_a_machine do |machine|
      {"0.1.0", "0.2.0"}.each { |version| machine.install.errors.should contain "+ cre #{version}\n" }
    end
  end

  it "builds the clone as it is when it cannot update it" do
    on_a_machine do |machine|
      machine.install.code.should eq 0
      result = machine.install(settings: {"NO_NETWORK" => "yes"})
      result.code.should eq 0
      result.errors.should contain "pull failed; using existing clone"
    end
  end

  it "says so when the repository does not hold the project" do
    on_a_machine do |machine|
      result = machine.install(settings: {"WITHOUT_THE_PROJECT" => "yes"})
      result.code.should eq 1
      result.errors.should contain "/Cybersecurity-Projects.git has no #{PROJECT}\n"
    end
  end

  it "clones again after a clone that was interrupted" do
    on_a_machine do |machine|
      machine.install_and_interrupt_the_clone.code.should_not eq 0
      machine.install.code.should eq 0
      Dir.children("#{machine.home}/.cache/cre-src/PROJECTS").should eq ["intermediate"]
    end
  end

  {"" => "a part of the repository", "yes" => "all of it"}.each do |only_whole_clones, cloned|
    it "gets the line ends of the repository when it clones #{cloned}" do
      on_a_machine do |machine|
        machine.install(settings: {"NO_SPARSE_CLONES" => only_whole_clones}).code.should eq 0
        File.read("#{machine.home}/#{CLONE}/shard.yml").should eq "name: cre\n"
      end
    end
  end

  it "clones again when the clone does not hold the project" do
    on_a_machine do |machine|
      Dir.mkdir_p("#{machine.home}/.cache/cre-src/.git")
      machine.install.code.should eq 0
    end
  end

  {"updates the clone" => nil, "has to clone again" => "shard.yml"}.each do |outcome, lost|
    it "keeps the policies that a user has put into the clone when it #{outcome}" do
      on_a_machine do |machine|
        machine.install.code.should eq 0
        policies = "#{machine.home}/#{CLONE}/policies"
        File.write("#{policies}/production.cr", "policy \"mine\"\n")
        File.delete("#{machine.home}/#{CLONE}/#{lost}") if lost

        machine.install.code.should eq 0
        File.read("#{policies}/production.cr").should eq "policy \"mine\"\n"
        Dir.glob("#{machine.home}/.cache/cre-src.*").size.should eq(lost ? 1 : 0)
      end
    end
  end

  it "keeps the clone of a user when it cannot clone, and when it cannot copy a policy" do
    on_a_machine do |machine|
      policy = "#{machine.home}/#{CLONE}/policies/production.cr"
      Dir.mkdir_p(File.dirname(policy))
      File.touch(policy)
      machine.install_and_interrupt_the_clone.code.should_not eq 0
      File.exists?(policy).should be_true

      result = machine.install_with("cp", "exit 1")
      result.code.should eq 1
      result.errors.should contain "cannot copy your policy #{policy} into the new clone"
      File.exists?(policy).should be_true
    end
  end

  it "keeps a clone in which it does not find the project, with the work in it" do
    on_a_machine do |machine|
      clone = "#{machine.home}/.cache/cre-src"
      Dir.mkdir_p("#{clone}/#{PROJECT}")
      File.write("#{clone}/#{PROJECT}/mine.cr", "mine")
      result = machine.install
      result.code.should eq 0
      kept = Dir.glob("#{clone}.*").first
      result.errors.should contain "#{clone} is incomplete or was changed. It is kept as #{kept}, and a new clone takes its place\n"
      File.read("#{kept}/#{PROJECT}/mine.cr").should eq "mine"
    end
  end

  it "builds the project it belongs to, wherever CDPATH leads, and writes nothing into it" do
    on_a_machine do |machine|
      result = machine.install_from("project", {"CDPATH" => "."})
      result.errors.should_not contain "cloning"
      result.code.should eq 0
      Dir.children("#{machine.home}/project").sort!.should eq %w[scripts shard.lock shard.yml src]
    end
  end

  it "builds the project that it is started in, wherever the script lies" do
    on_a_machine do |machine|
      result = machine.install_with_a_script_from_elsewhere("project")
      result.errors.should_not contain "cloning"
      result.code.should eq 0
    end
  end

  it "clones although the folder that it is started in is gone" do
    on_a_machine do |machine|
      machine.install_from_a_folder_that_is_gone.code.should eq 0
      Dir.exists?("#{machine.home}/#{CLONE}").should be_true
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

  {
    "the new one does not start" => {"shards", SHARDS.sub("echo %s", "exit 126; echo %s"), "the new cre does not start, so it was not installed"},
    "it cannot be copied"        => {"install", "#{CUT_OFF_COPY}; exit 1", "/.local/bin; choose another directory"},
    "the copying is interrupted" => {"install", "#{CUT_OFF_COPY}; kill $PPID", "install failed"},
  }.each do |problem, (tool, script, reason)|
    it "keeps the cre that works when #{problem}" do
      on_a_machine do |machine|
        machine.install.code.should eq 0
        result = machine.install_with(tool, script)
        result.code.should_not eq 0
        result.errors.should contain reason
        Dir.children("#{machine.home}/.local/bin").should eq ["cre"]
        machine.ask_login_shell("cre").should eq ["0.1.0"]
      end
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
      line = %(export PATH="#{machine.home}/.local/bin:$PATH")
      result.errors.should contain "cannot write to #{machine.home}/.bashrc. Add this line to it yourself:  #{line}"
      result.errors.should contain "add that line and open a new one"
      machine.ask_login_shell("command -v cre").should eq ["#{machine.home}/.local/bin/cre"]
    end
  end

  {"bash" => {[".bashrc", ".profile"], "open a new one"}, "ksh" => {[".profile"], "log in again"}}.each do |shell, (files, next_step)|
    it "says what is left to do when it can write to no file that #{shell} reads" do
      on_a_machine do |machine|
        files.each { |file| Dir.mkdir("#{machine.home}/#{file}") }
        result = machine.install(shell: shell)
        result.code.should eq 0
        result.errors.scan("Add this line to it yourself").size.should eq files.size
        result.errors.should contain "yet; add that line and #{next_step}, or run:"
      end
    end
  end

  it "names the line for fish when it cannot write to its folder" do
    on_a_machine do |machine|
      File.touch("#{machine.home}/.config")
      result = machine.install(shell: "fish")
      result.code.should eq 0
      line = line_for_fish("#{machine.home}/.local/bin")
      result.errors.should contain "cannot write to #{machine.home}/.config/fish/conf.d/cre.fish. Add this line to it yourself:  #{line}\n"
      result.errors.should contain "yet; add that line and open a new one, or run:"
    end
  end

  {"zsh" => {"ZDOTDIR", ".zshrc"}, "fish" => {"XDG_CONFIG_HOME", "fish/conf.d/cre.fish"}}.each do |shell, (setting, file)|
    it "writes to the folder that #{shell} reads when #{setting} is set" do
      on_a_machine do |machine|
        folder = "#{machine.home}/settings"
        Dir.mkdir(folder)
        machine.install(shell: shell, settings: {setting => folder}).code.should eq 0
        File.read("#{folder}/#{file}").should contain "#{machine.home}/.local/bin"
      end
    end
  end

  it "asks zsh for a folder that zsh does not export" do
    on_a_machine do |machine|
      Dir.mkdir("#{machine.home}/settings of zsh")
      machine.install_for_a_zsh_with_a_folder_of_its_own.code.should eq 0
      File.read("#{machine.home}/settings of zsh/.zshrc").should contain "#{machine.home}/.local/bin"
    end
  end

  {"SUDO_USER" => "sudo", "DOAS_USER" => "doas"}.each do |variable, tool|
    it "puts nothing into a home that #{tool} kept" do
      pending!("needs a home of somebody else") if LibC.getuid == 0
      on_a_machine do |machine|
        {[] of String, ["--prefix=~"]}.each do |arguments|
          result = machine.install(arguments, settings: {"HOME" => OF_SOMEBODY_ELSE, variable => "newcomer"})
          result.code.should eq 1
          result.errors.should contain "run this as newcomer, without #{tool}; it asks"
          Dir.children(machine.home).should be_empty
        end
      end
    end
  end

  {
    {"root", "sudo", "USER"}         => BELONGS % {"root", "with sudo"},
    {"root", "doas", "USER"}         => BELONGS % {"root", "with doas"},
    {"root", "neither", "USER"}      => BELONGS % {"root", "as root"},
    {"deploy", "sudo", "USER"}       => BELONGS % {"deploy", "with sudo -u deploy"},
    {"deploy", "neither", "USER"}    => BELONGS % {"deploy", "as deploy"},
    {"deploy", "sudo", "SUDO_USER"}  => BELONGS % {"deploy", "with sudo -u deploy"},
    {"deploy", "doas", "DOAS_USER"}  => BELONGS % {"deploy", "with doas -u deploy"},
    {"UNKNOWN", "sudo", "USER"}      => NAMELESS,
    {"UNKNOWN", "sudo", "SUDO_USER"} => NAMELESS,
  }.each do |(owner, tool, variable), who|
    it "says at once who can write to a folder of #{owner} when there is #{tool} and #{variable} is newcomer" do
      on_a_machine(id: variable == "USER" ? ID : ROOT_ID) do |machine|
        ShellSpec.install("#{machine.tools}/#{tool}", DOAS)
        settings = machine.leave_to_somebody_else(["#{machine.directory}/theirs"])
        settings = settings.merge({"OWNER" => owner, variable => "newcomer"})
        result = machine.install(["--prefix", "#{machine.directory}/theirs/new"], settings: settings)
        result.code.should eq 1
        result.errors.should end_with "  x #{machine.directory}/theirs/new #{who}\nx install failed\n"
        Dir.children(machine.home).should be_empty
      end
    end
  end

  {"SUDO_USER" => "sudo", "DOAS_USER" => "doas"}.each do |variable, tool|
    it "asks whoever used #{tool} for a folder of their own to do without it" do
      on_a_machine(id: ROOT_ID) do |machine|
        settings = machine.leave_to_somebody_else(["#{machine.directory}/theirs"])
        settings = settings.merge({"OWNER" => "newcomer", variable => "newcomer"})
        result = machine.install(["--prefix", "#{machine.directory}/theirs/new"], settings: settings)
        result.code.should eq 1
        result.errors.should start_with "  x run this as newcomer, without #{tool}; it asks"
      end
    end
  end

  {
    "sudo kept the home"         => {"SUDO_USER", true},
    "doas kept the home"         => {"DOAS_USER", true},
    "sudo kept the folders only" => {"SUDO_USER", false},
    "su kept the folders only"   => {"USER", false},
  }.each do |situation, (variable, kept_home)|
    it "lets root use the folders of its own home when #{situation}" do
      pending!("needs a folder of somebody else") if LibC.getuid == 0
      on_a_machine(id: ROOT_ID) do |machine|
        folders = FOLDER_VARIABLES.to_h { |name| {name, "#{OF_SOMEBODY_ELSE}/not/there/yet"} }
        folders["HOME"] = OF_SOMEBODY_ELSE if kept_home
        shown = machine.run_instead_of_installing(SHOW_FOLDERS, folders.merge({variable => "newcomer"}))
        home = kept_home ? machine.real_home : machine.home
        {"HOME=#{home}", "CACHE_DIR=#{home}/.cache", "CONFIG_DIR=#{home}/.config"}.each { |line| shown.should contain line }
        shown.join('\n').should_not contain "/not/there/yet"
      end
    end
  end

  {"SUDO_USER" => ROOT_ID, "USER" => ID}.each do |variable, id|
    it "names the owner of a folder that a link leads to when #{variable} is set" do
      pending!("needs a folder of somebody else") if LibC.getuid == 0
      on_a_machine(id: id) do |machine|
        link = "#{machine.directory}/link"
        File.symlink(OF_SOMEBODY_ELSE, link)
        result = machine.install(["--prefix", link], settings: {variable => "newcomer"})
        result.code.should eq 1
        result.errors.should contain "  x #{link} belongs to #{SOMEBODY_ELSE}; run this "
      end
    end
  end

  {"HOME" => "HOME is not set", nil => "HOME is empty"}.each do |without, situation|
    it "finds the home when #{situation}" do
      on_a_machine do |machine|
        shown = machine.run_instead_of_installing(SHOW_FOLDERS, {"HOME" => ""}, prefix: "~", without: without)
        {"HOME", "INSTALL_DIR"}.each { |name| shown.should contain "#{name}=#{machine.real_home}" }
        shown.should contain "CACHE_DIR=#{machine.real_home}/.cache"
      end
    end
  end

  {"SUDO_USER" => "they are its own", "USER" => "there was no sudo"}.each do |variable, situation|
    it "uses the folders in the environment when #{situation}" do
      on_a_machine do |machine|
        home = variable == "USER" ? OF_SOMEBODY_ELSE : machine.home
        folders = FOLDER_VARIABLES.to_h { |name| {name, "#{home}/not/there/yet"} }
        shown = machine.run_instead_of_installing(SHOW_FOLDERS, folders.merge({"HOME" => home, variable => "newcomer"}))
        {"HOME=#{home}", "CACHE_DIR=#{home}/not/there/yet", "CONFIG_DIR=#{home}/not/there/yet"}.each { |line| shown.should contain line }
        folders.each { |name, folder| shown.should contain "#{name}=#{folder}" }
      end
    end
  end

  {"opens a folder for everybody" => {ROOT_ID, 0o755}, "keeps a folder of another user closed" => {ID, 0o700}}.each do |outcome, (id, mode)|
    it "#{outcome} when files are closed to others by default" do
      on_a_machine(id: id) do |machine|
        startup = "#{machine.directory}/strict"
        File.write(startup, "#{KEEP_HOME}umask 077\n")
        machine.install(["--prefix", "#{machine.directory}/tools of all/bin"], settings: {"BASH_ENV" => startup}).code.should eq 0
        {"tools of all", "tools of all/bin"}.each do |folder|
          File.info("#{machine.directory}/#{folder}").permissions.value.should eq mode
        end
      end
    end
  end

  {
    {"SUDO_USER", "newcomer", "home/bin"}  => ONLY_FOR_THE_OWNER % "sudo",
    {"DOAS_USER", "newcomer", "home/bin"}  => ONLY_FOR_THE_OWNER % "doas",
    {"SUDO_USER", "newcomer", "home"}      => ONLY_FOR_THE_OWNER % "sudo",
    {"SUDO_USER", "newcomer", "everybody"} => "if your terminal does not find cre, run:",
    {"SUDO_USER", "owner", "home/bin"}     => "this terminal does not find cre yet; open a new one, or run:",
  }.each do |(variable, caller, folder), hint|
    it "says who finds cre in #{folder} when #{variable} is #{caller}" do
      on_a_machine do |machine|
        folder = "#{machine.directory}/#{folder}"
        result = machine.install(["--prefix", folder], settings: {variable => caller})
        result.code.should eq 0
        result.errors.should contain %(  cre is ready.\n\n  ! #{hint}\n\n      export PATH="#{folder}:$PATH"\n)
      end
    end
  end

  it "names an older cre after sudo" do
    on_a_machine do |machine|
      older = machine.add_another_cre
      result = machine.install(["--prefix", "bin"], settings: {"SUDO_USER" => "newcomer"})
      result.errors.should contain "find cre or still runs #{older}, run:\n"
    end
  end

  {
    {ROOT_ID, "SUDO_USER", "newcomer", "tools", ".local/bin"}               => true,
    {ROOT_ID, "DOAS_USER", "newcomer", "tools", ".cre/bin"}                 => true,
    {ROOT_ID, "SUDO_USER", "newcomer", "tools", "bin"}                      => false,
    {ROOT_ID, "SUDO_USER", "newcomer", "newcomer/.local/bin", ".local/bin"} => false,
    {ROOT_ID, "SUDO_USER", "newcomer", "home/bin", ".local/bin"}            => false,
    {ID, "SUDO_USER", "newcomer", "tools", ".local/bin"}                    => false,
    {ROOT_ID, "SUDO_USER", "stranger", "tools", ".local/bin"}               => false,
    {ROOT_ID, "USER", "newcomer", "tools", ".local/bin"}                    => false,
  }.each do |(id, variable, caller, folder, copy), is_named|
    user = id == ROOT_ID ? "root" : "another user"
    it "#{is_named ? "names" : "does not name"} the cre in #{copy} of newcomer when #{variable} is #{caller} and #{user} installs into #{folder}" do
      on_a_machine(id: id) do |machine|
        older = machine.keep_a_copy_of_the_caller(copy)
        result = machine.install(["--prefix", "#{machine.directory}/#{folder}"], settings: {variable => caller})
        result.code.should eq 0
        hint = "  cre is ready.\n\n  ! if your terminal still runs #{older}, delete that file\n"
        result.errors.includes?(hint).should eq is_named
        result.errors.includes?("delete that file\n").should eq is_named
      end
    end
  end

  it "keeps a folder that others can change off the PATH of root" do
    on_a_machine(id: ROOT_ID) do |machine|
      folder = "#{machine.directory}/for everybody"
      line = %(export PATH="#{folder}:$PATH"\n)
      result = machine.install(["--prefix", folder])
      result.code.should eq 0
      if LibC.getuid == 0
        File.read("#{machine.home}/.bashrc").should contain line
      else
        result.errors.should contain "  ! this terminal does not find cre yet; add #{folder} to the PATH of whoever uses it, or run:\n\n      #{line}"
        Dir.children(machine.home).should eq [".cache"]
        machine.run_instead_of_installing("others_can_change() { return 1; }\nwire_path", prefix: "/opt/tools")
        File.read("#{machine.home}/.bashrc").should contain %(export PATH="/opt/tools:$PATH")
      end
    end
  end

  {"SUDO_USER", "DOAS_USER"}.each do |variable|
    it "sends nobody into a clone of root when #{variable} is set" do
      on_a_machine(id: ROOT_ID, just: JUST) do |machine|
        result = machine.install(settings: {variable => "newcomer"})
        result.code.should eq 0
        result.errors.should contain "your own policies:   section 4 of CONFIGURATION.md"
        result.errors.should_not contain "dev commands"
      end
    end
  end

  it "sends somebody who used sudo into a clone of their own" do
    on_a_machine(id: ROOT_ID, just: JUST) do |machine|
      project = "#{machine.directory}/project"
      result = machine.install_from(project, {"SUDO_USER" => "newcomer"})
      result.code.should eq 0
      result.errors.should contain "your own policies:   put them in #{project}/policies\n"
      result.errors.should contain "cd #{project} && just"
    end
  end

  {
    "root itself"                       => {ROOT_ID, "USER", "root"},
    "root after a sudo of root"         => {ROOT_ID, "SUDO_USER", "root"},
    "another user than root after sudo" => {ID, "SUDO_USER", "newcomer"},
  }.each do |reader, (id, variable, caller)|
    it "sends #{reader} into the clone" do
      on_a_machine(id: id, just: JUST) do |machine|
        machine.install(settings: {variable => caller}).errors.should contain "cd #{machine.home}/#{CLONE} && just"
      end
    end
  end

  it "says which cre a terminal runs when there is another one" do
    on_a_machine do |machine|
      another = machine.add_another_cre
      result = machine.install
      result.errors.should contain "typing cre in this terminal still runs #{another}; open a new one, and delete that file if it runs there too, or run:"
      result.errors.should_not contain "existing install"

      result = machine.install(settings: {"PATH" => "#{File.dirname(another)}:#{machine.home}/.local/bin"})
      result.errors.should contain "existing install at #{machine.home}/.local/bin/cre, updating"
      result.errors.should contain "#{another} comes first on your PATH"
      result.errors.should_not contain "export PATH="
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

  %w[sh ash dash ksh93 mksh].each do |shell|
    it "tells the user of #{shell} to log in again" do
      on_a_machine do |machine|
        machine.install(shell: shell).errors.should contain "this terminal does not find cre yet; log in again, or run:"
        File.read("#{machine.home}/.profile").should contain "#{machine.home}/.local/bin"
      end
    end
  end

  it "leaves the settings of other shells to their user" do
    on_a_machine do |machine|
      result = machine.install(shell: "tcsh")
      result.code.should eq 0
      result.errors.should contain "  ! add #{machine.home}/.local/bin to the front of the PATH in the settings of tcsh yourself\n"
      result.errors.should_not contain "export PATH="
      Dir.children(machine.home).sort!.should eq [".cache", ".local"]
    end
  end

  it "takes a relative --prefix from the directory it is started in" do
    on_a_machine do |machine|
      machine.install(["--prefix", "my tools"]).code.should eq 0
      File::Info.executable?("#{machine.home}/my tools/cre").should be_true
      machine.ask_login_shell("command -v cre").should eq ["#{machine.home}/my tools/cre"]
    end
  end

  {"file" => "cannot write to %s", "folder" => "%s/cre is a folder"}.each do |directory, problem|
    it "names a --prefix that is of no use: #{problem % "..."}" do
      on_a_machine do |machine|
        Dir.mkdir_p("#{machine.home}/folder/cre")
        File.touch("#{machine.home}/file")
        result = machine.install(["--prefix", directory])
        result.code.should eq 1
        result.errors.should contain "#{problem % "#{machine.home}/#{directory}"}; choose another directory"
        Dir.children("#{machine.home}/folder/cre").should be_empty
        Dir.exists?("#{machine.home}/.cache").should be_false
      end
    end
  end

  it "adds nothing to a PATH that has the directory" do
    on_a_machine do |machine|
      result = machine.install(["--prefix", machine.tools])
      result.code.should eq 0
      result.errors.should contain "#{machine.tools} already on PATH"
      result.errors.should_not contain "still runs"
      File.exists?("#{machine.home}/.bashrc").should be_false
    end
  end

  it "quotes the directory for fish" do
    on_a_machine do |machine|
      machine.install(["--prefix=my tools"], shell: "fish").code.should eq 0
      File.read("#{machine.home}/.config/fish/conf.d/cre.fish").should eq "#{line_for_fish("#{machine.home}/my tools")}\n"
    end
  end

  {"~" => "cre", "~/tools" => "tools/cre"}.each do |directory, installed|
    it "looks for --prefix=#{directory} in the home directory" do
      on_a_machine do |machine|
        machine.install(["--prefix=#{directory}"]).code.should eq 0
        machine.ask_login_shell("command -v cre").should eq ["#{machine.home}/#{installed}"]
      end
    end
  end

  it "adds no second line for a slash at the end of --prefix" do
    on_a_machine do |machine|
      ["bin", "bin/"].each { |directory| machine.install(["--prefix", directory]).code.should eq 0 }
      File.read_lines("#{machine.home}/.bashrc").count(&.starts_with?("export PATH=")).should eq 1
    end
  end

  {["--prefix"], ["--prefix", ""], ["--prefix="]}.each do |arguments|
    it "asks for the directory when it gets none with #{arguments}" do
      on_a_machine do |machine|
        result = machine.install(arguments)
        result.code.should eq 1
        result.errors.should contain "--prefix needs a directory"
      end
    end
  end
end
