# ===================
# ©AngelaMos | 2026
# compiled_policies_spec.cr
#
# Tests for the real binary, compiled with three policy files
#
# It is built once, in a temporary folder and under the name enforcer. The test
# about that name calls it by a relative path, because the path of the folder
# may have cre in it.
#
# Tests:
#   Every .cr file in policies/ and below is in the binary, the example as well
#   The binary works under another name than cre
#   cre run still stops in order when nobody reads its output any more
#   Ctrl+C gives the terminal back in cre watch and cre tui-demo
#   So does cre watch when the audit log fails, and it names its log file
#
# Connects to:
#   cre.cr - the program that is built
#   production.cr.example - one of the three policy files
#   cli.cr, daemon.cr (support) - give it a folder, a database, a credential
# ===================

require "file_utils"
require "../../spec_helper"
require "../../support/cli"
require "../../support/daemon"
require "../../../src/cre/tui/ansi"

private POLICIES = {
  "production.cr" => File.read("policies/production.cr.example"),
  "extra.cr"      => <<-CRYSTAL,
    require "../src/cre/policy/dsl"
    include CRE::Policy::Dsl

    policy "from-a-second-file" do
      match { |c| c.name == "x" }
      max_age 1.day
      enforce :notify_only
    end
    CRYSTAL
  "team/payments.cr" => <<-CRYSTAL,
    require "../../src/cre/policy/dsl"
    include CRE::Policy::Dsl

    policy "from-a-subfolder" do
      match { |c| c.name == "y" }
      max_age 1.day
      enforce :notify_only
    end
    CRYSTAL
}

private KEYS = {"CRE_KEK_HEX" => CliSpec::KEK_HEX, "CRE_HMAC_KEY_HEX" => CliSpec::HMAC_KEY_HEX}

private record Outcome, code : Int32, output : String

private def execute(command : String, *arguments, env = {} of String => String, chdir : String? = nil) : Outcome
  output = IO::Memory.new
  status = Process.run(command, arguments.to_a, env: env, output: output, error: output, chdir: chdir)
  Outcome.new(status.exit_code, output.to_s)
end

private def violation_recorded? : Bool
  CliSpec.with_database { |persist| return !persist.audit.of_type("policy.violation", 1).empty? }
  false
end

describe "the compiled binary" do
  tree = File.tempname("policy_build_")
  binary = "#{tree}/enforcer"

  before_all do
    Dir.mkdir_p("#{tree}/policies/team")
    FileUtils.cp_r("src", "#{tree}/src")
    POLICIES.each { |name, content| File.write("#{tree}/policies/#{name}", content) }
    build = execute("crystal", "build", "#{tree}/src/cre.cr", "-o", binary)
    fail build.output unless build.code == 0
  end

  after_all { FileUtils.rm_rf(tree) }

  it "contains every .cr file in policies/ and its subfolders, starting with the shipped example" do
    listed = execute(binary, "policy", "list").output
    POLICIES["production.cr"].scan(/^policy "([^"]+)"/m).each { |match| listed.should contain match[1] }
    listed.should contain "from-a-second-file"
    listed.should contain "from-a-subfolder"
  end

  it "works under whatever name it is installed" do
    execute("./enforcer", "version", chdir: tree).output.chomp.should eq CRE::VERSION
    execute("./enforcer", "no-such-command", chdir: tree).code.should eq 64
  end

  it "stops in order when nobody reads its output any more" do
    CliSpec.workspace do |directory|
      daemon = Process.new(binary, ["run", "--interval=1"], env: KEYS, chdir: directory, output: :pipe)
      ended = Channel(Process::Status).new(1)
      spawn { ended.send(daemon.wait) }
      daemon.output.gets.to_s.should start_with "cre running"
      daemon.output.close
      CliSpec.with_database(&.credentials.insert(DaemonSpec.credential))
      DaemonSpec.wait_until { violation_recorded? }

      daemon.terminate

      select
      when status = ended.receive
        status.exit_code.should eq 0
      when timeout(20.seconds)
        fail "still running"
      end
    ensure
      daemon.try { |process| process.terminate(graceful: false) unless process.terminated? }
    end
  end

  {"watch", "tui-demo"}.each do |command|
    it "gives the terminal back when Ctrl+C ends cre #{command}" do
      CliSpec.workspace do |directory|
        process = Process.new(binary, [command], env: KEYS, chdir: directory, output: :pipe)
        process.output.read_timeout = 20.seconds
        process.output.gets(CRE::Tui::Ansi::ENTER_ALT_SCREEN).to_s.should end_with CRE::Tui::Ansi::ENTER_ALT_SCREEN

        process.signal(Signal::INT)

        process.output.gets_to_end.should contain "#{CRE::Tui::Ansi::SHOW_CURSOR}#{CRE::Tui::Ansi::LEAVE_ALT_SCREEN}"
        process.wait.exit_code.should eq 0
      ensure
        process.try { |started| started.terminate(graceful: false) unless started.terminated? }
      end
    end
  end

  it "gives the terminal back and names its log when cre watch has to end because of the audit log" do
    CliSpec.workspace do |directory|
      CliSpec.with_database do |persist|
        persist.credentials.insert(DaemonSpec.credential)
        persist.db.exec("CREATE TRIGGER disk_full BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'disk full'); END")
      end

      result = execute(binary, "watch", env: KEYS, chdir: directory)

      result.code.should eq 2
      screen, _, afterwards = result.output.partition(CRE::Tui::Ansi::LEAVE_ALT_SCREEN)
      screen.should end_with CRE::Tui::Ansi::SHOW_CURSOR
      afterwards.should contain "cre-watch.log"
      File.read("cre-watch.log").should contain "disk full"
      result.output.should_not contain " - cre."
    end
  end
end
