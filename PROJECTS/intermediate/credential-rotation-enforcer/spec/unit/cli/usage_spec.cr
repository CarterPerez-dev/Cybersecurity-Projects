# ===================
# ©AngelaMos | 2026
# usage_spec.cr
#
# Tests that the help and the guides describe cre as it is
#
# The guides are README.md, CONFIGURATION.md and everything in learn/. They are
# read as text, so a renamed option or variable fails here until they follow. A
# new command has to be added to COMMANDS.
#
# Tests:
#   Every command answers --help with its own usage and exit code 0
#   The usage text names only options that a command takes
#   Each cre command line in a guide exists and takes the options it is given
#   CONFIGURATION.md names every variable that cre reads, and no guide another
#
# Connects to:
#   cli.cr (src) - USAGE, and the help of each command
#   docker-compose.yml - reads the CRE_DEMO_ variables that the guides name
# ===================

require "../../spec_helper"
require "../../support/cli"

private OPTION   = /--[a-z][a-z-]*/
private VARIABLE = /\b(?:CRE|AWS|VAULT|GITHUB|TELEGRAM|DATABASE)_[A-Z_]+\b/
private GUIDES   = ["README.md", "CONFIGURATION.md"] + Dir.glob("learn/*.md")

private COMMANDS = {
  "run", "watch", "check", "rotate", "secret show", "policy list", "policy show", "export", "audit verify",
  "audit public-key", "verify-bundle", "migrate", "demo", "tui-demo", "version",
}

private def help_of(command : String) : String
  result = CliSpec.run(command.split << "--help")
  result.output.should start_with "Usage: cre #{command}"
  result.code.should eq 0
  result.output
end

private def options_in(text : String) : Array(String)
  text.scan(OPTION).map(&.[0])
end

describe "the help of cre" do
  it "names only options that a command takes" do
    accepted = COMMANDS.to_a.flat_map { |command| options_in(help_of(command)) }
    (options_in(CRE::Cli::USAGE) - accepted).should be_empty
  end

  it "names the commands that take --output" do
    COMMANDS.select { |command| help_of(command).includes?("--output") }.should eq ["check", "policy list"]
    CRE::Cli::USAGE.should match /--output\S+ +.*check and policy list/
  end

  it "says which options 'cre policy list' takes" do
    CliSpec.run("policy", "list", "--help").code.should eq 0
    CliSpec.run("policy", "--help").output.should contain "--output"
  end
end

describe "the guides" do
  it "show only command lines that cre understands" do
    options = COMMANDS.to_a.to_h { |command| {command, options_in(help_of(command))} }
    wrong = [] of String
    GUIDES.each do |path|
      File.read(path).scan(/(?:^|`)(?:\$ )?(?:\.\/bin\/)?cre ([^`\n#|]+)/m) do |match|
        words = match[1].split
        command = words.take_while(&.matches?(/\A[a-z][a-z-]*\z/)).join(' ')
        next if command.empty?
        known = options[command]?
        wrong << "#{path}: #{match[1]}" if known.nil? || !(options_in(match[1]) - known).empty?
      end
    end
    wrong.should be_empty
  end

  it "name every environment variable that cre reads, and no others" do
    read = Dir.glob("src/**/*.cr").flat_map { |path| File.read(path).scan(/"(#{VARIABLE})"/).map(&.[1]) }.uniq!
    named = GUIDES.to_h { |path| {path, File.read(path).scan(VARIABLE).map(&.[0]).uniq!} }
    read_by_compose, others = (named.values.flatten - read).partition(&.starts_with?("CRE_DEMO_"))
    (read - named["CONFIGURATION.md"]).should be_empty
    others.should be_empty
    read_by_compose.reject { |variable| File.read("docker/docker-compose.yml").includes?(variable) }.should be_empty
  end
end
