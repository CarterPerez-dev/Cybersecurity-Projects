# ===================
# ©AngelaMos | 2026
# demo_stack_spec.cr
#
# Tests for the files of the Docker demo, without Docker
#
# The compose file, the guides and the justfile are only read. demo.sh runs with
# two stand-ins: one for docker, which takes every call for 'compose port', and
# one for the binary, which prints the environment that it gets.
#
# Tests:
#   Containers have fixed names, and every image is pinned to a release
#   Ports are open on 127.0.0.1 only, also that of the test database
#   Every local address in a guide has the port of a service
#   demo.sh sets keys, a database and all four rotators, but no Telegram bot
#
# Connects to:
#   docker-compose.yml, demo.sh, justfile - the files under test
#   bootstrap.cr - reads the environment that demo.sh sets
# ===================

require "yaml"
require "../../spec_helper"
require "../../support/cli"
require "../../support/shell"

private COMPOSE = YAML.parse(File.read("docker/docker-compose.yml"))
private GUIDES  = ["README.md", "CONFIGURATION.md"] + Dir.glob("learn/*.md")

private def services : Hash(YAML::Any, YAML::Any)
  COMPOSE["services"].as_h
end

private def ports_by_variable : Hash(String, String)
  services.values.flat_map(&.["ports"].as_a).to_h do |port|
    match = port.as_s.match!(/\{(\w+):-(\d+)\}/)
    {match[1], match[2]}
  end
end

private def demo_environment : Hash(String, String)
  environment = {} of String => String
  ShellSpec.with_directory do |directory|
    ShellSpec.install("#{directory}/bin/cre-demo", "env")
    ShellSpec.install("#{directory}/stubs/docker", %(for port in "$@"; do :; done; echo "127.0.0.1:1$port"))
    Dir.mkdir_p("#{directory}/docker/demo")
    FileUtils.cp("docker/demo/demo.sh", "#{directory}/docker/demo/demo.sh")

    result = ShellSpec.run("bash", "#{directory}/docker/demo/demo.sh", "cre", "run", env: {"PATH" => "#{directory}/stubs:#{ENV["PATH"]}", "TELEGRAM_TOKEN" => "real"})
    result.code.should eq 0
    result.output.each_line do |line|
      name, _, value = line.partition('=')
      environment[name] = value
    end
  end
  environment
end

describe "docker/docker-compose.yml" do
  it "names the project and its containers, so that it never shares them with another stack" do
    COMPOSE["name"].as_s.should eq "cre-demo"
    services.each { |name, definition| definition["container_name"].as_s.should eq "cre-demo-#{name}" }
  end

  it "publishes its ports on the loopback address only, under numbers that can be changed" do
    services.values.flat_map(&.["ports"].as_a).each do |port|
      port.as_s.should match /\A127\.0\.0\.1:\$\{CRE_DEMO_[A-Z]+_PORT:-[3-5]\d{4}\}:\d+\z/
    end
  end

  it "publishes the port of every local address in a guide" do
    addresses = GUIDES.flat_map do |guide|
      File.read(guide).scan(/(?:127\.0\.0\.1|localhost):(\d+)/).map { |match| {guide, match[1]} }
    end
    addresses.should_not be_empty
    addresses.reject { |_guide, port| ports_by_variable.has_value?(port) }.should be_empty
  end

  it "publishes the ports that the overview names, and moves them with the variables that it names" do
    overview = File.read("learn/00-OVERVIEW.md")
    overview.scan(/\b47\d{3}\b/).map(&.[0]).sort!.should eq ports_by_variable.values.sort!
    ports_by_variable.each_key { |variable| overview.should contain "`#{variable}`" }
  end

  it "pins every image to a release" do
    services.values.each(&.["image"].as_s.should(match(/:\d/)))
  end
end

describe "docker/demo/demo.sh" do
  it "gives cre what it needs to start and to use all four rotators, and no real Telegram bot" do
    CliSpec.workspace(demo_environment) do
      CRE::Cli::Bootstrap.require_hmac_key
      CRE::Cli::Bootstrap.require_envelope
      CRE::Cli::Bootstrap.signer.should_not be_nil
      CRE::Cli::Bootstrap.database_url(nil).should eq "postgres://cre:cre@127.0.0.1:15432/cre"
      CliSpec.registered_kinds.should eq [:env_file, :aws_secretsmgr, :vault_dynamic, :github_pat]
      ENV["TELEGRAM_TOKEN"]?.should be_nil
    end
  end
end

describe "justfile" do
  it "publishes the test database on the loopback address only" do
    ports = File.read("justfile").scan(/docker run .*?-p (\S+)/).map(&.[1])
    ports.size.should eq 1
    ports.first.should start_with "127.0.0.1:"
  end
end
