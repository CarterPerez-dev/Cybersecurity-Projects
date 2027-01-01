# ===================
# ©AngelaMos | 2026
# shell.cr
#
# Runs scripts in specs, with stand-ins for the programs that they call
#
# install writes a small sh script under the name of a program. run starts a
# command with the environment that the spec gives it and nothing else, so the
# PATH in there decides whether the script finds a stand-in or the real one.
#
# Key exports:
#   ShellSpec.with_directory - a temporary folder around a block
#   ShellSpec.install - writes a stand-in
#   ShellSpec.run - returns the exit code, the output and the errors
#
# Connects to:
#   install_spec.cr, justfile_spec.cr, demo_stack_spec.cr - use it
# ===================

require "file_utils"

module ShellSpec
  record Result, code : Int32, output : String, errors : String

  def self.with_directory(& : String ->) : Nil
    directory = File.tempname("shell_spec_")
    Dir.mkdir(directory)
    yield directory
  ensure
    FileUtils.rm_rf(directory) if directory
  end

  def self.install(path : String, script : String) : Nil
    Dir.mkdir_p(File.dirname(path))
    File.write(path, "#!/bin/sh\n#{script}\n", perm: 0o755)
  end

  def self.run(*command : String, env : Hash(String, String), input : String = "", chdir : String? = nil) : Result
    run(command.to_a, env: env, input: input, chdir: chdir)
  end

  def self.run(command : Array(String), *, env : Hash(String, String), input : String = "", chdir : String? = nil) : Result
    output, errors = IO::Memory.new, IO::Memory.new
    status = Process.run(command.first, command.skip(1), env: env, clear_env: true, input: IO::Memory.new(input), output: output, error: errors, chdir: chdir)
    Result.new(status.exit_code, output.to_s, errors.to_s)
  end
end
