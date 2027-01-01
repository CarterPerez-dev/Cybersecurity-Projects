# ===================
# ©AngelaMos | 2026
# shell.cr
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
