# ===================
# ©AngelaMos | 2026
# env_file.cr
#
# Replaces one value in a .env file and leaves the rest of the file alone
#
# apply writes a new version next to the file, and commit renames it into place.
# If somebody has changed the file in between, commit first makes a new version
# of that one. It takes no lock, because an editor would not ask for one, and
# whoever can read the file could hold it for ever. Readers disagree on where a
# value ends, so everything behind the = is replaced, and a value that may go on
# in the next line is refused.
#
# Key exports:
#   EnvFileRotator - path and key are the tags for the file and the variable
#   ONE_LINE - matches a value that ends on its line for every reader
#
# Connects to:
#   staged_file.cr - writes the new version with owner, group and mode
#   rotator.cr - the contract of the four steps
#   bootstrap.cr, tier_1.cr - register it
# ===================

require "c/fcntl"
require "../crypto/random"
require "./rotator"
require "./staged_file"

module CRE::Rotators
  class EnvFileRotator < Rotator
    DEFAULT_BYTES   = 32
    COMMIT_ATTEMPTS =  5

    ONE_LINE  = /\A(?!\()(?:[^\s\\"'`$]|\\.|#{EXPANSION}|"(?:[^\\"`$]|\\.|#{EXPANSION})*+(?<!\\)"|'[^']*+(?<!\\)'|`(?:[^\\`]|\\.)*+(?<!\\)`|\s++(?:#.*+)?)*+\z/
    EXPANSION = /\$(?:\([^()$\\"'`#]*+\)|\{[^{}$\\"'`]*+\}|(?![({]))/

    @staged = {} of UUID => String

    def kind : Symbol
      :env_file
    end

    def can_rotate?(c : Domain::Credential) : Bool
      c.kind.env_file? && !c.tag("path").nil? && !c.tag("key").nil?
    end

    def generate(c : Domain::Credential) : Domain::NewSecret
      raise RotatorError.new("missing 'path' or 'key' tag") unless can_rotate?(c)
      bytes = (c.tag("bytes") || DEFAULT_BYTES.to_s).to_i
      raw = CRE::Crypto::Random.bytes(bytes)
      encoded = Base64.urlsafe_encode(raw, padding: false)
      Domain::NewSecret.new(
        ciphertext: encoded.to_slice,
        metadata: {"key" => c.tag("key").not_nil!},
      )
    end

    def apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
      path = c.tag("path").not_nil!
      content, live = read(path)
      @staged[c.id] = StagedFile.write(path, assign(content, c, s).to_slice, live)
    rescue ex : IO::Error
      raise RotatorError.new("cannot replace #{path} and keep its owner, group and mode (see 'Files that cre replaces' in CONFIGURATION.md): #{ex.message}", cause: ex)
    end

    def verify(c : Domain::Credential, s : Domain::NewSecret) : Bool
      staged = @staged[c.id]?
      return false if staged.nil?
      content, _ = read(staged)
      content == assign(content, c, s)
    end

    def commit(c : Domain::Credential, s : Domain::NewSecret) : Nil
      path = c.tag("path").not_nil!
      COMMIT_ATTEMPTS.times do
        return File.rename(@staged[c.id], path) if up_to_date?(path, c, s)
        rollback_apply(c, s)
        apply(c, s)
      end
      raise RotatorError.new("#{path} keeps changing, so it was left as it is")
    ensure
      rollback_apply(c, s)
    end

    def rollback_apply(c : Domain::Credential, s : Domain::NewSecret) : Nil
      _ = s
      @staged.delete(c.id).try { |staged| File.delete?(staged) }
    end

    private def up_to_date?(path : String, c : Domain::Credential, s : Domain::NewSecret) : Bool
      staged, _ = read(@staged[c.id])
      live, _ = read(path)
      staged == assign(live, c, s)
    end

    private def assign(content : String, c : Domain::Credential, s : Domain::NewSecret) : String
      key, value = c.tag("key").not_nil!, String.new(s.ciphertext)
      found = false
      lines = content.lines(chomp: false).map do |line|
        name, equals, old = line.chomp.partition('=')
        next line if equals.empty? || !{[key], ["export", key]}.includes?(name.split)
        unless old.scrub.matches?(ONE_LINE)
          raise RotatorError.new("the value of #{key} may take more than one line, and a part of it would stay in the file; put it on one line, with every quote and bracket closed and no backslash at the end")
        end
        found = true
        "#{name}=#{value}#{line.lchop(line.chomp)}"
      end
      return lines.join if found

      separator = content.empty? || content.ends_with?('\n') ? "" : "\n"
      "#{content}#{separator}#{key}=#{value}\n"
    end

    private def read(path : String) : {String, File::Info?}
      fd = LibC.open(path, LibC::O_RDONLY | LibC::O_NOFOLLOW | LibC::O_NONBLOCK | LibC::O_CLOEXEC)
      if fd == -1
        case Errno.value
        when .enoent? then return {"", nil}
        when .eloop?  then raise RotatorError.new("#{path} is a symbolic link; the 'path' tag has to name the file itself")
        else               raise File::Error.from_errno("Error opening file", file: path)
        end
      end

      file = IO::FileDescriptor.new(fd)
      begin
        info = file.info
        raise RotatorError.new("#{path} is not a regular file") unless info.file?
        {file.gets_to_end, info}
      ensure
        file.close
      end
    end
  end
end
