# ===================
# ©AngelaMos | 2026
# tier_1.cr
#
# The story of 'cre demo': an overdue key in a .env file is found and replaced
#
# Engine, evaluator and worker are the real ones. The database is in memory and
# the .env file a temporary one, so nothing is left at the end. The policy is
# built in here, because a fresh clone has none. What is printed about the
# rotation comes from the events on the bus. The HMAC key is all zeros, which
# only does for a log that nobody keeps.
#
# Connects to:
#   demo.cr - runs it for 'cre demo'
#   engine.cr, rotation_worker.cr, evaluator.cr - do the work
#   env_file.cr - replaces the key in the file
#   tier_1_spec.cr - checks the whole story
# ===================

require "../engine/engine"
require "../engine/rotation_orchestrator"
require "../engine/rotation_worker"
require "../persistence/sqlite/sqlite_persistence"
require "../policy/builder"
require "../policy/evaluator"
require "../rotators/env_file"
require "../tui/ansi"

module CRE::Demo
  module Tier1
    HMAC_KEY = Bytes.new(32, 0_u8)

    def self.run(io : IO) : Int32
      env_file = File.tempname("cre-demo-", ".env")
      File.write(env_file, "API_KEY=oldvalue-aaa\nOTHER=keep\n")
      persist = CRE::Persistence::Sqlite::SqlitePersistence.new(":memory:")
      persist.migrate!
      cred = credential(env_file)
      persist.credentials.insert(cred)

      io.puts CRE::Tui::Ansi.cyan("Credential Rotation Enforcer - Tier 1 demo")
      io.puts "  (in-memory SQLite + ephemeral .env file rotator, zero external deps)"

      heading(io, "Step 1 - Inventory:")
      io.puts "  - #{cred.kind} '#{cred.name}' (id=#{cred.id.to_s[0, 8]})"
      io.puts "    created #{cred.created_at.to_rfc3339}, never rotated"

      heading(io, "Step 2 - File contents BEFORE:")
      File.each_line(env_file) { |line| io.puts "  #{line}" }

      engine = CRE::Engine::Engine.new(persist, HMAC_KEY)
      events = engine.bus.subscribe(buffer: 256)
      worker = CRE::Engine::RotationWorker.new(engine.bus, CRE::Engine::RotationOrchestrator.new(engine.bus, persist), persist)
      worker.register(:env_file, CRE::Rotators::EnvFileRotator.new)
      engine.start
      worker.start

      heading(io, "Step 3 - Policy check:")
      CRE::Policy::Evaluator.new(engine.bus, persist, [policy]).evaluate_all
      narrate(events, io) { |event| event.is_a?(CRE::Events::RotationScheduled) }

      heading(io, "Step 4 - Rotating (4-step contract):")
      outcome = narrate(events, io) { |event| event.is_a?(CRE::Events::RotationCompleted | CRE::Events::RotationFailed) }
      worker.stop
      engine.stop

      heading(io, "Step 5 - File contents AFTER:")
      File.each_line(env_file) { |line| io.puts "  #{line}" }

      heading(io, "Step 6 - Audit chain verification:")
      if engine.audit_log.verify_chain
        io.puts "  - #{persist.audit.count} audit events, #{CRE::Tui::Ansi.green("hash chain valid")}"
      else
        io.puts "  - #{CRE::Tui::Ansi.red("audit chain BROKEN")}"
      end

      io.puts "", CRE::Tui::Ansi.dim("Demo complete. 'cre run' does this for every credential in its database.")
      outcome.is_a?(CRE::Events::RotationCompleted) ? 0 : 1
    ensure
      persist.try(&.close)
      File.delete?(env_file) if env_file
    end

    private def self.credential(env_file : String) : CRE::Domain::Credential
      CRE::Domain::Credential.new(
        id: UUID.random,
        external_id: "demo-#{env_file}",
        kind: :env_file,
        name: "API_KEY",
        tags: {"path" => env_file, "key" => "API_KEY", "bytes" => "16"},
        created_at: Time.utc - 60.days,
      )
    end

    private def self.policy : CRE::Policy::Policy
      builder = CRE::Policy::Builder.new("rotate-monthly")
      builder.match(&.kind.env_file?)
      builder.max_age(30.days)
      builder.enforce(:rotate_immediately)
      builder.build
    end

    private def self.heading(io : IO, text : String) : Nil
      io.puts "", CRE::Tui::Ansi.bold(text)
    end

    private def self.narrate(events : ::Channel(CRE::Events::Event), io : IO, & : CRE::Events::Event -> Bool) : CRE::Events::Event
      loop do
        event = events.receive
        describe(event).try { |line| io.puts "  #{line}" }
        return event if yield event
      end
    end

    private def self.describe(event : CRE::Events::Event) : String?
      case event
      when CRE::Events::PolicyViolation
        "- #{CRE::Tui::Ansi.yellow("policy '#{event.policy_name}' violated")}: #{event.reason}"
      when CRE::Events::RotationScheduled
        "- rotation scheduled"
      when CRE::Events::RotationStepStarted
        "- step started: #{event.step}"
      when CRE::Events::RotationStepCompleted
        "- #{CRE::Tui::Ansi.green("step completed")}: #{event.step}"
      when CRE::Events::RotationStepFailed
        "- #{CRE::Tui::Ansi.red("step failed")}: #{event.step} (#{event.error})"
      when CRE::Events::RotationCompleted
        "- #{CRE::Tui::Ansi.green("rotation completed")}"
      when CRE::Events::RotationFailed
        "- #{CRE::Tui::Ansi.red("rotation failed")}: #{event.reason}"
      end
    end
  end
end
