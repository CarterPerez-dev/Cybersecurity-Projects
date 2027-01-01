# ===================
# ©AngelaMos | 2026
# rotate.cr
# ===================

require "../bootstrap"
require "../stop_signal"
require "../../engine/delivery"
require "../../engine/engine"
require "../../engine/rotation_orchestrator"
require "../../engine/rotation_worker"

module CRE::Cli::Commands
  class Rotate
    def execute(argv : Array(String), io : IO) : Int32
      _help_requested = false
      db_flag = nil
      cred_id_str = nil

      OptionParser.parse(argv) do |parser|
        parser.banner = "Usage: cre rotate <credential-id> [options]"
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
        parser.on("-h", "--help", "show this help") { _help_requested = true; io.puts parser }
        parser.unknown_args { |args| cred_id_str = args.first? }
      end
      return 0 if _help_requested

      if cred_id_str.nil?
        io.puts "usage: cre rotate <credential-id>"
        return 64
      end

      cred_id = UUID.new(cred_id_str.not_nil!) rescue nil
      if cred_id.nil?
        io.puts "invalid credential id"
        return 64
      end

      envelope = Bootstrap.require_envelope
      hmac_key = Bootstrap.require_hmac_key
      Bootstrap.log_to_stderr
      Bootstrap.with_existing_database(db_flag) do |persist|
        cred = persist.credentials.find(cred_id)
        if cred.nil?
          io.puts "credential not found: #{cred_id}"
          return 1
        end
        rotate(cred, persist, CRE::Engine::Engine.new(persist, hmac_key), envelope, io)
      end
    end

    private def rotate(cred : CRE::Domain::Credential, persist : CRE::Persistence::Persistence, engine : CRE::Engine::Engine, envelope : CRE::Crypto::Envelope, io : IO) : Int32
      events = engine.bus.subscribe
      orchestrator = CRE::Engine::RotationOrchestrator.new(engine.bus, persist, envelope)
      worker = CRE::Engine::RotationWorker.new(engine.bus, orchestrator, persist)
      Bootstrap.register_rotators(worker, io)

      rotator = worker.rotator_for_kind(cred.kind)
      if rotator.nil?
        io.puts "no rotator registered for #{cred.kind} (set the matching env vars; see README)"
        return 1
      end

      io.puts "Rotating #{cred.name} (#{cred.id}) via #{rotator.kind}..."
      audited = false
      state = StopSignal.defer(-> { announce_delay(io) }) do
        engine.start
        orchestrator.run(cred, rotator, CRE::Events::Origin.new(Bootstrap.cli_actor))
      ensure
        audited = engine.stop
      end

      seen = drain(events)
      seen.select(CRE::Events::AlertRaised).each { |alert| io.puts "#{alert.severity.to_s.downcase} alert: #{alert.message}" }
      code = case state
             when .completed?
               io.puts "rotation completed"
               0
             when .failed?
               io.puts "rotation failed: #{failure_reason(seen)}"
               1
             when .inconsistent?
               io.puts "rotation INCONSISTENT, manual intervention required: #{failure_reason(seen)}"
               2
             else
               io.puts "rotation ended in unexpected state #{state}"
               2
             end
      if rotator.needs_delivery? && cred.tag(CRE::Engine::Delivery::TAG).nil? && !state.failed?
        io.puts "read the new secret with: cre secret show #{cred.id}"
      end
      return code if audited
      io.puts "the audit log is INCOMPLETE: not every step of this rotation could be written to it"
      2
    end

    # Nobody may be reading any more: in 'cre rotate ... | tee log', Ctrl+C ends tee as well.
    private def announce_delay(io : IO) : Nil
      io.puts "\nfinishing the rotation first; a second signal quits at once"
    rescue IO::Error
    end

    private def drain(events : ::Channel(CRE::Events::Event)) : Array(CRE::Events::Event)
      seen = [] of CRE::Events::Event
      while event = events.receive?
        seen << event
      end
      seen
    end

    # The last one counts, because closing an earlier rotation that was cut off is a failure too.
    private def failure_reason(events : Array(CRE::Events::Event)) : String
      events.select(CRE::Events::RotationFailed).last?.try(&.reason) || "unknown"
    end
  end
end
