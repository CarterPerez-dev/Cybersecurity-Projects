# ===================
# ©AngelaMos | 2026
# rotate.cr
#
# 'cre rotate', which rotates one credential at once
#
# The rotation runs inside an engine of its own, so the audit log records it
# like one of the daemon, under the account that ran the command. A signal does
# not cut it off. Ctrl+C also ends the tee in 'cre rotate ID | tee log', so what
# it prints goes through BestEffortOutput: the exit code has to say how the
# rotation ended, whoever reads along, and an exception in a signal handler
# would end the process. Exit code 2 means that commit failed or that the audit
# log is incomplete. Closing an earlier rotation that was cut off publishes a
# RotationFailed too, so the reason to print is the one of the last such event.
#
# Connects to:
#   rotation_orchestrator.cr, engine.cr - run the rotation and record it
#   rotation_worker.cr - only finds the rotator for the credential here
#   stop_signal.cr - defer lets the rotation finish
#   best_effort_output.cr - swallows the errors of a pipe that is closed
#   bootstrap.cr - has the keys, the rotators and the name of the account
#   cli.cr - runs it
# ===================

require "../arguments"
require "../best_effort_output"
require "../bootstrap"
require "../stop_signal"
require "../../engine/delivery"
require "../../engine/engine"
require "../../engine/rotation_orchestrator"
require "../../engine/rotation_worker"

module CRE::Cli::Commands
  class Rotate
    def execute(argv : Array(String), io : IO) : Int32
      db_flag = nil
      wanted = Arguments.parse(argv, io, "Usage: cre rotate <credential-id> [options]", "<credential-id>") do |parser|
        parser.on("--db=URL", Bootstrap::DB_OPTION_HELP) { |u| db_flag = u }
      end
      return 0 unless wanted

      cred_id = Arguments.credential_id(argv.first)
      envelope = Bootstrap.require_envelope
      hmac_key = Bootstrap.require_hmac_key
      audit_failure_mode = Bootstrap.audit_failure_mode
      Bootstrap.apply_http_timeouts
      Bootstrap.log_to_stderr
      Bootstrap.with_existing_database(db_flag, upgrade: true) do |persist|
        cred = persist.credentials.find(cred_id)
        raise "credential not found: #{cred_id}" if cred.nil?
        rotate(cred, persist, CRE::Engine::Engine.new(persist, hmac_key, audit_failure_mode), envelope, BestEffortOutput.new(io))
      end
    end

    private def rotate(cred : CRE::Domain::Credential, persist : CRE::Persistence::Persistence, engine : CRE::Engine::Engine, envelope : CRE::Crypto::Envelope, io : IO) : Int32
      events = engine.bus.subscribe
      orchestrator = CRE::Engine::RotationOrchestrator.new(engine.bus, persist, envelope)
      worker = CRE::Engine::RotationWorker.new(engine.bus, orchestrator, persist)
      Bootstrap.register_rotators(worker, io)

      rotator = worker.rotator_for_kind(cred.kind)
      raise Bootstrap::ConfigError.new("no rotator is configured for #{cred.kind}, so nothing was rotated; CONFIGURATION.md names the variables of each integration") if rotator.nil?

      io.puts "Rotating #{cred.name} (#{cred.id}) via #{rotator.kind}..."
      audited = false
      state = StopSignal.defer(-> { io.puts "\nfinishing the rotation first; a second signal quits at once" }) do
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

    private def drain(events : ::Channel(CRE::Events::Event)) : Array(CRE::Events::Event)
      seen = [] of CRE::Events::Event
      while event = events.receive?
        seen << event
      end
      seen
    end

    private def failure_reason(events : Array(CRE::Events::Event)) : String
      events.select(CRE::Events::RotationFailed).last?.try(&.reason) || "unknown"
    end
  end
end
