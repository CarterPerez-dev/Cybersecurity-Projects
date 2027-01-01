# ===================
# ©AngelaMos | 2026
# daemon.cr
#
# The daemon behind 'cre run' and 'cre watch'
#
# The two may differ in what they show and in nothing else, so every part is
# built, started and stopped in here. start leaves the scheduler for last,
# because its first tick has to find everybody else in place. stop never waits
# without a limit, because another session can lock a table for as long as it
# likes: 30 seconds for each step, and 15 minutes for the rotation that is
# running, as long as the audit log answers. It returns false if the audit log
# did not get everything. A reader that leaves while the daemon says what it
# does ends neither the daemon nor its stop.
#
# Connects to:
#   run.cr, watch.cr - start it, wait for a signal and stop it
#   bootstrap.cr - reads the keys, sets up database, rotators and Telegram
#   engine.cr, rotation_worker.cr, evaluator.cr, scheduler.cr - what it runs
#   batch_sealer_scheduler.cr - is only there with a signing key
#   best_effort_output.cr - prints what the daemon says
# ===================

require "./best_effort_output"
require "./bootstrap"
require "../audit/batch_sealer"
require "../audit/batch_sealer_scheduler"
require "../engine/engine"
require "../engine/rotation_orchestrator"
require "../engine/rotation_worker"
require "../engine/scheduler"
require "../notifiers/log_notifier"
require "../policy/evaluator"

module CRE::Cli
  class Daemon
    getter persistence : Persistence::Persistence

    @io : IO
    @sealer : Audit::BatchSealerScheduler?
    @telegram_subscriber : Notifiers::TelegramSubscriber?
    @telegram_bot : Notifiers::TelegramBot?

    def initialize(db_flag : String?, @interval : Time::Span, io : IO, @stop_limit : Time::Span = Engine::Engine::DRAIN_LIMIT)
      @io = BestEffortOutput.new(io)
      hmac_key = Bootstrap.require_hmac_key
      envelope = Bootstrap.require_envelope
      signer = Bootstrap.signer
      seal_interval = Bootstrap.seal_interval
      audit_failure_mode = Bootstrap.audit_failure_mode
      Bootstrap.apply_http_timeouts

      @database_url = Bootstrap.database_url(db_flag)
      @persistence = Bootstrap.build_persistence(@database_url)
      @persistence.migrate!

      @engine = Engine::Engine.new(@persistence, hmac_key, audit_failure_mode, drain_limit: @stop_limit)
      bus = @engine.bus
      @log_notifier = Notifiers::LogNotifier.new(bus)
      @evaluator = Policy::Evaluator.new(bus, @persistence)
      @scheduler = Engine::Scheduler.new(bus, @interval)
      @worker = Engine::RotationWorker.new(bus, Engine::RotationOrchestrator.new(bus, @persistence, envelope), @persistence)
      Bootstrap.register_rotators(@worker, @io)
      @sealer = Audit::BatchSealerScheduler.new(bus, Audit::BatchSealer.new(@persistence, signer), seal_interval) if signer
      @telegram_subscriber, @telegram_bot = Bootstrap.wire_telegram(bus, @persistence, @worker, @io)
    end

    def bus : Engine::EventBus
      @engine.bus
    end

    def describe : Nil
      @io.puts "cre running. PID #{Process.pid}, tick #{@interval.total_seconds.to_i}s, db #{Bootstrap.redact_db_url(@database_url)}"
      @io.puts "policies: #{Bootstrap.policy_summary}"
      @io.puts "rotators: #{@worker.kinds.join(", ")}"
      @io.puts "envelope: AES-256-GCM (KEK v#{Bootstrap.kek_version})"
      @io.puts "audit batches: #{@sealer ? "every #{Bootstrap.seal_interval.total_seconds.to_i}s" : "(disabled, set #{Bootstrap::SIGNING_KEY_VAR})"}"
      @io.puts "telegram: #{@telegram_bot ? "enabled" : "(disabled)"}"
    end

    def start : Nil
      @engine.start
      @log_notifier.start
      @telegram_subscriber.try(&.start)
      @telegram_bot.try(&.start)
      @worker.start
      @evaluator.start
      @sealer.try(&.start)
      @scheduler.start
    end

    def stop : Bool
      @io.puts "\nshutting down after the rotation that is running, if any; a second signal quits at once"
      @scheduler.stop
      @telegram_bot.try(&.stop)
      evaluated = in_background { @evaluator.stop }
      rotated = in_background { @worker.stop }

      if audited = @engine.drain
        finished?(evaluated, @stop_limit)
        audited = finished?(rotated, Rotators::Rotator::TIME_LIMIT)
        finished?(in_background { @sealer.try(&.stop) }, @stop_limit)
      else
        finished?(rotated, @stop_limit)
      end
      audited = false unless @engine.stop

      @log_notifier.stop
      @telegram_subscriber.try(&.stop)
      @persistence.close
      audited
    end

    private def in_background(&block : ->) : Channel(Nil)
      finished = Channel(Nil).new
      spawn do
        block.call
      ensure
        finished.close
      end
      finished
    end

    private def finished?(step : Channel(Nil), limit : Time::Span) : Bool
      select
      when step.receive? then true
      when timeout(limit) then false
      end
    end
  end
end
