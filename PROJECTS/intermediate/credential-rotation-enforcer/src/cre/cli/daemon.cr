# ===================
# ©AngelaMos | 2026
# daemon.cr
# ===================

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
  # 'cre run' and 'cre watch' may differ in what they show and in nothing else, so every part of the
  # daemon has to be built, started and stopped in here.
  class Daemon
    getter persistence : Persistence::Persistence

    @sealer : Audit::BatchSealerScheduler?
    @telegram_subscriber : Notifiers::TelegramSubscriber?
    @telegram_bot : Notifiers::TelegramBot?

    def initialize(db_flag : String?, @interval : Time::Span, @io : IO, @stop_limit : Time::Span = Engine::Engine::DRAIN_LIMIT)
      hmac_key = Bootstrap.require_hmac_key
      envelope = Bootstrap.require_envelope
      signer = Bootstrap.signer

      @database_url = Bootstrap.database_url(db_flag)
      @persistence = Bootstrap.build_persistence(@database_url)
      @persistence.migrate!

      @engine = Engine::Engine.new(@persistence, hmac_key, drain_limit: @stop_limit)
      bus = @engine.bus
      @log_notifier = Notifiers::LogNotifier.new(bus)
      @evaluator = Policy::Evaluator.new(bus, @persistence)
      @scheduler = Engine::Scheduler.new(bus, @interval)
      @worker = Engine::RotationWorker.new(bus, Engine::RotationOrchestrator.new(bus, @persistence, envelope), @persistence)
      Bootstrap.register_rotators(@worker, @io)
      @sealer = Audit::BatchSealerScheduler.new(bus, Audit::BatchSealer.new(@persistence, signer), Bootstrap.seal_interval) if signer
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
      @io.puts "audit batches: #{@sealer ? "every #{Bootstrap.seal_interval.total_seconds.to_i}s" : "(disabled — set #{Bootstrap::SIGNING_KEY_VAR})"}"
      @io.puts "telegram: #{@telegram_bot ? "enabled" : "(disabled)"}"
    end

    # The scheduler comes last, because its first tick has to find everybody else in place.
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

    # Returns false when audit events were lost on the way out.
    #
    # Another session can lock a table for as long as it likes, so nothing here may wait for the
    # database without a limit. Only a rotation gets a longer one, because its API may be slow, and
    # only while the audit log answers: without it, no rotation can finish.
    def stop : Bool
      # Nobody may be reading the output any more: in 'cre run | tee log', Ctrl+C ends tee as well.
      @io.puts "\nshutting down after the rotation that is running, if any; a second signal quits at once" rescue nil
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
