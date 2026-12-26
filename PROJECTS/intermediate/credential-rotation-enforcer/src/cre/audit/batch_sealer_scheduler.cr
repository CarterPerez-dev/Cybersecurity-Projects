# ===================
# ©AngelaMos | 2026
# batch_sealer_scheduler.cr
# ===================

require "log"
require "./batch_sealer"
require "../engine/event_bus"
require "../events/credential_events"
require "../events/system_events"
require "../explain"

module CRE::Audit
  # BatchSealerScheduler calls BatchSealer#seal_pending when it starts, at
  # every interval and when it stops. Without it no batch is ever signed, and
  # 'cre audit verify' has nothing to check with a public key.
  #
  # Every seal is published as AuditBatchSealed. AuditSubscriber records it in
  # the audit log, where the compliance frameworks look for it.
  class BatchSealerScheduler
    Log = ::Log.for("cre.batch_sealer")

    @running : Bool
    @failing : Bool

    def initialize(@bus : Engine::EventBus, @sealer : BatchSealer, @interval : Time::Span = 5.minutes)
      @running = false
      @failing = false
    end

    def start : Nil
      @running = true
      spawn(name: "batch-sealer") do
        seal_once
        while @running
          sleep @interval
          break unless @running
          seal_once
        end
      end
    end

    def stop : Nil
      @running = false
      seal_once # final seal on shutdown
    end

    def seal_once : Nil
      batch = @sealer.seal_pending
      @failing = false
      return if batch.nil?

      @bus.publish Events::AuditBatchSealed.new(
        start_seq: batch.start_seq,
        end_seq: batch.end_seq,
        signing_key_version: batch.signing_key_version,
      )
    rescue ex
      Log.error(exception: ex) { "batch_sealer.seal_pending failed" }
      return if @failing
      @failing = true
      @bus.publish(Events::AlertRaised.new(
        severity: Events::Severity::Critical,
        message: "audit batches cannot be sealed: #{CRE.explain(ex)}",
      )) rescue nil
    end
  end
end
