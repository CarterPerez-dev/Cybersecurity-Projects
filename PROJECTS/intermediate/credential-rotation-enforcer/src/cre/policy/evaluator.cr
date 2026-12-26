# ===================
# ©AngelaMos | 2026
# evaluator.cr
# ===================

require "log"
require "./finding"
require "./policy"
require "../engine/event_bus"
require "../events/credential_events"
require "../events/system_events"
require "../persistence/persistence"

module CRE::Policy
  class Evaluator
    Log = ::Log.for("cre.policy.evaluator")

    REMINDER_INTERVAL = 24.hours

    @ch : ::Channel(Events::Event)?
    @finished : ::Channel(Nil)
    @stopped : Bool
    @reported : Hash({UUID, Finding::Kind}, Time)

    def initialize(
      @bus : Engine::EventBus,
      @persistence : Persistence::Persistence,
      @policies : Array(Policy) = REGISTRY.dup,
    )
      @finished = ::Channel(Nil).new
      @stopped = false
      @reported = {} of {UUID, Finding::Kind} => Time
    end

    # One tick can wait here while the one before is still being worked on. More would only repeat it.
    def start : Nil
      ticks = @bus.subscribe(buffer: 1, overflow: Engine::EventBus::Overflow::Drop, &.is_a?(Events::SchedulerTick))
      @ch = ticks
      spawn(name: "policy-evaluator") do
        while ticks.receive?
          evaluate_on_tick
        end
        @finished.close
      end
    end

    # Returns once nothing more is published. An evaluation that is running ends at the credential it
    # has reached, and the next start finds the others again.
    def stop : Nil
      @stopped = true
      @ch.try do |ch|
        ch.close
        @finished.receive?
      end
    end

    def evaluate_all(now : Time = Time.utc) : Nil
      findings = Finding.all(@persistence.credentials.all, @policies, now)
      forget_resolved(findings)
      findings.each do |finding|
        break if @stopped
        act_on(finding, now)
      end
    end

    # A rotation is scheduled on every tick for as long as it is due, because that is what tries it
    # again. Only the report waits for the reminder interval.
    private def act_on(finding : Finding, now : Time) : Nil
      report(finding) if due_for_report?(finding, now)
      return unless finding.kind.overdue?

      policy = finding.policies.first
      return unless policy.enforce_action.rotate_immediately?
      c = finding.credential
      @bus.publish Events::RotationScheduled.new(c.id, c.kind.to_s, Events::Origin.new(channels: policy.notify_channels), c.rotation_anchor)
    end

    private def report(finding : Finding) : Nil
      c = finding.credential
      policy = finding.policies.first
      case finding.kind
      in .overdue?
        @bus.publish Events::PolicyViolation.new(c.id, policy.name, finding.reason, policy.notify_channels)
        alert(Events::Severity::Warn, "policy '#{policy.name}' violated by credential '#{c.name}' (#{c.id})", policy.notify_channels) if policy.enforce_action.notify_only?
      in .due_soon?
        alert(Events::Severity::Warn, "credential '#{c.name}' (#{c.id}) #{finding.reason}", policy.notify_channels)
      in .conflict?, .matcher_error?
        alert(Events::Severity::Critical, "credential '#{c.name}' (#{c.id}): #{finding.reason}")
      end
    end

    private def alert(severity : Events::Severity, message : String, channels : Array(Channel) = [] of Channel) : Nil
      @bus.publish Events::AlertRaised.new(severity, message, channels)
    end

    private def due_for_report?(finding : Finding, now : Time) : Bool
      key = {finding.credential.id, finding.kind}
      last = @reported[key]?
      return false if last && now - last < REMINDER_INTERVAL
      @reported[key] = now
      true
    end

    private def forget_resolved(findings : Array(Finding)) : Nil
      open = findings.map { |finding| {finding.credential.id, finding.kind} }.to_set
      @reported.select! { |key, _| open.includes?(key) }
    end

    private def evaluate_on_tick : Nil
      evaluate_all
    rescue Engine::EventBus::Closed
      # cre is stopping, and its next start evaluates every credential again.
    rescue ex
      # Only logged: an alert would be written to the audit log, and when the database is what
      # failed, that write stops the daemon.
      Log.error(exception: ex) { "policy evaluation failed; the next tick tries again" }
    end
  end
end
