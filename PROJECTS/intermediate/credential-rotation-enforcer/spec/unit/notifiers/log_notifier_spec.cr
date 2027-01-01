# ===================
# ©AngelaMos | 2026
# log_notifier_spec.cr
#
# Tests for the notifier that writes events to the structured log
#
# Tests:
#   Rotations and violations are logged with their ids as fields, ticks are not
#   An alert is logged at the level that fits its severity
#
# Connects to:
#   log_notifier.cr - the code under test
#   event_bus.cr - carries the events to it
# ===================

require "log/spec"
require "../../spec_helper"
require "../../support/daemon"
require "../../../src/cre/notifiers/log_notifier"
require "../../../src/cre/events/credential_events"

private def log_of(events : Array(CRE::Events::Event)) : Log::EntriesChecker
  Log.capture("cre.notifier") do |logged|
    bus = CRE::Engine::EventBus.new
    notifier = CRE::Notifiers::LogNotifier.new(bus)
    notifier.start
    bus.run
    events.each { |event| bus.publish event }
    bus.publish CRE::Events::AlertRaised.new(:info, "the last one")
    DaemonSpec.wait_until { logged.@entries.last?.try(&.data[:text]?) == "the last one" }
    logged.@entries.pop
    notifier.stop
    bus.stop
  end
end

private def fields(logged : Log::EntriesChecker) : Hash(Symbol, String)
  logged.entry.data.to_h.transform_values(&.to_s)
end

describe CRE::Notifiers::LogNotifier do
  it "logs what happens to a credential, with the fields that a log shipper can search" do
    id, rotation = UUID.random, UUID.random
    logged = log_of([
      CRE::Events::RotationCompleted.new(id, rotation),
      CRE::Events::RotationFailed.new(id, rotation, "denied"),
      CRE::Events::PolicyViolation.new(id, "monthly", "too old"),
      CRE::Events::SchedulerTick.new,
    ] of CRE::Events::Event)

    logged.next(:info, "rotation completed")
    fields(logged).should eq({:credential_id => id.to_s, :rotation_id => rotation.to_s})
    logged.next(:error, "rotation failed")
    fields(logged).should eq({:credential_id => id.to_s, :rotation_id => rotation.to_s, :reason => "denied"})
    logged.next(:warn, "policy violation")
    fields(logged).should eq({:credential_id => id.to_s, :policy => "monthly", :reason => "too old"})
    logged.empty
  end

  it "logs an alert at the level that matches its severity" do
    logged = log_of(CRE::Events::Severity.values.map { |severity| CRE::Events::AlertRaised.new(severity, "about #{severity}").as(CRE::Events::Event) })

    {Log::Severity::Info => "Info", Log::Severity::Warn => "Warn", Log::Severity::Error => "Critical"}.each do |level, severity|
      logged.next(level, "alert")
      fields(logged).should eq({:text => "about #{severity}"})
    end
    logged.empty
  end
end
