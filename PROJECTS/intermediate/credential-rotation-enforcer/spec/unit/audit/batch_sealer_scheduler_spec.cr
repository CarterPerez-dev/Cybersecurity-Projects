# ===================
# ©AngelaMos | 2026
# batch_sealer_scheduler_spec.cr
#
# Tests for the fiber that seals the audit log
#
# They run on a real engine, because the record of each seal goes over the bus
# into the log again.
#
# Tests:
#   A log in which nothing happens gets no second batch
#   Sealing that fails raises one alert, and another one when it fails again
#   The record of a seal is sealed together with the next entry
#   What was written since the last batch is sealed when it stops
#
# Connects to:
#   batch_sealer_scheduler.cr - the code under test
#   engine.cr - records the seals and the alerts
#   cli.cr, daemon.cr (support) - a signing key, and a database in memory
# ===================

require "../../spec_helper"
require "../../support/cli"
require "../../support/daemon"
require "../../../src/cre/audit/batch_sealer_scheduler"

private def with_sealing_daemon(& : CRE::Engine::Engine, CRE::Audit::BatchSealerScheduler, CRE::Persistence::Sqlite::SqlitePersistence ->) : Nil
  DaemonSpec.database do |persist|
    engine = CRE::Engine::Engine.new(persist, Bytes.new(32, 1_u8))
    scheduler = CRE::Audit::BatchSealerScheduler.new(engine.bus, CRE::Audit::BatchSealer.new(persist, CliSpec.signer))
    engine.start
    yield engine, scheduler, persist
  ensure
    engine.try(&.stop)
  end
end

private def sealed_ranges(persist) : Array({Int64, Int64})
  persist.audit.all_batches.map { |batch| {batch.start_seq, batch.end_seq} }
end

describe CRE::Audit::BatchSealerScheduler do
  it "adds nothing to a log in which nothing happens" do
    with_sealing_daemon do |engine, scheduler, persist|
      engine.audit_log.append("e", "s", nil, {"k" => "v"})
      scheduler.seal_once
      DaemonSpec.wait_until { persist.audit.newest.try(&.event_type) == "audit.batch.sealed" }

      3.times { scheduler.seal_once }
      engine.stop

      persist.audit.count.should eq 2
      sealed_ranges(persist).should eq [{1, 1}]
    end
  end

  it "raises one alert for as long as sealing fails, and another one when it fails again later" do
    with_sealing_daemon do |engine, scheduler, persist|
      2.times do
        engine.audit_log.append("e", "s", nil, {"k" => "v"})
        persist.db.exec("CREATE TRIGGER no_grant BEFORE INSERT ON audit_batches BEGIN SELECT RAISE(ABORT, 'permission denied'); END")
        2.times { scheduler.seal_once }
        persist.db.exec("DROP TRIGGER no_grant")
        scheduler.seal_once
      end
      engine.stop

      alerts = persist.audit.range(1_i64, persist.audit.latest_seq).select(&.event_type.==("alert.raised"))
      alerts.size.should eq 2
      alerts.first.payload.should contain "permission denied"
    end
  end

  it "seals the record of a seal together with the next entry" do
    with_sealing_daemon do |engine, scheduler, persist|
      2.times do |i|
        engine.audit_log.append("e", "s", nil, {"k" => "v"})
        scheduler.seal_once
        DaemonSpec.wait_until { persist.audit.count == (i + 1) * 2 }
      end

      sealed_ranges(persist).should eq [{1, 1}, {2, 3}]
    end
  end

  it "seals a last batch when it stops, so that nothing waits for the next start" do
    with_sealing_daemon do |engine, scheduler, persist|
      engine.audit_log.append("e", "s", nil, {"k" => "v"})
      scheduler.start
      DaemonSpec.wait_until { persist.audit.newest.try(&.event_type) == "audit.batch.sealed" }
      engine.audit_log.append("e", "s", nil, {"k" => "v"})

      scheduler.stop

      sealed_ranges(persist).should eq [{1, 1}, {2, 3}]
    end
  end
end
