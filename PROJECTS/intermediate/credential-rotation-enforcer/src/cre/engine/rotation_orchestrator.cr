# ===================
# ©AngelaMos | 2026
# rotation_orchestrator.cr
#
# Runs one rotation: generate, apply, verify, hand over, commit
#
# The credential is read once more when the rotation has its row, because
# another process may have rotated it right before. While the old secret still
# works, the new one is stored encrypted, if there is a KEK, and then delivered.
# Delivery has to stay the last step before commit, because every failure up to
# there withdraws the new secret. A commit that fails cannot always be undone,
# so it ends as Inconsistent with a critical alert. The stored version has the
# id of its rotation. Until it is the current one or withdrawn,
# pending_version_id names it, and the tags name it beside the old secret. So
# the next rotation revokes both, even after a crash. Once a rotation is 15
# minutes old, another process closes it, without waiting for a lock and without
# the row of the credential, which a person may be editing. The rotation may
# only have been asleep, and has to leave everything as it is when it wakes up.
# That is why it does nothing to the credential or to a file outside of hold.
# The event that ends the rotation goes out last, behind the alert. Once the log
# has it, nobody looks at this rotation again, and a crash could swallow
# whatever comes after it.
#
# Key exports:
#   RotationOrchestrator - run, and two methods for rotations that were cut off
#   RotationInFlight - the credential is already being rotated
#   RotationTakenOver - another process has closed this rotation meanwhile
#   VerifyFailed - the new secret did not pass verify
#
# Connects to:
#   rotator.cr - has the four steps, rollback_apply, next_tags and both times
#   persistence.cr - while_in_flight keeps the rotation open during a change
#   secret_store.cr, delivery.cr - store and deliver the new secret
#   retry.cr - within ends the requests of a rotation in time
#   audit_subscriber.cr - records the end, if need be after a crash
#   rotation_worker.cr, rotate.cr - start the rotations
# ===================

require "log"
require "uuid"
require "./delivery"
require "./event_bus"
require "./secret_store"
require "../events/credential_events"
require "../events/system_events"
require "../explain"
require "../http/retry"
require "../rotators/rotator"
require "../crypto/envelope"
require "../persistence/persistence"
require "../persistence/repos"

module CRE::Engine
  class VerifyFailed < Exception; end

  class RotationInFlight < Exception; end

  class RotationTakenOver < Exception
    def initialize
      super("another process has closed this rotation, because it took longer than #{Rotators::Rotator::TIME_LIMIT.total_minutes.to_i} minutes")
    end
  end

  class RotationOrchestrator
    Log = ::Log.for("cre.rotator")

    def initialize(
      @bus : EventBus,
      @persistence : Persistence::Persistence,
      @envelope : Crypto::Envelope? = nil,
    )
    end

    def run(c : Domain::Credential, rotator : Rotators::Rotator, origin : Events::Origin = Events::Origin.new) : Persistence::RotationState
      settle_earlier_rotation(c)
      rotation_id = claim(c, origin.channels)

      new_secret = nil
      handed_over = false
      current_step = :generate
      begin
        @bus.publish Events::RotationStarted.new(c.id, rotation_id, rotator.kind.to_s, origin)
        c = @persistence.credentials.find(c.id) || raise Rotators::RotatorError.new("credential #{c.id} is not in the database any more")
        if @envelope.nil? && rotator.needs_delivery?
          raise Rotators::RotatorError.new("no KEK is configured, so the new secret could not be stored")
        end

        CRE::Http.within(Rotators::Rotator::WORKING_TIME) do
          @bus.publish Events::RotationStepStarted.new(c.id, rotation_id, :generate, origin)
          new_secret = rotator.generate(c)
          advance(rotation_id, :applying)
          @bus.publish Events::RotationStepCompleted.new(c.id, rotation_id, :generate, origin)

          current_step = :apply
          @bus.publish Events::RotationStepStarted.new(c.id, rotation_id, :apply, origin)
          rotator.apply(c, new_secret)
          advance(rotation_id, :verifying)
          @bus.publish Events::RotationStepCompleted.new(c.id, rotation_id, :apply, origin)

          current_step = :verify
          @bus.publish Events::RotationStepStarted.new(c.id, rotation_id, :verify, origin)
          raise VerifyFailed.new("the new secret did not pass verify") unless rotator.verify(c, new_secret)
          @bus.publish Events::RotationStepCompleted.new(c.id, rotation_id, :verify, origin)

          current_step = :deliver
          store(c, rotator, new_secret, rotation_id)
          Delivery.deliver(c, new_secret) do |rename|
            hold(rotation_id) do
              rename.call
              handed_over = true
            end
          end

          current_step = :commit
          @bus.publish Events::RotationStepStarted.new(c.id, rotation_id, :commit, origin)
          unless rotator.commits_by_rename?
            handed_over = true
            rotator.commit(c, new_secret)
          end
          hold(rotation_id) do |repos|
            rotator.commit(c, new_secret) if rotator.commits_by_rename?
            handed_over = true
            make_current(repos, c.id, rotation_id, rotator.next_tags(new_secret, committed: true))
            repos.rotations.update_state(rotation_id, Persistence::RotationState::Completed)
          end
        end
      rescue ex
        reason = CRE.explain(ex)
        still_valid = !new_secret.nil? && !handed_over && !withdraw(c, rotator, new_secret)
        reason = "#{reason}; the new secret could not be withdrawn and stays valid" if still_valid
        state = handed_over ? Persistence::RotationState::Inconsistent : Persistence::RotationState::Failed
        record_failure(c, rotator, new_secret, rotation_id, state, reason, still_valid)
        report_failure(c, rotation_id, state, current_step, reason, origin)
        return state
      end

      @bus.publish Events::RotationStepCompleted.new(c.id, rotation_id, :commit, origin)
      @bus.publish Events::RotationCompleted.new(c.id, rotation_id, origin)
      Persistence::RotationState::Completed
    end

    def abandoned_rotations(c : Domain::Credential) : Array(Persistence::RotationRecord)
      open = @persistence.rotations.in_flight.select(&.credential_id.==(c.id))
      if running = open.find { |rotation| !abandoned?(rotation) }
        raise RotationInFlight.new("credential #{c.id} is already being rotated, since #{running.started_at.to_rfc3339}; if that rotation was cut off, the next one can start at #{time_limit(running).to_rfc3339}")
      end
      open
    end

    def close_abandoned_rotations : Nil
      @persistence.rotations.in_flight.each do |rotation|
        next unless abandoned?(rotation)
        begin
          close_interrupted(rotation)
        rescue ex : RotationInFlight
          Log.warn { "#{ex.message}; the next tick tries again" }
        rescue ex : EventBus::Closed
          raise ex
        rescue ex
          Log.error(exception: ex) { "cannot close rotation #{rotation.id} of credential #{rotation.credential_id}, which was cut off; the next tick tries again" }
        end
      end
    end

    private def settle_earlier_rotation(c : Domain::Credential) : Nil
      abandoned_rotations(c).each do |earlier|
        next if close_interrupted(earlier)
        raise RotationInFlight.new("credential #{c.id} was being rotated until this very moment")
      end
    end

    private def abandoned?(rotation : Persistence::RotationRecord) : Bool
      Time.utc >= time_limit(rotation)
    end

    private def time_limit(rotation : Persistence::RotationRecord) : Time
      rotation.started_at + Rotators::Rotator::TIME_LIMIT
    end

    private def close_interrupted(rotation : Persistence::RotationRecord) : Bool
      reason = ""
      closed = @persistence.while_in_flight(rotation.id, wait: false) do |repos|
        stored = !repos.versions.find(rotation.id).nil?
        issued = stored ? "the secret it issued is stored as version #{rotation.id} and may be in use" : "a secret it issued may still be valid"
        reason = "interrupted while #{rotation.state}; #{issued}"
        repos.rotations.update_state(rotation.id, Persistence::RotationState::Inconsistent, reason)
      end
      unless closed
        return false unless @persistence.rotations.in_flight?(rotation.id)
        raise RotationInFlight.new("rotation #{rotation.id} of credential #{rotation.credential_id} cannot be closed, because another session has locked its row")
      end

      @bus.publish Events::AlertRaised.new(
        Events::Severity::Critical,
        "rotation #{rotation.id} for credential #{rotation.credential_id} was #{reason}",
        rotation.channels,
      )
      @bus.publish Events::RotationFailed.new(rotation.credential_id, rotation.id, reason, Events::Origin.new(channels: rotation.channels))
      true
    end

    private def claim(c : Domain::Credential, channels : Array(Policy::Channel)) : UUID
      record = Persistence::RotationRecord.new(
        id: UUID.random,
        credential_id: c.id,
        rotator_kind: c.kind,
        state: Persistence::RotationState::Generating,
        started_at: Time.utc,
        completed_at: nil,
        failure_reason: nil,
        channels: channels,
      )
      unless @persistence.rotations.insert(record)
        raise RotationInFlight.new("credential #{c.id} is already being rotated, by a process that started at the same moment")
      end
      record.id
    end

    private def advance(rotation_id : UUID, state : Persistence::RotationState) : Nil
      raise RotationTakenOver.new unless @persistence.rotations.update_state(rotation_id, state)
    end

    private def hold(rotation_id : UUID, & : Persistence::Repos ->) : Nil
      raise RotationTakenOver.new unless @persistence.while_in_flight(rotation_id) { |repos| yield repos }
    end

    private def store(c : Domain::Credential, rotator : Rotators::Rotator, secret : Domain::NewSecret, rotation_id : UUID) : Nil
      hold(rotation_id) do |repos|
        if envelope = @envelope
          SecretStore.new(repos.versions, envelope).store(c, secret, rotation_id)
          change(repos, c.id) do |now|
            now.copy_with(tags: now.tags.merge(rotator.next_tags(secret, committed: false)), pending_version_id: rotation_id)
          end
        end
        repos.rotations.update_state(rotation_id, Persistence::RotationState::Committing)
      end
    end

    private def make_current(repos : Persistence::Repos, id : UUID, rotation_id : UUID, next_tags : Hash(String, String)) : Nil
      change(repos, id) do |now|
        now.copy_with(
          tags: now.tags.merge(next_tags),
          current_version_id: @envelope ? rotation_id : now.current_version_id,
          pending_version_id: nil,
          previous_version_id: @envelope ? now.current_version_id : now.previous_version_id,
          last_rotated_at: Time.utc,
        )
      end
    end

    private def take_back(repos : Persistence::Repos, c : Domain::Credential, rotator : Rotators::Rotator, secret : Domain::NewSecret, rotation_id : UUID, still_valid : Bool) : Nil
      issued = rotator.next_tags(secret, committed: false)
      change(repos, c.id) do |now|
        tags = if still_valid
                 now.tags.merge(issued)
               elsif now.pending_version_id == rotation_id
                 now.tags.reject(issued.keys).merge(c.tags.select(issued.keys))
               else
                 now.tags
               end
        now.copy_with(tags: tags, pending_version_id: c.pending_version_id)
      end
      repos.versions.revoke(rotation_id) unless still_valid
    end

    private def change(repos : Persistence::Repos, id : UUID, & : Domain::Credential -> Domain::Credential) : Nil
      seen = repos.credentials.find(id)
      return if seen.nil? || (yield seen) == seen
      now = repos.credentials.find_to_change(id)
      repos.credentials.update(yield now) if now
    end

    private def withdraw(c : Domain::Credential, rotator : Rotators::Rotator, secret : Domain::NewSecret) : Bool
      attempt("withdraw the new secret of credential #{c.id}, which stays valid: #{secret.metadata}") do
        CRE::Http.within(Rotators::Rotator::TIME_LIMIT - Rotators::Rotator::WORKING_TIME) { rotator.rollback_apply(c, secret) }
      end
    end

    private def attempt(task : String, & : ->) : Bool
      yield
      true
    rescue error
      Log.error(exception: error) { "could not #{task}" }
      false
    end

    private def record_failure(
      c : Domain::Credential,
      rotator : Rotators::Rotator,
      secret : Domain::NewSecret?,
      rotation_id : UUID,
      state : Persistence::RotationState,
      reason : String,
      still_valid : Bool,
    ) : Nil
      attempt("record that rotation #{rotation_id} ended as #{state}: #{reason}") do
        @persistence.while_in_flight(rotation_id) do |repos|
          if secret && state.failed?
            take_back(repos, c, rotator, secret, rotation_id, still_valid)
          elsif secret && rotator.needs_delivery?
            make_current(repos, c.id, rotation_id, rotator.next_tags(secret, committed: false))
          end
          repos.rotations.update_state(rotation_id, state, reason)
        end
      end
    end

    private def report_failure(
      c : Domain::Credential,
      rotation_id : UUID,
      state : Persistence::RotationState,
      current_step : Symbol,
      reason : String,
      origin : Events::Origin,
    ) : Nil
      @bus.publish Events::RotationStepFailed.new(c.id, rotation_id, current_step, reason, origin)
      if state.inconsistent?
        stored = @envelope ? "; the new secret is stored as version #{rotation_id}" : ""
        @bus.publish Events::AlertRaised.new(
          severity: Events::Severity::Critical,
          message: "rotation #{rotation_id} for credential #{c.id} left in inconsistent state at #{current_step} step: #{reason}#{stored}",
          channels: origin.channels,
        )
      end
      @bus.publish Events::RotationFailed.new(c.id, rotation_id, reason, origin)
    end
  end
end
