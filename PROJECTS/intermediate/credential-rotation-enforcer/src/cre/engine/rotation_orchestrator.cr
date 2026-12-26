# ===================
# ©AngelaMos | 2026
# rotation_orchestrator.cr
# ===================

require "log"
require "uuid"
require "./delivery"
require "./event_bus"
require "./secret_store"
require "../events/credential_events"
require "../events/system_events"
require "../explain"
require "../rotators/rotator"
require "../crypto/envelope"
require "../persistence/persistence"
require "../persistence/repos"

module CRE::Engine
  class VerifyFailed < Exception; end

  class RotationInFlight < Exception; end

  # The orchestrator drives a credential through the four-step rotation
  # contract (generate -> apply -> verify -> commit). Between verify and
  # commit, while the old secret still works, it hands the new one over:
  #   1. seals it with the optional Envelope into a credential_versions row,
  #   2. writes it to the file the credential's deliver_to tag names.
  # On success it bumps the credential's last_rotated_at and current/previous
  # version pointers so the policy evaluator no longer sees it as overdue.
  #
  # Failures before commit call rotator.rollback_apply and leave the old
  # secret in use. Commit failures mark the rotation as Inconsistent because
  # partial cloud-side stage transitions cannot always be undone client-side.
  # A secret that was handed over stays in use even then, and the old ones
  # that could not be revoked are left for the next rotation.
  #
  # Raises RotationInFlight while another process is rotating the credential.
  class RotationOrchestrator
    Log = ::Log.for("cre.rotator")

    def initialize(
      @bus : EventBus,
      @persistence : Persistence::Persistence,
      @envelope : Crypto::Envelope? = nil,
    )
    end

    def run(c : Domain::Credential, rotator : Rotators::Rotator, origin : Events::Origin = Events::Origin.new) : Persistence::RotationState
      settle_earlier_rotation(c, origin)
      rotation_id = UUID.random
      record = Persistence::RotationRecord.new(
        id: rotation_id,
        credential_id: c.id,
        rotator_kind: c.kind,
        state: Persistence::RotationState::Generating,
        started_at: Time.utc,
        completed_at: nil,
        failure_reason: nil,
      )
      unless @persistence.rotations.insert(record)
        raise RotationInFlight.new("credential #{c.id} is already being rotated, by a process that started at the same moment")
      end
      @bus.publish Events::RotationStarted.new(c.id, rotation_id, rotator.kind.to_s, origin)

      new_secret = nil
      version_id = nil
      current_step = :generate
      begin
        if @envelope.nil? && rotator.needs_delivery?
          raise Rotators::RotatorError.new("no KEK is configured, so the new secret could not be stored")
        end
        @bus.publish Events::RotationStepStarted.new(c.id, rotation_id, :generate, origin)
        new_secret = rotator.generate(c)
        @persistence.rotations.update_state(rotation_id, Persistence::RotationState::Applying)
        @bus.publish Events::RotationStepCompleted.new(c.id, rotation_id, :generate, origin)

        current_step = :apply
        @bus.publish Events::RotationStepStarted.new(c.id, rotation_id, :apply, origin)
        rotator.apply(c, new_secret)
        @persistence.rotations.update_state(rotation_id, Persistence::RotationState::Verifying)
        @bus.publish Events::RotationStepCompleted.new(c.id, rotation_id, :apply, origin)

        current_step = :verify
        @bus.publish Events::RotationStepStarted.new(c.id, rotation_id, :verify, origin)
        ok = rotator.verify(c, new_secret)
        raise VerifyFailed.new("verify returned false") unless ok
        @bus.publish Events::RotationStepCompleted.new(c.id, rotation_id, :verify, origin)

        # Delivery comes last here: once the consumer has the new secret, nothing may fail before
        # commit, because a failure withdraws that secret.
        current_step = :deliver
        version_id = @envelope.try { |envelope| SecretStore.new(@persistence, envelope).store(c, new_secret) }
        @persistence.rotations.update_state(rotation_id, Persistence::RotationState::Committing)
        Delivery.deliver(c, new_secret)

        current_step = :commit
        @bus.publish Events::RotationStepStarted.new(c.id, rotation_id, :commit, origin)
        rotator.commit(c, new_secret)
        @bus.publish Events::RotationStepCompleted.new(c.id, rotation_id, :commit, origin)

        finalize_success(c, rotator, new_secret, version_id, rotation_id, origin)
        Persistence::RotationState::Completed
      rescue ex
        if new_secret
          withdraw(c, rotator, new_secret, version_id) if current_step != :commit
          keep(c, rotator, new_secret, version_id) if current_step == :commit && rotator.needs_delivery?
        end
        finalize_failure(c, rotation_id, version_id, current_step, ex, origin)
      end
    end

    # The rotations of the credential that were cut off and never closed. Raises RotationInFlight while
    # one of them may still be running.
    def abandoned_rotations(c : Domain::Credential) : Array(Persistence::RotationRecord)
      open = @persistence.rotations.in_flight.select(&.credential_id.==(c.id))
      open.each do |rotation|
        limit = rotation.started_at + Rotators::Rotator::TIME_LIMIT
        next if Time.utc >= limit
        raise RotationInFlight.new("credential #{c.id} is already being rotated, since #{rotation.started_at.to_rfc3339}; if that rotation was cut off, the next one can start at #{limit.to_rfc3339}")
      end
      open
    end

    # Nothing else ends a rotation whose process died, so without this its credential would count
    # as being rotated for ever.
    private def settle_earlier_rotation(c : Domain::Credential, origin : Events::Origin) : Nil
      abandoned_rotations(c).each do |earlier|
        reason = "interrupted while #{earlier.state}"
        @persistence.rotations.update_state(earlier.id, Persistence::RotationState::Inconsistent, reason)
        @bus.publish Events::RotationFailed.new(c.id, earlier.id, reason, Events::Origin.new(channels: origin.channels))
        @bus.publish Events::AlertRaised.new(
          Events::Severity::Critical,
          "rotation #{earlier.id} for credential #{c.id} was #{reason} and starts over; a secret it issued may still be valid",
          origin.channels,
        )
      end
    end

    private def withdraw(c : Domain::Credential, rotator : Rotators::Rotator, secret : Domain::NewSecret, version_id : UUID?) : Nil
      rotator.rollback_apply(c, secret)
      @persistence.versions.revoke(version_id) if version_id
    rescue error
      Log.error(exception: error) { "could not withdraw the new secret of credential #{c.id}, which stays valid: #{secret.metadata}" }
    end

    # The consumer has a secret that was handed over, whatever became of the old one. Left
    # unrecorded, it would be replaced on the next tick and stay valid with nobody knowing its id.
    private def keep(c : Domain::Credential, rotator : Rotators::Rotator, secret : Domain::NewSecret, version_id : UUID?) : Nil
      bump_credential(c.id, version_id, rotator.next_tags(secret, committed: false))
    rescue error
      Log.error(exception: error) { "could not record the new secret of credential #{c.id}: #{secret.metadata}" }
    end

    private def finalize_success(
      c : Domain::Credential,
      rotator : Rotators::Rotator,
      secret : Domain::NewSecret,
      version_id : UUID?,
      rotation_id : UUID,
      origin : Events::Origin,
    ) : Nil
      bump_credential(c.id, version_id, rotator.next_tags(secret, committed: true))
      @persistence.rotations.update_state(rotation_id, Persistence::RotationState::Completed)
      @bus.publish Events::RotationCompleted.new(c.id, rotation_id, origin)
    end

    private def finalize_failure(
      c : Domain::Credential,
      rotation_id : UUID,
      version_id : UUID?,
      current_step : Symbol,
      ex : Exception,
      origin : Events::Origin,
    ) : Persistence::RotationState
      reason = CRE.explain(ex)
      terminal_state = current_step == :commit ? Persistence::RotationState::Inconsistent : Persistence::RotationState::Failed

      @persistence.rotations.update_state(rotation_id, terminal_state, reason)
      @bus.publish Events::RotationStepFailed.new(c.id, rotation_id, current_step, reason, origin)
      @bus.publish Events::RotationFailed.new(c.id, rotation_id, reason, origin)

      if terminal_state == Persistence::RotationState::Inconsistent
        stored = version_id ? "; the new secret is stored as version #{version_id}" : ""
        @bus.publish Events::AlertRaised.new(
          severity: Events::Severity::Critical,
          message: "rotation #{rotation_id} for credential #{c.id} left in inconsistent state at commit step: #{reason}#{stored}",
          channels: origin.channels,
        )
      end

      terminal_state
    end

    # Starts from the stored row and not from the one the rotation was started with, because an
    # operator may have edited name or tags since.
    private def bump_credential(id : UUID, new_version_id : UUID?, next_tags : Hash(String, String)) : Nil
      c = @persistence.credentials.find(id)
      return if c.nil?

      now = Time.utc
      replaced = new_version_id && new_version_id != c.current_version_id
      updated = Domain::Credential.new(
        id: c.id,
        external_id: c.external_id,
        kind: c.kind,
        name: c.name,
        tags: c.tags.merge(next_tags),
        current_version_id: new_version_id || c.current_version_id,
        pending_version_id: nil,
        previous_version_id: replaced ? c.current_version_id : c.previous_version_id,
        created_at: c.created_at,
        updated_at: now,
        last_rotated_at: now,
      )
      @persistence.credentials.update(updated)
    end
  end
end
