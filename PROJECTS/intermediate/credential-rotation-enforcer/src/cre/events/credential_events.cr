# ===================
# ©AngelaMos | 2026
# credential_events.cr
#
# Events about one credential: violations, requests and rotations
#
# Every event of a rotation has to get the Origin of its request. Subscribers
# learn from nothing else who asked for it and which notifiers may report it.
# Leaving it out is no error: the event then counts as one of cre itself and
# goes to every notifier. anchor is the rotation_anchor that a policy saw when
# it asked, and nil in the request of a person. Only the two events that end a
# rotation take a time, because they may be recorded long after it.
#
# Key exports:
#   Origin - who asked for a rotation, and which channels may report it
#   PolicyViolation, RotationScheduled - a violation, a request to rotate
#   RotationEvent - base class of the six events of a rotation
#
# Connects to:
#   rotation_orchestrator.cr - publishes the events of a rotation
#   evaluator.cr, telegram_bot.cr - publish the requests
#   rotation_worker.cr - compares anchor before it rotates
#   audit_subscriber.cr - records the end of a rotation, if need be later
# ===================

require "uuid"
require "./event"

module CRE::Events
  SYSTEM_ACTOR = "system"

  record Origin, actor : String = SYSTEM_ACTOR, channels : Array(Policy::Channel) = [] of Policy::Channel

  abstract class CredentialEvent < Event
    getter credential_id : UUID

    def initialize(@credential_id : UUID)
      super()
    end
  end

  class PolicyViolation < CredentialEvent
    getter policy_name : String
    getter reason : String

    def initialize(credential_id : UUID, @policy_name : String, @reason : String, @channels : Array(Policy::Channel) = [] of Policy::Channel)
      super(credential_id)
    end
  end

  class RotationScheduled < CredentialEvent
    getter rotator_kind : String
    getter origin : Origin

    getter anchor : Time?

    def initialize(credential_id : UUID, @rotator_kind : String, @origin : Origin = Origin.new, @anchor : Time? = nil)
      super(credential_id)
    end
  end

  abstract class RotationEvent < CredentialEvent
    getter rotation_id : UUID
    getter actor : String

    def initialize(credential_id : UUID, @rotation_id : UUID, origin : Origin)
      super(credential_id)
      @actor = origin.actor
      @channels = origin.channels
    end
  end

  class RotationStarted < RotationEvent
    getter rotator_kind : String

    def initialize(credential_id : UUID, rotation_id : UUID, @rotator_kind : String, origin : Origin = Origin.new)
      super(credential_id, rotation_id, origin)
    end
  end

  class RotationStepStarted < RotationEvent
    getter step : Symbol

    def initialize(credential_id : UUID, rotation_id : UUID, @step : Symbol, origin : Origin = Origin.new)
      super(credential_id, rotation_id, origin)
    end
  end

  class RotationStepCompleted < RotationEvent
    getter step : Symbol

    def initialize(credential_id : UUID, rotation_id : UUID, @step : Symbol, origin : Origin = Origin.new)
      super(credential_id, rotation_id, origin)
    end
  end

  class RotationStepFailed < RotationEvent
    getter step : Symbol
    getter error : String

    def initialize(credential_id : UUID, rotation_id : UUID, @step : Symbol, @error : String, origin : Origin = Origin.new)
      super(credential_id, rotation_id, origin)
    end
  end

  class RotationCompleted < RotationEvent
    def initialize(credential_id : UUID, rotation_id : UUID, origin : Origin = Origin.new, @occurred_at : Time = Time.utc)
      super(credential_id, rotation_id, origin)
    end
  end

  class RotationFailed < RotationEvent
    getter reason : String

    def initialize(credential_id : UUID, rotation_id : UUID, @reason : String, origin : Origin = Origin.new, @occurred_at : Time = Time.utc)
      super(credential_id, rotation_id, origin)
    end
  end
end
