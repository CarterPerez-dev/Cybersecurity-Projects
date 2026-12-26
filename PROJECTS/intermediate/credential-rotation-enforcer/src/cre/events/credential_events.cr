# ===================
# ©AngelaMos | 2026
# credential_events.cr
# ===================

require "uuid"
require "./event"

module CRE::Events
  SYSTEM_ACTOR = "system"

  # Every event of a rotation has to carry this, because the subscribers have no other way to know who
  # asked for the rotation and which notifiers may report it.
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

    # The rotation_anchor for which a policy asked for this rotation. Once the credential has
    # another one, it has been rotated since. A person's request has none and always counts.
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
    def initialize(credential_id : UUID, rotation_id : UUID, origin : Origin = Origin.new)
      super(credential_id, rotation_id, origin)
    end
  end

  class RotationFailed < RotationEvent
    getter reason : String

    def initialize(credential_id : UUID, rotation_id : UUID, @reason : String, origin : Origin = Origin.new)
      super(credential_id, rotation_id, origin)
    end
  end
end
