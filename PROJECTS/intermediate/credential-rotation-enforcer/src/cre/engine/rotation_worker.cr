# ===================
# ©AngelaMos | 2026
# rotation_worker.cr
# ===================

require "log"
require "./backoff"
require "./delivery"
require "./event_bus"
require "./rotation_orchestrator"
require "../events/credential_events"
require "../rotators/rotator"
require "../persistence/persistence"

module CRE::Engine
  class RotationRefused < Exception; end

  # RotationWorker is the subscriber that turns RotationScheduled events into
  # actual 4-step rotations, one at a time. It owns a kind -> Rotator dispatch
  # table populated at boot from env-var configuration (see cre run).
  #
  # It goes on taking requests while a rotation runs. Requests that waited for
  # it would fill the buffer, and then the whole bus would wait.
  class RotationWorker
    Log = ::Log.for("cre.rotation_worker")

    @ch : ::Channel(Events::Event)?
    @finished : ::Channel(Nil)
    @running : Bool
    @rotators : Hash(Symbol, Rotators::Rotator)
    @waiting : Hash(UUID, Events::RotationScheduled)

    def initialize(@bus : EventBus, @orchestrator : RotationOrchestrator, @persistence : Persistence::Persistence)
      @rotators = {} of Symbol => Rotators::Rotator
      @waiting = {} of UUID => Events::RotationScheduled
      @backoff = Backoff.new
      @finished = ::Channel(Nil).new
      @running = false
    end

    def register(kind : Symbol, rotator : Rotators::Rotator) : Nil
      @rotators[kind] = rotator
      Log.info { "registered rotator: #{kind}" }
    end

    def kinds : Array(Symbol)
      @rotators.keys
    end

    def rotator_for_kind(kind : Domain::CredentialKind) : Rotators::Rotator?
      @rotators[symbol_for_kind(kind)]?
    end

    # Raises RotationRefused or RotationInFlight, with the reason, when a request to rotate the
    # credential would come to nothing.
    def ensure_rotatable(cred : Domain::Credential) : Nil
      rotator_for(cred)
      @orchestrator.abandoned_rotations(cred)
    end

    def start : Nil
      @running = true
      requests = @bus.subscribe(buffer: 32, overflow: EventBus::Overflow::Block, &.is_a?(Events::RotationScheduled))
      @ch = requests
      spawn(name: "rotation-worker") { work(requests) }
    end

    # Returns once the rotation that is running has finished. The caller closes the database next, and
    # a rotation that loses it half way leaves a new secret behind that no row mentions.
    def stop : Nil
      @running = false
      @ch.try do |ch|
        ch.close
        @finished.receive?
      end
    end

    private def work(requests : ::Channel(Events::Event)) : Nil
      rotated = ::Channel(Nil).new
      rotating = false
      loop do
        select
        when request = requests.receive?
          break if request.nil? || !@running
          enqueue(request) if request.is_a?(Events::RotationScheduled)
        when rotated.receive
          rotating = false
        end

        next if rotating
        _, next_request = @waiting.shift? || next
        rotating = true
        spawn(name: "rotation") do
          handle(next_request)
          rotated.send(nil)
        end
      end
      rotated.receive if rotating
      @finished.close
    end

    # One request per credential is enough, because the policies ask again on every tick. A person's
    # request is kept: obsolete? never drops it, but it may drop the one that would replace it.
    private def enqueue(request : Events::RotationScheduled) : Nil
      waiting = @waiting[request.credential_id]?
      @waiting[request.credential_id] = request unless waiting && waiting.anchor.nil?
    end

    private def handle(ev : Events::RotationScheduled) : Nil
      cred = @persistence.credentials.find(ev.credential_id)
      if cred.nil?
        Log.warn { "RotationScheduled for missing credential #{ev.credential_id}" }
        return
      end
      return if obsolete?(ev, cred)

      note_outcome(cred, @orchestrator.run(cred, rotator_for(cred), ev.origin))
    rescue ex : RotationRefused
      Log.warn { "credential #{ev.credential_id} is not rotated: #{ex.message}" }
    rescue ex : RotationInFlight
      Log.info { "#{ex.message}; skipping" }
    rescue ex : EventBus::Closed
      Log.error { "the rotation of credential #{ev.credential_id} was broken off: #{ex.message}" }
    rescue ex
      Log.error(exception: ex) { "rotation_worker.handle failed for event #{ev.class.name}" }
    end

    private def rotator_for(cred : Domain::Credential) : Rotators::Rotator
      rotator = rotator_for_kind(cred.kind)
      raise RotationRefused.new("no rotator is configured for #{cred.kind}") if rotator.nil?
      raise RotationRefused.new("the #{rotator.kind} rotator declined it (missing required tags?)") unless rotator.can_rotate?(cred)

      # Nobody is around to fetch the new secret, so rotating it here would lock its consumer out.
      if rotator.needs_delivery? && cred.tag(Delivery::TAG).nil?
        raise RotationRefused.new("it has no '#{Delivery::TAG}' tag, so its consumer would lose access; rotate it with 'cre rotate' or set the tag")
      end
      rotator
    end

    # The policies ask on every tick until a credential is rotated, so a request may be older than the
    # rotation it asks for.
    private def obsolete?(ev : Events::RotationScheduled, cred : Domain::Credential) : Bool
      anchor = ev.anchor
      return false if anchor.nil?
      anchor != cred.rotation_anchor || @backoff.active?(cred.id)
    end

    private def note_outcome(cred : Domain::Credential, state : Persistence::RotationState) : Nil
      return @backoff.succeeded(cred.id) if state.completed?
      delay = @backoff.failed(cred.id)
      Log.warn { "rotation of credential #{cred.id} ended as #{state}; the policies leave it alone for #{delay}" }
    end

    private def symbol_for_kind(k : Domain::CredentialKind) : Symbol
      case k
      in .aws_secretsmgr? then :aws_secretsmgr
      in .vault_dynamic?  then :vault_dynamic
      in .github_pat?     then :github_pat
      in .env_file?       then :env_file
      end
    end
  end
end
