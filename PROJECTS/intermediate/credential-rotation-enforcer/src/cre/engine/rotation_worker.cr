# ===================
# ©AngelaMos | 2026
# rotation_worker.cr
#
# Subscriber that turns RotationScheduled events into rotations, one by one
#
# One fiber takes requests while another one rotates, so a slow API never holds
# up the bus. At most one request per credential waits. A policy's request is
# dropped if the credential was rotated in the meantime or its backoff is not
# over, a person's request is not. On every tick the second fiber also closes
# the rotations that were cut off, because nobody would hear of one until its
# credential is due again. stop waits for the rotation that is running.
#
# Key exports:
#   RotationWorker - register, start, stop, and ensure_rotatable to ask first
#   RotationRefused - says why a credential is not rotated
#
# Connects to:
#   rotation_orchestrator.cr, backoff.cr - run a rotation, pause after failure
#   bootstrap.cr - registers a rotator for every configured integration
#   evaluator.cr, telegram_bot.cr - publish the requests
#   scheduler.cr - publishes the ticks
# ===================

require "log"
require "./backoff"
require "./delivery"
require "./event_bus"
require "./rotation_orchestrator"
require "../events/credential_events"
require "../events/system_events"
require "../rotators/rotator"
require "../persistence/persistence"

module CRE::Engine
  class RotationRefused < Exception; end

  class RotationWorker
    Log = ::Log.for("cre.rotation_worker")

    @ch : ::Channel(Events::Event)?
    @finished : ::Channel(Nil)
    @running : Bool
    @ticked : Bool
    @rotators : Hash(Symbol, Rotators::Rotator)
    @waiting : Hash(UUID, Events::RotationScheduled)

    def initialize(@bus : EventBus, @orchestrator : RotationOrchestrator, @persistence : Persistence::Persistence)
      @rotators = {} of Symbol => Rotators::Rotator
      @waiting = {} of UUID => Events::RotationScheduled
      @backoff = Backoff.new
      @finished = ::Channel(Nil).new
      @running = false
      @ticked = false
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

    def ensure_rotatable(cred : Domain::Credential) : Nil
      rotator_for(cred)
      @orchestrator.abandoned_rotations(cred)
    end

    def start : Nil
      @running = true
      events = @bus.subscribe(buffer: 32, overflow: EventBus::Overflow::Block, &.is_a?(Events::RotationScheduled | Events::SchedulerTick))
      @ch = events
      spawn(name: "rotation-worker") { work(events) }
    end

    def stop : Nil
      @running = false
      @ch.try do |ch|
        ch.close
        @finished.receive?
      end
    end

    private def work(events : ::Channel(Events::Event)) : Nil
      done = ::Channel(Nil).new
      busy = false
      loop do
        select
        when event = events.receive?
          break if event.nil? || !@running
          case event
          when Events::RotationScheduled then enqueue(event)
          when Events::SchedulerTick     then @ticked = true
          end
        when done.receive
          busy = false
        end

        next if busy || (@waiting.empty? && !@ticked)
        busy = true
        spawn(name: "rotation") do
          close_abandoned_rotations if @ticked
          @waiting.shift?.try { |_, request| handle(request) }
          done.send(nil)
        end
      end
      done.receive if busy
      @finished.close
    end

    private def enqueue(request : Events::RotationScheduled) : Nil
      waiting = @waiting[request.credential_id]?
      @waiting[request.credential_id] = request unless waiting && waiting.anchor.nil?
    end

    private def close_abandoned_rotations : Nil
      @ticked = false
      @orchestrator.close_abandoned_rotations
    rescue EventBus::Closed
    rescue ex
      Log.error(exception: ex) { "cannot look for rotations that were cut off; the next tick tries again" }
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
      Log.error(exception: ex) { "cannot rotate credential #{ev.credential_id}" }
    end

    private def rotator_for(cred : Domain::Credential) : Rotators::Rotator
      rotator = rotator_for_kind(cred.kind)
      raise RotationRefused.new("no rotator is configured for #{cred.kind}") if rotator.nil?
      raise RotationRefused.new("the #{rotator.kind} rotator declined it (missing required tags?)") unless rotator.can_rotate?(cred)

      if rotator.needs_delivery? && cred.tag(Delivery::TAG).nil?
        raise RotationRefused.new("it has no '#{Delivery::TAG}' tag, so its consumer would lose access; rotate it with 'cre rotate' or set the tag")
      end
      rotator
    end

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
