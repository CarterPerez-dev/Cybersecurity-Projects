# ===================
# ©AngelaMos | 2026
# retry.cr
#
# HTTP requests with timeouts, tried up to three times
#
# A broken connection or an answer such as 502 leads to another attempt after a
# short random pause. Whoever creates something that must not exist twice has to
# pass attempts: 1, because the server may have done its part before the answer
# got lost. The HTTP::Client of Crystal 1.20 also repeats a request by itself,
# which OneShotClient prevents. Inside within, no request starts or waits for an
# answer once the time is up, whatever the timeouts are. A read timeout starts
# again with every piece of an answer, so PunctualSocket asks before each read
# how much time is left. It stands below TLS, where one read can take many
# pieces. The deadline belongs to the fiber, so a rotation does not cut short
# what Telegram sends meanwhile.
#
# Key exports:
#   request - returns the last answer, whatever its status
#   within - gives the requests of its block a common deadline
#   OutOfTime - raised instead of a request for which no time is left
#   Retry - the loop around the attempts
#   connect_timeout, read_timeout - 5 and 30 seconds, or what the operator sets
#
# Connects to:
#   bootstrap.cr - sets the timeouts from the environment
#   rotation_orchestrator.cr - runs the steps of a rotation inside within
#   client.cr (vault), client.cr (github) - create logins and tokens only once
#   secrets_client.cr, telegram.cr - send all their requests with it
# ===================

require "http/client"
require "log"
require "openssl"
require "socket"

class Fiber
  property http_deadline : Time::Instant?
end

module CRE::Http
  RETRY_STATUSES = {408, 425, 429, 500, 502, 503, 504}.to_set

  CONNECT_TIMEOUT = 5.seconds
  READ_TIMEOUT    = 30.seconds

  class_property connect_timeout : Time::Span = CONNECT_TIMEOUT
  class_property read_timeout : Time::Span = READ_TIMEOUT

  class OutOfTime < Exception
    def initialize(label : String)
      super("no time was left for the request #{label}")
    end
  end

  module Retry
    Log = ::Log.for("cre.http.retry")

    ATTEMPTS    = 3
    FIRST_PAUSE = 200.milliseconds

    def self.with(attempts : Int32, label : String, & : -> HTTP::Client::Response) : HTTP::Client::Response
      attempt = 0
      loop do
        attempt += 1
        begin
          response = yield
          return response unless RETRY_STATUSES.includes?(response.status_code) && attempt < attempts
          Log.warn { "#{label}: HTTP #{response.status_code} on attempt #{attempt}; retrying" }
        rescue ex : IO::Error
          raise ex unless attempt < attempts
          Log.warn(exception: ex) { "#{label}: transient error on attempt #{attempt}; retrying" }
        end
        sleep FIRST_PAUSE * (1 << (attempt - 1)) * Random.rand
      end
    end
  end

  private class PunctualSocket < TCPSocket
    def initialize(host : String, port : Int32, time_to_connect : Time::Span, @time_to_answer : -> Time::Span)
      super(host, port, connect_timeout: time_to_connect)
      self.write_timeout = @time_to_answer.call
      self.sync = false
    end

    private def unbuffered_read(slice : Bytes) : Int32
      self.read_timeout = @time_to_answer.call
      super
    rescue ex : IO::TimeoutError
      @time_to_answer.call
      raise ex
    end
  end

  private class OneShotClient < HTTP::Client
    property time_to_connect : Time::Span = CONNECT_TIMEOUT
    property time_to_answer : -> Time::Span = -> { READ_TIMEOUT }
    @connected = false

    private def io
      @io ||= connect
    end

    private def connect : IO
      raise IO::Error.new("no answer from #{host}: the connection broke or timed out") if @connected
      @connected = true

      name = host.lchop('[').rchop(']')
      socket = PunctualSocket.new(name, port, time_to_connect, time_to_answer)
      context = tls?
      return socket if context.nil?
      begin
        OpenSSL::SSL::Socket::Client.new(socket, context: context, sync_close: true, hostname: name.rchop('.'))
      rescue ex
        socket.close
        raise ex
      end
    end
  end

  def self.request(
    method : String,
    url : String,
    headers : HTTP::Headers,
    body : String = "",
    label : String = "http",
    attempts : Int32 = Retry::ATTEMPTS,
    patience : Time::Span = Time::Span.zero,
  ) : HTTP::Client::Response
    uri = URI.parse(url)
    request_target = String.build do |s|
      s << (uri.path.empty? ? "/" : uri.path)
      if (q = uri.query) && !q.empty?
        s << "?" << q
      end
    end
    Retry.with(attempts, label) do
      client = OneShotClient.new(uri)
      client.time_to_connect = time_left(connect_timeout, label)
      client.time_to_answer = -> { time_left(read_timeout + patience, label) }
      begin
        client.exec(method, request_target, headers: headers, body: body)
      ensure
        client.close
      end
    end
  end

  def self.within(limit : Time::Span, & : -> T) : T forall T
    fiber = Fiber.current
    outer = fiber.http_deadline
    fiber.http_deadline = Time.instant + limit
    begin
      yield
    ensure
      fiber.http_deadline = outer
    end
  end

  private def self.time_left(timeout : Time::Span, label : String) : Time::Span
    deadline = Fiber.current.http_deadline
    return timeout if deadline.nil?
    left = deadline - Time.instant
    raise OutOfTime.new(label) unless left > Time::Span.zero
    {timeout, left}.min
  end
end
