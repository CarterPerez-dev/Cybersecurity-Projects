# ===================
# ©AngelaMos | 2026
# retry.cr
#
# HTTP requests with timeouts, tried up to three times
#
# A broken connection or an answer such as 502 leads to another attempt after a
# short random pause. Whoever creates something with a request has to pass
# attempts: 1, because the server may have done its part before the answer got
# lost. Crystal's HTTP::Client also repeats a request by itself, which
# OneShotClient prevents. With more attempts or longer timeouts, check
# Rotator::TIME_LIMIT: it has to stay longer than the slowest rotation.
#
# Key exports:
#   request - returns the last answer, whatever its status
#   Retry - the loop around the attempts
#   CONNECT_TIMEOUT, READ_TIMEOUT - 5 and 30 seconds, or what the operator sets
#
# Connects to:
#   client.cr (vault), client.cr (github) - create logins and tokens only once
#   secrets_client.cr, telegram.cr - send all their requests with it
# ===================

require "http/client"
require "log"

module CRE::Http
  RETRY_STATUSES = {408, 425, 429, 500, 502, 503, 504}.to_set

  module Retry
    Log = ::Log.for("cre.http.retry")

    ATTEMPTS = 3

    def self.with(
      *,
      attempts : Int32 = ATTEMPTS,
      base_delay : Time::Span = 200.milliseconds,
      max_delay : Time::Span = 2.seconds,
      retry_statuses : Set(Int32) = RETRY_STATUSES,
      label : String = "http",
      &block : -> HTTP::Client::Response
    ) : HTTP::Client::Response
      attempt = 0
      loop do
        attempt += 1
        begin
          response = block.call
          if retry_statuses.includes?(response.status_code) && attempt < attempts
            Log.warn { "#{label}: HTTP #{response.status_code} on attempt #{attempt}; retrying" }
            sleep_with_jitter(base_delay, max_delay, attempt)
            next
          end
          return response
        rescue ex : IO::TimeoutError | Socket::ConnectError | IO::Error
          if attempt < attempts
            Log.warn(exception: ex) { "#{label}: transient error on attempt #{attempt}; retrying" }
            sleep_with_jitter(base_delay, max_delay, attempt)
            next
          end
          raise ex
        end
      end
    end

    private def self.sleep_with_jitter(base : Time::Span, ceiling : Time::Span, attempt : Int32) : Nil
      backoff_ms = base.total_milliseconds * (1 << (attempt - 1))
      capped_ms = Math.min(backoff_ms, ceiling.total_milliseconds)
      jittered = (capped_ms * Random.rand).to_i
      sleep jittered.milliseconds
    end
  end

  private class OneShotClient < HTTP::Client
    @connected = false

    private def io
      raise IO::Error.new("no answer from #{host}: the connection broke or timed out") if @connected && @io.nil?
      @connected = true
      super
    end
  end

  CONNECT_TIMEOUT = ((ENV["CRE_HTTP_CONNECT_TIMEOUT_S"]? || "5").to_f).seconds
  READ_TIMEOUT    = ((ENV["CRE_HTTP_READ_TIMEOUT_S"]? || "30").to_f).seconds

  def self.request(method : String, url : String, headers : HTTP::Headers, body : String = "", label : String = "http", attempts : Int32 = Retry::ATTEMPTS) : HTTP::Client::Response
    uri = URI.parse(url)
    request_target = String.build do |s|
      s << (uri.path.empty? ? "/" : uri.path)
      if (q = uri.query) && !q.empty?
        s << "?" << q
      end
    end
    Retry.with(label: label, attempts: attempts) do
      client = OneShotClient.new(uri)
      client.connect_timeout = CONNECT_TIMEOUT
      client.read_timeout = READ_TIMEOUT
      begin
        client.exec(method, request_target, headers: headers, body: body)
      ensure
        client.close
      end
    end
  end
end
