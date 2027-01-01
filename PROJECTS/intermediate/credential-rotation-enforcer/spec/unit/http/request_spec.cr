# ===================
# ©AngelaMos | 2026
# request_spec.cr
#
# Tests for how many requests CRE::Http.request really sends, and until when
#
# Crystal's HTTP::Client repeats a request by itself when no answer comes or the
# connection is closed. Asked twice, Vault creates two logins, and nobody learns
# of the first. WebMock, which other specs load, replaces that part of
# HTTP::Client, so a separate program sends the requests and counts them.
#
# Tests:
#   One attempt is one request, and three attempts are three
#   That holds without an answer, after a closed connection and for a 502
#   Nothing is sent any more once the time of the caller is up
#   An answer that is still coming in by then is not read to its end
#   The long poll of the Telegram bot outlasts the read timeout
#
# Connects to:
#   retry.cr - the code under test
#   request_counter.cr - the program that this spec compiles and runs
# ===================

require "../../spec_helper"
require "../../../src/cre/http/retry"

describe "CRE::Http.request" do
  it "sends a request as often as it is told to, however the server fails" do
    output = IO::Memory.new
    Process.run("crystal", ["run", "spec/support/request_counter.cr"], output: output, error: output)

    output.to_s.lines.should eq [
      "nothing: 1 of 1", "nothing: 3 of 3",
      "a closed connection: 1 of 1", "a closed connection: 3 of 3",
      "a 502: 1 of 1", "a 502: 3 of 3",
      "nothing until the time is up: 1 of 3",
      "a long poll without news: 1 of 3",
      "an answer in pieces: no time left",
    ]
  end

  it "names the request for which no time was left" do
    expect_raises(CRE::Http::OutOfTime, "no time was left for the request vault.PUT") do
      CRE::Http.within(Time::Span.zero) do
        CRE::Http.request("PUT", "http://vault.test/", HTTP::Headers.new, label: "vault.PUT")
      end
    end
  end

  it "gives the time of its caller to that fiber alone, and only until the block ends" do
    limited = Channel(Time::Instant?).new(1)
    CRE::Http.within(1.minute) do
      spawn { limited.send(Fiber.current.http_deadline) }
      limited.receive.should be_nil
      Fiber.current.http_deadline.should_not be_nil
    end
    Fiber.current.http_deadline.should be_nil
  end
end
