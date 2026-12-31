# ===================
# ©AngelaMos | 2026
# request_spec.cr
#
# Test for how many requests CRE::Http.request really sends
#
# Crystal's HTTP::Client repeats a request by itself when no answer comes or the
# connection is closed. Asked twice, Vault creates two logins, and nobody learns
# of the first. WebMock, which other specs load, replaces that part of
# HTTP::Client, so a separate program sends the requests and counts them.
#
# Tests:
#   One attempt is one request, and three attempts are three
#   That holds without an answer, after a closed connection and for a 502
#
# Connects to:
#   retry.cr - the code under test
#   request_counter.cr - the program that this spec compiles and runs
# ===================

require "../../spec_helper"

describe "CRE::Http.request" do
  it "sends a request as often as it is told to, however the server fails" do
    output = IO::Memory.new
    Process.run("crystal", ["run", "spec/support/request_counter.cr"], env: {"CRE_HTTP_READ_TIMEOUT_S" => "0.3"}, output: output, error: output)

    output.to_s.lines.should eq [
      "nothing: 1 of 1", "nothing: 3 of 3",
      "a closed connection: 1 of 1", "a closed connection: 3 of 3",
      "a 502: 1 of 1", "a 502: 3 of 3",
    ]
  end
end
