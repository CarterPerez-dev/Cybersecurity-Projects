# ===================
# ©AngelaMos | 2026
# request_spec.cr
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
