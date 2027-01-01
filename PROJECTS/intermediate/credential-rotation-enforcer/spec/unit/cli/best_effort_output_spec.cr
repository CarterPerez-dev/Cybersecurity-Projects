# ===================
# ©AngelaMos | 2026
# best_effort_output_spec.cr
#
# Tests for the output of a command that has to finish without a reader, too
#
# The last test is about a setting that Crystal has since 1.22. An older
# compiler leaves it out without a word.
#
# Tests:
#   Everything goes through as long as somebody reads
#   What nobody reads is lost, and the next write is not an error either
#   Crystal does not end the program when its reader has left
#
# Connects to:
#   best_effort_output.cr - the code under test
#   abandoned_output.cr - an output whose reader leaves
# ===================

require "../../spec_helper"
require "../../support/abandoned_output"
require "../../../src/cre/cli/best_effort_output"

private alias BestEffortOutput = CRE::Cli::BestEffortOutput

describe BestEffortOutput do
  it "passes on what somebody reads, and goes on when nobody does any more" do
    reader = AbandonedOutput.new(lines_read: 1)
    output = BestEffortOutput.new(reader)

    output.puts "rotating"
    2.times { output.puts "rotated" }
    output.flush

    reader.to_s.should eq "rotating\n"
    reader.lost.to_s.should eq "rotated\nrotated\n"
  end

  {% if IO::FileDescriptor.has_method?("exit_on_broken_pipe=") %}
    it "keeps the program alive whose output is a pipe that nobody reads" do
      IO.pipe do |reader, writer|
        writer.exit_on_broken_pipe = true
        reader.close

        output = BestEffortOutput.new(writer)
        output.puts "rotated"
        output.flush

        writer.exit_on_broken_pipe?.should be_false
      end
    end
  {% end %}
end
