# ===================
# ©AngelaMos | 2026
# builder_spec.cr
#
# Tests for the policy builder and the mistakes that it refuses
#
# Tests:
#   A complete policy keeps every setting
#   An unknown channel is refused, and the error names the valid ones
#   A warn_at that is not shorter than max_age is refused
#   A policy without match, max_age or enforce is refused
#
# Connects to:
#   builder.cr - the code under test
# ===================

require "../../spec_helper"
require "../../../src/cre/policy/builder"

describe CRE::Policy::Builder do
  it "builds a complete policy" do
    b = CRE::Policy::Builder.new("p1")
    b.description("desc")
    b.match(&.kind.env_file?)
    b.max_age(30.days)
    b.warn_at(25.days)
    b.enforce(CRE::Policy::Action::RotateImmediately)
    b.notify_via(CRE::Policy::Channel::Telegram, CRE::Policy::Channel::StructuredLog)

    p = b.build
    p.name.should eq "p1"
    p.description.should eq "desc"
    p.max_age.should eq 30.days
    p.warn_at.should eq 25.days
    p.enforce_action.should eq CRE::Policy::Action::RotateImmediately
    p.notify_channels.size.should eq 2
  end

  it "refuses a channel that nothing delivers to, and names the ones there are" do
    b = CRE::Policy::Builder.new("p")
    expect_raises(CRE::Policy::BuilderError, "unknown channel 'email' in policy 'p' (valid: telegram, structured_log)") { b.notify_via(:email) }
  end

  it "refuses a warn_at that could never warn" do
    b = CRE::Policy::Builder.new("p")
    b.match { |_c| true }
    b.max_age(7.days)
    b.warn_at(7.days)
    b.enforce(CRE::Policy::Action::NotifyOnly)
    expect_raises(CRE::Policy::BuilderError, /warn_at/) { b.build }
  end

  it "raises on missing match" do
    b = CRE::Policy::Builder.new("p")
    b.max_age(7.days)
    b.enforce(CRE::Policy::Action::NotifyOnly)
    expect_raises(CRE::Policy::BuilderError, /match/) { b.build }
  end

  it "raises on missing max_age" do
    b = CRE::Policy::Builder.new("p")
    b.match { |_c| true }
    b.enforce(CRE::Policy::Action::NotifyOnly)
    expect_raises(CRE::Policy::BuilderError, /max_age/) { b.build }
  end

  it "raises on missing enforce" do
    b = CRE::Policy::Builder.new("p")
    b.match { |_c| true }
    b.max_age(7.days)
    expect_raises(CRE::Policy::BuilderError, /enforce/) { b.build }
  end
end
