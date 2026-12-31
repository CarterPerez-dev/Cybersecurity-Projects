# ===================
# ©AngelaMos | 2026
# policy_spec.cr
#
# Tests for what a policy says about the age of a credential
#
# Tests:
#   The matcher decides which credentials a policy is for
#   Age counts from the last rotation, or from created_at if there was none
#   An edit of the credential does not reset its age
#   The warning window lies between warn_at and max_age
#
# Connects to:
#   policy.cr - the code under test
# ===================

require "../../spec_helper"
require "../../../src/cre/policy/policy"

describe CRE::Policy::Policy do
  it "matches via the matcher" do
    p = CRE::Policy::Policy.new(
      name: "p1",
      description: nil,
      matcher: ->(c : CRE::Domain::Credential) { c.kind.env_file? },
      max_age: 30.days,
      warn_at: nil,
      enforce_action: CRE::Policy::Action::NotifyOnly,
      notify_channels: [] of CRE::Policy::Channel,
    )

    matching = CRE::Domain::Credential.new(
      id: UUID.random, external_id: "x", kind: CRE::Domain::CredentialKind::EnvFile,
      name: "n", tags: {} of String => String,
    )
    other = CRE::Domain::Credential.new(
      id: UUID.random, external_id: "y", kind: CRE::Domain::CredentialKind::GithubPat,
      name: "n", tags: {} of String => String,
    )

    p.matches?(matching).should be_true
    p.matches?(other).should be_false
  end

  it "detects overdue based on rotation_anchor + max_age" do
    p = CRE::Policy::Policy.new(
      name: "p", description: nil,
      matcher: ->(_c : CRE::Domain::Credential) { true },
      max_age: 7.days, warn_at: nil,
      enforce_action: CRE::Policy::Action::NotifyOnly,
      notify_channels: [] of CRE::Policy::Channel,
    )

    fresh = CRE::Domain::Credential.new(
      id: UUID.random, external_id: "f",
      kind: CRE::Domain::CredentialKind::EnvFile,
      name: "n", tags: {} of String => String,
      last_rotated_at: Time.utc - 1.day,
    )
    stale = CRE::Domain::Credential.new(
      id: UUID.random, external_id: "s",
      kind: CRE::Domain::CredentialKind::EnvFile,
      name: "n", tags: {} of String => String,
      last_rotated_at: Time.utc - 30.days,
    )

    p.overdue?(fresh).should be_false
    p.overdue?(stale).should be_true
  end

  it "treats never-rotated credentials by created_at" do
    p = CRE::Policy::Policy.new(
      name: "p", description: nil,
      matcher: ->(_c : CRE::Domain::Credential) { true },
      max_age: 7.days, warn_at: nil,
      enforce_action: CRE::Policy::Action::NotifyOnly,
      notify_channels: [] of CRE::Policy::Channel,
    )

    aged = CRE::Domain::Credential.new(
      id: UUID.random, external_id: "a",
      kind: CRE::Domain::CredentialKind::EnvFile,
      name: "n", tags: {} of String => String,
      created_at: Time.utc - 30.days,
    )
    p.overdue?(aged).should be_true
  end

  it "ignores updated_at (renaming a credential does not reset rotation clock)" do
    p = CRE::Policy::Policy.new(
      name: "p", description: nil,
      matcher: ->(_c : CRE::Domain::Credential) { true },
      max_age: 7.days, warn_at: nil,
      enforce_action: CRE::Policy::Action::NotifyOnly,
      notify_channels: [] of CRE::Policy::Channel,
    )

    just_renamed = CRE::Domain::Credential.new(
      id: UUID.random, external_id: "x",
      kind: CRE::Domain::CredentialKind::EnvFile,
      name: "n", tags: {} of String => String,
      created_at: Time.utc - 30.days,
      updated_at: Time.utc,
      last_rotated_at: Time.utc - 30.days,
    )
    p.overdue?(just_renamed).should be_true
  end

  it "computes warning window" do
    p = CRE::Policy::Policy.new(
      name: "p", description: nil,
      matcher: ->(_c : CRE::Domain::Credential) { true },
      max_age: 30.days, warn_at: 25.days,
      enforce_action: CRE::Policy::Action::NotifyOnly,
      notify_channels: [] of CRE::Policy::Channel,
    )

    young = CRE::Domain::Credential.new(
      id: UUID.random, external_id: "y", kind: CRE::Domain::CredentialKind::EnvFile,
      name: "n", tags: {} of String => String,
      last_rotated_at: Time.utc - 10.days,
    )
    warning = CRE::Domain::Credential.new(
      id: UUID.random, external_id: "w", kind: CRE::Domain::CredentialKind::EnvFile,
      name: "n", tags: {} of String => String,
      last_rotated_at: Time.utc - 27.days,
    )
    overdue = CRE::Domain::Credential.new(
      id: UUID.random, external_id: "o", kind: CRE::Domain::CredentialKind::EnvFile,
      name: "n", tags: {} of String => String,
      last_rotated_at: Time.utc - 31.days,
    )

    p.in_warning_window?(young).should be_false
    p.in_warning_window?(warning).should be_true
    p.in_warning_window?(overdue).should be_false
  end
end
