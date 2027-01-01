# ===================
# ©AngelaMos | 2026
# dsl.cr
#
# The policy keyword for the files in policies/
#
# A policy file requires this file and includes the module. Its blocks run when
# the program starts, before any command. An unknown action or a misspelled
# property of the credential already fails to compile. An unknown channel or a
# missing line raises BuilderError at the start, and then no command runs.
#
# Connects to:
#   builder.cr - has the lines that a policy block can use
#   policy.cr - REGISTRY collects the policies
#   production.cr.example, cre_demo.cr - are written with it
# ===================

require "./builder"
require "./policy"

module CRE::Policy::Dsl
  def policy(name : String, &)
    builder = CRE::Policy::Builder.new(name)
    with builder yield
    CRE::Policy::REGISTRY << builder.build
  end
end
