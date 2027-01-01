# ===================
# ©AngelaMos | 2026
# explain.cr
#
# Joins the message of an error with the messages of its causes
#
# An error does not always say what went wrong. When Postgres cannot be reached,
# its driver raises DB::ConnectionRefused without a message, and the reason is
# in the causes. A message that an earlier one already quotes is left out. If
# there is none at all, the text is the name of the error's class. A server may
# have put anything into its answer, so the text is made fit for one line.
#
# Key exports:
#   CRE.explain - the whole story of an error
#   CRE.one_line - a text without line breaks and escape sequences
#
# Connects to:
#   cli.cr - prints it when an unexpected error ends a command
#   rotation_orchestrator.cr - stores it as the reason of a failed rotation
#   audit_subscriber.cr - says with it why an entry could not be written
#   batch_sealer_scheduler.cr - says with it why a batch could not be sealed
#   repos.cr - says with it why a credential row cannot be read
#   renderer.cr - keeps with one_line every text inside its line
# ===================

module CRE
  ESCAPE_SEQUENCE = /\e\[[0-9;?]*[a-zA-Z]/
  INVISIBLE       = /[[:cntrl:]\p{Cf}\p{Zl}\p{Zp}]+/

  def self.explain(error : Exception) : String
    messages = [] of String
    cause = error
    while cause
      message = cause.message.presence
      messages << message if message && messages.none?(&.includes?(message))
      cause = cause.cause
    end
    one_line(messages.empty? ? error.class.name : messages.join(": "))
  end

  def self.one_line(text : String) : String
    text.scrub.gsub(ESCAPE_SEQUENCE, "").gsub(INVISIBLE, " ").strip
  end
end
