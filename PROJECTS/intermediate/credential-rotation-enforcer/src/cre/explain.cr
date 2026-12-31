# ===================
# ©AngelaMos | 2026
# explain.cr
#
# Joins the message of an error with the messages of its causes
#
# An error does not always say what went wrong. When Postgres cannot be reached,
# its driver raises DB::ConnectionRefused without a message, and the reason is
# in the causes. A message that an earlier one already quotes is left out. If
# there is none at all, the text is the name of the error's class.
#
# Connects to:
#   cli.cr - prints it when an unexpected error ends a command
#   rotation_orchestrator.cr - stores it as the reason of a failed rotation
#   audit_subscriber.cr - says with it why an entry could not be written
#   batch_sealer_scheduler.cr - says with it why a batch could not be sealed
#   repos.cr - says with it why a credential row cannot be read
# ===================

module CRE
  def self.explain(error : Exception) : String
    messages = [] of String
    cause = error
    while cause
      message = cause.message.presence
      messages << message if message && messages.none?(&.includes?(message))
      cause = cause.cause
    end
    messages.empty? ? error.class.name : messages.join(": ")
  end
end
