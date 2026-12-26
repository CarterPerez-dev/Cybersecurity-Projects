# ===================
# ©AngelaMos | 2026
# explain.cr
# ===================

module CRE
  # The message of the error alone is not enough: DB::ConnectionRefused has none, and the reason is in
  # the message of its cause.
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
