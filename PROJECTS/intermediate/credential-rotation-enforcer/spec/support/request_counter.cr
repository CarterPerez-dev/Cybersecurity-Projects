# ===================
# ©AngelaMos | 2026
# request_counter.cr
#
# Program that counts the requests that CRE::Http.request really sends
#
# It has to stay a program of its own, because WebMock replaces the part of
# HTTP::Client that repeats a request by itself. A local server fails in three
# ways (no answer, a closed connection, a 502), each with 1 and 3 attempts.
#
# Connects to:
#   retry.cr - has the request method
#   request_spec.cr - runs the program and checks what it prints
# ===================

require "socket"
require "../../src/cre/http/retry"

private BAD_GATEWAY = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
private ANSWERS     = {"nothing" => nil, "a closed connection" => "", "a 502" => BAD_GATEWAY}

private def count_requests(answer : String?, attempts : Int32) : Int32
  requests = 0
  unanswered = [] of TCPSocket
  server = TCPServer.new("127.0.0.1", 0)
  url = "http://#{server.local_address}"
  spawn do
    CRE::Http.request("GET", "#{url}/", HTTP::Headers.new, attempts: attempts) rescue nil
    HTTP::Client.get("#{url}/enough") rescue nil
  end

  loop do
    connection = server.accept
    break if HTTP::Request.from_io(connection).as(HTTP::Request).path == "/enough"
    requests += 1
    next unanswered << connection if answer.nil?
    connection.print(answer)
    connection.close
  end
  server.close
  requests
end

Log.setup(:none)
ANSWERS.each do |name, answer|
  {1, 3}.each { |attempts| puts "#{name}: #{count_requests(answer, attempts)} of #{attempts}" }
end
