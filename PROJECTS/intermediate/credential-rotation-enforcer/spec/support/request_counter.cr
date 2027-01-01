# ===================
# ©AngelaMos | 2026
# request_counter.cr
#
# Program that counts the requests that CRE::Http.request really sends
#
# It has to stay a program of its own, because WebMock replaces the part of
# HTTP::Client that repeats a request by itself. A local server fails in three
# ways (no answer, a closed connection, a 502), each with 1 and 3 attempts.
# Then it meets a caller whose time is up after the first attempt, and the long
# poll of the Telegram bot, whose answer takes longer than the read timeout. At
# last it sends its answer byte by byte to a caller who has less time than that
# takes, although no pause in between is as long as the read timeout.
#
# Connects to:
#   retry.cr - has the request method
#   telegram.cr - sends the long poll
#   request_spec.cr - runs the program and checks what it prints
# ===================

require "socket"
require "../../src/cre/http/retry"
require "../../src/cre/notifiers/telegram"

private BAD_GATEWAY = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
private NO_UPDATES  = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + %({"ok":true,"result":[]})
private FAILURES    = {"nothing" => nil, "a closed connection" => "", "a 502" => BAD_GATEWAY}

private def count_requests(answer : String?, after : Time::Span = Time::Span.zero, &send : String ->) : Int32
  requests = 0
  unanswered = [] of TCPSocket
  server = TCPServer.new("127.0.0.1", 0)
  url = "http://#{server.local_address}"
  spawn do
    send.call("#{url}/") rescue nil
    HTTP::Client.get("#{url}/enough") rescue nil
  end

  loop do
    connection = server.accept
    break if HTTP::Request.from_io(connection).as(HTTP::Request).path == "/enough"
    requests += 1
    next unanswered << connection if answer.nil?
    sleep after
    connection.print(answer) rescue nil
    connection.close
  end
  server.close
  requests
end

private def get(url : String, attempts : Int32 = 3) : Nil
  CRE::Http.request("GET", url, HTTP::Headers.new, attempts: attempts)
end

private def end_of_an_answer_in_pieces(time : Time::Span) : String
  pieces = 100
  server = TCPServer.new("127.0.0.1", 0)
  spawn do
    connection = server.accept
    HTTP::Request.from_io(connection)
    connection << "HTTP/1.1 200 OK\r\nContent-Length: #{pieces}\r\n\r\n"
    pieces.times do
      connection << "x"
      connection.flush
      sleep CRE::Http.read_timeout / 3
    end
  rescue IO::Error
  end
  CRE::Http.within(time) { get("http://#{server.local_address}/", 1) }
  "the whole answer"
rescue CRE::Http::OutOfTime
  "no time left"
end

Log.setup(:none)
CRE::Http.read_timeout = 0.3.seconds

FAILURES.each do |name, answer|
  {1, 3}.each do |attempts|
    puts "#{name}: #{count_requests(answer) { |url| get(url, attempts) }} of #{attempts}"
  end
end

hurried = count_requests(nil) { |url| CRE::Http.within(0.1.seconds) { get(url) } }
puts "nothing until the time is up: #{hurried} of 3"

polls = count_requests(NO_UPDATES, after: CRE::Http.read_timeout * 2) { |url| CRE::Notifiers::Telegram.new("T", url.rchop('/')).get_updates }
puts "a long poll without news: #{polls} of 3"

puts "an answer in pieces: #{end_of_an_answer_in_pieces(1.second)}"
