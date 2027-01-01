{-
©AngelaMos | 2026
ProxySpec.hs

Tests for the whole proxy, from what a client sends to what the backend receives

Only errorLogSpec and tlsSpec do not run in parallel, the first because it captures
stderr. A test that waits for a time limit cuts it down to a second or two.

Tests:
  Requests that could be read in two ways are refused, and no POST runs twice
  Headers pass, change or are dropped, and a body that breaks off looks broken
  Routing, balancing, health checks, limits and security headers follow the config
  TLS listeners show the right certificate, and the log names who caused a failure

Connects to:
  Proxy.hs, HealthCheck.hs, TLS.hs - under test, as are Framing.hs and Upstream.hs
  Harness.hs - the backends, the clients and the proxy between them
  Spec.hs - runs proxySpec
-}
{-# LANGUAGE OverloadedStrings #-}

module ProxySpec (proxySpec) where

import Aenebris.Backend
  ( RuntimeBackend
  , createRuntimeBackend
  , isHealthy
  , rbHost
  , rbLastHealthCheck
  )
import Aenebris.Config (Config(..), ListenConfig(..), Server(..))
import Aenebris.Connection (TimeoutConfig(..), defaultTimeoutConfig)
import Aenebris.DDoS.IPJail (isJailed)
import Aenebris.HealthCheck
  ( HealthCheckConfig(..)
  , defaultHealthCheckConfig
  , startHealthChecker
  , stopHealthChecker
  )
import Aenebris.LoadBalancer
  ( LoadBalancerStrategy(..)
  , createLoadBalancer
  , lbBackends
  , lbStrategy
  , selectBackend
  )
import Aenebris.Proxy
  ( ProxyState(..)
  , initProxyState
  , listenerApp
  , selectUpstream
  )
import Aenebris.RateLimit (bucketCount, checkLimit, clientIPKey)
import Aenebris.TLS
  ( CertificateError(..)
  , TLSSettings
  , createSNISettings
  , createTLSSettings
  )
import Control.Concurrent (forkIO)
import Control.Concurrent.Async (replicateConcurrently, withAsync)
import Control.Concurrent.STM (atomically, newTVarIO, readTVarIO)
import Control.Exception (IOException, bracket, finally, try)
import Control.Monad
  ( forM
  , forM_
  , forever
  , replicateM
  , replicateM_
  , void
  , zipWithM
  )
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC
import qualified Data.ByteString.Lazy as LBS
import Data.Either (isRight)
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import Data.List (isInfixOf, nub, sort)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, isJust, listToMaybe, maybeToList)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Time.Clock.POSIX (getPOSIXTime)
import qualified Data.Vector as V
import Data.X509
  ( ASN1CharacterString(..)
  , Certificate(..)
  , CertificateChain(..)
  , DnElement(..)
  , getCertificate
  , getDnElement
  )
import Harness
import Network.HTTP.Client (defaultManagerSettings, newManager)
import Network.HTTP.Types (status200)
import Network.HTTP2.Frame (ErrorCode(..), SettingsKey(..))
import Network.Socket
  ( ShutdownCmd(..)
  , SockAddr(..)
  , Socket
  , SocketOption(Linger)
  , StructLinger(..)
  , close
  , setSockOpt
  , shutdown
  , tupleToHostAddress
  )
import Network.Socket.ByteString (recv, sendAll)
import qualified Network.TLS as TLS
import qualified Network.TLS.Extra.Cipher as Cipher
import Network.Wai (remoteHost, requestHeaderHost, responseLBS)
import Network.Wai.Handler.Warp (Port, defaultSettings, openFreePort)
import Network.Wai.Handler.WarpTLS (runTLSSocket, tlsSettings)
import qualified Network.Wai.Test as Wai
import System.Exit (ExitCode(..))
import System.Process (callProcess)
import Test.Hspec

proxySpec :: Spec
proxySpec = describe "Proxy" $ do
  parallel $ do
    framingSpec
    idleConnectionSpec
    routingSpec
    headerSpec
    targetSpec
    streamingSpec
    healthSpec
    balancingSpec
    limitSpec
    firewallSpec
    redirectSpec
    securityHeaderSpec
  errorLogSpec
  tlsSpec

stored :: Reply
stored sock request = answer "200 OK" [] ("stored " <> size) sock request
  where
    size = BC.pack (show (BS.length (receivedBody request)))

http2Status :: Http2Reply -> Maybe ByteString
http2Status = lookup ":status" . replyHeaders

framingSpec :: Spec
framingSpec = describe "request framing" $ do
  it "relays a well-formed HTTP/2 request once" $
    through ok $ \port backend -> do
      reply <- http2 port [(":path", "/page")] [("x-note", "hi")] Nothing
      (http2Status reply, replyBody reply, replyEnd reply)
        `shouldBe` (Just "200", "ok", StreamEnded)
      map requestLine <$> received backend
        `shouldReturn` ["GET /page HTTP/1.1"]

  forM_ smuggled $ \(place, pseudo, fields) ->
    it ("refuses a line break in an HTTP/2 " <> place) $
      through ok $ \port backend -> do
        reply <- http2 port pseudo fields Nothing
        received backend `shouldReturn` []
        http2Status reply `shouldBe` Just "400"

  it "forwards nothing past the declared length of an HTTP/2 body" $
    through ok $ \port backend -> do
      reply <- http2 port [(":method", "POST")] [("content-length", "4")]
        (Just ("ABCDGET /admin HTTP/1.1\r\nHost: app.test\r\n\r\n", False))
      received backend `shouldReturn` []
      replyEnd reply `shouldBe` StreamReset ProtocolError

  it "refuses a Content-Length no body can have" $
    through ok $ \port backend -> do
      codes <- mapM
        (\fields -> status <$> http1 port "POST" "/" fields "hello")
        [ ["Content-Length: -5"]
        , ["Content-Length: 5 6"]
        , ["Content-Length: 18446744073709551615"]
        , ["Content-Length: 18446744073709551621"]
        , ["Content-Length: 5", "Content-Length: 6"]
        ]
      codes `shouldBe` replicate 5 "400"
      reply <- http2 port [(":method", "POST")]
        [("content-length", "18446744073709551621")] (Just ("hello", True))
      http2Status reply `shouldBe` Just "400"
      received backend `shouldReturn` []

  it "leaves the whitespace around a field value out of the value" $
    through stored $ \port backend -> do
      reply <- http1 port "PUT" "/file"
        ["Host:  app.test\t ", "Content-Length: 5 "] "hello"
      (status reply, body reply) `shouldBe` ("200", "stored 5")
      map (field "Content-Length" . receivedHead) <$> received backend
        `shouldReturn` [["5"]]

  forM_ undelimited $ \(kind, code, reason, message) ->
    it ("refuses " <> kind <> ", with all that follows it") $
      through stored $ \port backend -> connected port $ \sock -> do
        reply <- exchange sock $ "POST / HTTP/1.1\r\nHost: app.test\r\n"
          <> message <> "GET /admin HTTP/1.1\r\nHost: app.test\r\n\r\n"
        (status reply, field "Connection" reply) `shouldBe` (code, ["close"])
        map (`occurrences` reply) ["HTTP/1.", reason] `shouldBe` [1, 1]
        received backend `shouldReturn` []

  it "does not pass a chunked upload off as complete when the client breaks it off" $
    through stored $ \port backend -> do
      connected port $ \sock ->
        sendAll sock "POST / HTTP/1.1\r\nHost: app.test\r\n\
          \Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n5\r\nwo"
      status <$> http1 port "PUT" "/next" ["Content-Length: 5"] "hello"
        `shouldReturn` "200"
      map requestLine <$> received backend `shouldReturn` ["PUT /next HTTP/1.1"]

  it "refuses header lines that are not a name and a value" $
    through ok $ \port backend -> do
      codes <- mapM
        (\line -> status <$> http1 port "GET" "/" [line] "")
        ["X-Note: first\r\n second", "X-Note : 1", "X Note: 1"]
      codes `shouldBe` replicate 3 "400"
      received backend `shouldReturn` []

  it "refuses a target that is not an absolute path" $
    through ok $ \port backend -> do
      codes <- mapM
        (\(method, target) -> status <$> http1 port method target [] "")
        [("GET", "@127.0.0.1:1/"), ("OPTIONS", "*"), ("CONNECT", "app.test:443")]
      codes `shouldBe` replicate 3 "400"
      received backend `shouldReturn` []
  where
    smuggled =
      [ ("method", [(":method", "GET" <> planted <> "GET")], [])
      , ("path", [(":path", "/page" <> planted <> "GET /page")], [])
      , ("query", [(":path", "/page?a=1" <> planted <> "GET /page")], [])
      , ("header name", [], [("x-note: 1\r\nx-planted", "1")])
      , ("header value", [], [("x-note", "1\r\nx-planted: 1")])
      , ("header value without a line feed", [], [("x-note", "1\rx-planted: 1")])
      ]
    planted = " /admin HTTP/1.1\r\nHost: app.test\r\n\r\n"

    undelimited =
      [ ( "an unknown transfer coding"
        , "400", "ambiguous body length"
        , "Transfer-Encoding: xchunked\r\n\r\n"
        )
      , ( "a second transfer coding"
        , "501", "unsupported transfer-encoding"
        , "Transfer-Encoding: gzip, chunked\r\n\r\n"
        )
      , ( "a transfer coding in a second field"
        , "501", "unsupported transfer-encoding"
        , "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
      , ( "chunks that never come"
        , "400", "invalid chunked body"
        , "Transfer-Encoding: chunked \r\n\r\n"
        )
      , ( "a chunk size that is not a number"
        , "400", "invalid chunked body"
        , "Transfer-Encoding: chunked\r\n\r\nxyz\r\n\r\n"
        )
      , ( "a length beside a transfer coding"
        , "400", "ambiguous body length"
        , "Content-Length: 44\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
      , ( "two lengths"
        , "400", "ambiguous body length"
        , "Content-Length: 39\r\nContent-Length: 0\r\n\r\n"
        )
      , ( "a length behind a space"
        , "400", "invalid header name"
        , "Content-Length : 39\r\n\r\n"
        )
      , ( "a second host"
        , "400", "missing or repeated host"
        , "Host: other.test\r\nContent-Length: 0\r\n\r\n"
        )
      ]

idleConnectionSpec :: Spec
idleConnectionSpec = describe "idle backend connections" $ do
  it "repeats a GET when the backend has closed the connection" $
    through closesWhenIdle $ \port _ -> do
      warmUp port
      status <$> http1 port "GET" "/page" [] "" `shouldReturn` "200"

  it "gives a request with a body a connection of its own" $
    through closesWhenIdle $ \port _ ->
      forM_ ((,) <$> ["PUT", "GET"] <*> bodies) $
        \(method, (fields, content)) -> do
          warmUp port
          body <$> http1 port method "/file" fields content
            `shouldReturn` "stored 5"

  it "runs a POST once when the backend dies before answering" $
    through diesOnOrder $ \port backend -> do
      warmUp port
      status <$> http1 port "POST" "/order" ["Content-Length: 0"] ""
        `shouldReturn` "502"
      orders <- filter ((== "POST /order HTTP/1.1") . requestLine)
        <$> received backend
      length orders `shouldBe` 1

  it "leaves it to the client to repeat an upload after a redirect" $
    through (answer "307 Temporary Redirect" ["Location: /new"] "") $
      \port backend -> do
        reply <- http1 port "POST" "/old" ["Content-Length: 5"] "hello"
        (status reply, field "Location" reply) `shouldBe` ("307", ["/new"])
        length <$> received backend `shouldReturn` 1
  where
    warmUp port = do
      body <$> http1 port "GET" "/warm" [] "" `shouldReturn` "warm"
      pause 0.3

    isWarmUp request = requestLine request == "GET /warm HTTP/1.1"

    closesWhenIdle sock request
      | isWarmUp request = do
          void (forkIO (pause 0.1 >> shutdown sock ShutdownBoth))
          answer "200 OK" [] "warm" sock request
      | otherwise = stored sock request

    diesOnOrder sock request
      | isWarmUp request = answer "200 OK" [] "warm" sock request
      | otherwise        = pure False

    bodies =
      [ (["Content-Length: 5"], "hello")
      , (["Transfer-Encoding: chunked"], "5\r\nhello\r\n0\r\n\r\n")
      , (["Transfer-Encoding: Chunked"], "5\r\nhello\r\n0\r\n\r\n")
      ]

routingSpec :: Spec
routingSpec = describe "host routing" $ do
  it "ignores the case and the port of the Host header" $
    through ok $ \port _ -> do
      let code host = status <$> http1 port "GET" "/" ["Host: " <> host] ""
      mapM code ["app.test", "app.test:8081", "App.Test", "APP.TEST:443"]
        `shouldReturn` replicate 4 "200"
      mapM code ["app.test.evil", "app.test:http", "my-app.test", "app\xff.test"]
        `shouldReturn` replicate 4 "404"

  it "prefers a route that names the port" $ do
    config <- yamlConfig
      [ "upstreams: [{name: any, servers: []}, {name: ported, servers: []}]"
      , "routes:"
      , "  - {host: app.test, paths: [{path: /, upstream: any}]}"
      , "  - {host: 'app.test:9000', paths: [{path: /, upstream: ported}]}"
      , "  - {host: '[::1]', paths: [{path: /, upstream: any}]}"
      ]
    let chosen host = selectUpstream config (Just host) "/"
    map chosen ["app.test:9000", "app.test:8081", "app.test"]
      `shouldBe` [Just "ported", Just "any", Just "any"]
    map chosen ["[::1]:8081", "[::1]", "[::2]:8081"]
      `shouldBe` [Just "any", Just "any", Nothing]

  it "routes a path that is not UTF-8 like any other" $
    withBackend ok $ \backend -> do
      config <- yamlConfig
        [ "upstreams: [{name: app, servers: [" <> server backend <> "]}]"
        , "routes:"
        , "  - {host: app.test, paths: [{path: /menu, upstream: app}]}"
        ]
      withProxy config $ \port ->
        mapM (\target -> status <$> http1 port "GET" target [] "")
          ["/menu/caf\xe9", "/caf\xe9"] `shouldReturn` ["200", "404"]

headerSpec :: Spec
headerSpec = describe "relayed headers" $ do
  it "sends the backend one Content-Length" $
    through stored $ \port backend -> do
      void (http1 port "POST" "/" ["Content-Length: 5"] "hello")
      void (http2 port [(":method", "POST")] [("content-length", "5")]
                  (Just ("hello", True)))
      map (field "Content-Length" . receivedHead) <$> received backend
        `shouldReturn` [["5"], ["5"]]

  it "asks for compression only when the client does" $
    through ok $ \port backend -> do
      void (http1 port "GET" "/" [] "")
      void (http1 port "GET" "/" ["Accept-Encoding: br"] "")
      map (field "Accept-Encoding" . receivedHead) <$> received backend
        `shouldReturn` [[], ["br"]]

  it "passes a compressed body on as it came" $
    through (answer "200 OK" ["Content-Encoding: gzip"] zipped) $ \port _ -> do
      reply <- http1 port "GET" "/" ["Accept-Encoding: gzip"] ""
      field "Content-Encoding" reply `shouldBe` ["gzip"]
      body reply `shouldBe` zipped

  it "keeps connection-specific fields on their own hop" $
    through hopByHop $ \port backend -> do
      reply <- http1 port "GET" "/"
        [ "Trailer: X-Sum", "Proxy-Connection: keep-alive", "TE: trailers"
        , "Proxy-Authorization: Basic YTpi", "X-Hop: 1"
        , "Connection: X-Hop, Host", "X-End: 1"
        ] ""
      concatMap (`field` reply)
        ["Upgrade", "Keep-Alive", "Proxy-Authenticate", "X-Hop"] `shouldBe` []
      field "X-End" reply `shouldBe` ["1"]
      heads <- map receivedHead <$> received backend
      let dropped =
            ["Trailer", "Proxy-Connection", "TE", "Proxy-Authorization", "X-Hop"]
      [concatMap (`field` front) dropped | front <- heads] `shouldBe` [[]]
      [map (`field` front) ["X-End", "Host"] | front <- heads]
        `shouldBe` [[["1"], ["app.test"]]]

  it "drops a Content-Length that came with Transfer-Encoding" $
    through contradictory $ \port _ -> do
      reply <- http1 port "GET" "/" [] ""
      field "Content-Length" reply `shouldBe` []
      body reply `shouldSatisfy` BS.isInfixOf "hello"

  it "sends the client one Date" $
    through (answer "200 OK" ["Date: Mon, 05 Jan 2026 10:00:00 GMT"] "ok") $
      \port _ -> do
        plain <- http1 port "GET" "/" [] ""
        field "Date" plain `shouldBe` ["Mon, 05 Jan 2026 10:00:00 GMT"]
        reply <- http2 port [] [] Nothing
        length (filter ((== "date") . fst) (replyHeaders reply)) `shouldBe` 1

  it "answers Expect: 100-continue itself" $
    through stored $ \port backend -> connected port $ \sock -> do
      exchange sock
        "POST / HTTP/1.1\r\nHost: app.test\r\nContent-Length: 5\r\n\
        \Expect: 100-continue\r\n\r\n"
        `shouldReturn` "HTTP/1.1 100 Continue\r\n\r\n"
      body <$> exchange sock "hello" `shouldReturn` "stored 5"
      map (field "Expect" . receivedHead) <$> received backend
        `shouldReturn` [[]]

  it "gives the backend, not the client, the JA4H that FoxIO publishes for Chrome" $
    through ok $ \port backend -> do
      reply <- http2 port [] chrome Nothing
      map (field "X-JA4H" . receivedHead) <$> received backend
        `shouldReturn` [["ge20nn12enus_60f823d07c94_000000000000_000000000000"]]
      lookup "x-ja4h" (replyHeaders reply) `shouldBe` Nothing

  it "lets no client choose its JA4H or leave it out" $
    through ok $ \port backend -> do
      void (http1 port "GET" "/" ["X-JA4H: mine"] "")
      void (http1 port "GET" "/" ["Connection: X-JA4H"] "")
      map (map (BS.take 12) . field "X-JA4H" . receivedHead) <$> received backend
        `shouldReturn` [["ge11nn030000"], ["ge11nn030000"]]

  it "relays a long response header whatever pieces it arrives in" $
    through (inPieces ("X-Note: " <> noteOf 59000)) $ \port _ -> do
      reply <- http1 port "GET" "/" [] ""
      field "X-Note" reply `shouldBe` [noteOf 59000]

  it "refuses a response header of more than 60,000 bytes" $
    forM_ [(60000, "200"), (60001, "502")] $ \(size, code) -> do
      let note = noteOf (size - BS.length "X-Note")
      through (answer "200 OK" ["X-Note: " <> note] "ok") $ \port _ -> do
        status <$> http1 port "GET" "/" [] "" `shouldReturn` code
        reply <- http2 port [] [] Nothing
        (http2Status reply, replyEnd reply) `shouldBe` (Just code, StreamEnded)
        lookup "x-note" (replyHeaders reply)
          `shouldBe` if code == "200" then Just note else Nothing

  it "relays a response with hundreds of header fields" $
    through (answer "200 OK" (replicate 900 "X-Note: 1") "ok") $ \port _ -> do
      reply <- http1 port "GET" "/" [] ""
      (length (field "X-Note" reply), body reply) `shouldBe` (900, "ok")
  where
    inPieces header sock _ = do
      let response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" <> header
            <> "\r\n\r\n"
          starts = [0, segmentBytes .. BS.length response - 1]
      forM_ starts $ \start -> do
        sendAll sock (BS.take segmentBytes (BS.drop start response))
        pause 0.01
      pure False
    segmentBytes = 1448
    noteOf size = BC.replicate size 'a'
    chrome =
      [ ("sec-ch-ua", "\"Chromium\";v=\"142\"")
      , ("sec-ch-ua-mobile", "?0")
      , ("sec-ch-ua-platform", "\"Linux\"")
      , ("upgrade-insecure-requests", "1")
      , ("user-agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/142.0.0.0")
      , ("accept", "text/html,*/*;q=0.8")
      , ("sec-fetch-site", "none")
      , ("sec-fetch-mode", "navigate")
      , ("sec-fetch-user", "?1")
      , ("sec-fetch-dest", "document")
      , ("accept-encoding", "gzip, deflate, br, zstd")
      , ("accept-language", "en-US,en;q=0.9")
      ]
    hopByHop = answer "200 OK"
      [ "Upgrade: h2,h2c", "Keep-Alive: timeout=5", "Proxy-Authenticate: Basic"
      , "X-Hop: 1", "Connection: X-Hop", "X-End: 1"
      ] "ok"
    contradictory sock _ = True <$ sendAll sock
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\
      \Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    zipped =
      "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xcb\x48\xcd\xc9\xc9\x57\xc8\
      \\x40\x27\x01\xe3\x51\x3d\x8d\x17\x00\x00\x00"

targetSpec :: Spec
targetSpec = describe "request targets" $ do
  it "relays the target the client wrote" $
    relayed id
      [ "/api?ids[]=1&ids[]=2", "/api?filter[name]=foo", "/a[1].txt", "/100%"
      , "/a%2Fb?x=%5B"
      ]

  it "escapes raw bytes once" $
    relayed (const "/caf%C3%A9?q=%C3%A9") ["/caf\xc3\xa9?q=\xc3\xa9"]
  where
    relayed expected targets = through ok $ \port backend -> do
      codes <- mapM (\t -> status <$> http1 port "GET" t [] "") targets
      codes `shouldBe` map (const "200") targets
      map requestLine <$> received backend
        `shouldReturn` ["GET " <> expected t <> " HTTP/1.1" | t <- targets]

streamingSpec :: Spec
streamingSpec = describe "streaming" $ do
  it "relays an event stream for longer than the read limit" $
    impatient [] (eventStream 0.4 6) $ \port -> do
      reply <- http1 port "GET" "/" [] ""
      map (`occurrences` body reply) ["data: ", "HTTP/1.1 "] `shouldBe` [6, 0]

  forM_ [("GET", Nothing), ("POST", Just ("hello", True))] $
    \(method, content) ->
      it ("relays the event stream of an HTTP/2 " <> BC.unpack method
            <> " for longer than the listener timeout") $
        impatient shortListenerTimeout (eventStream 0.3 10) $ \port -> do
          reply <- http2 port [(":method", method)] [] content
          (occurrences "data: " (replyBody reply), replyEnd reply)
            `shouldBe` (10, StreamEnded)

  it "sends the headers of a stream before its first event" $
    impatient shortListenerTimeout (eventStream 2.5 1) $ \port ->
      connected port $ \sock -> do
        early <- exchange sock plainGet
        (status early, field "Content-Type" early)
          `shouldBe` ("200", ["text/event-stream"])
        nextBytes sock >>= (`shouldSatisfy` BS.isInfixOf "data: 1")

  it "cuts off a stream that stays quiet past its own limit" $
    withBackend (eventStream 4 1) $ \backend -> do
      config <- proxyConfig backend []
      withProxyTimeouts quick { tcStreamingResponse = 1 } config $ \port -> do
        reply <- http1 port "GET" "/" [] ""
        (status reply, body reply) `shouldBe` ("200", "")

  it "relays a sized body while the backend is still sending it" $
    through (halves 2.5) $ \port _ -> connected port $ \sock -> do
      body <$> exchange sock plainGet `shouldReturn` "first"
      nextBytes sock `shouldReturn` "-last"

  it "accepts an upload that takes longer than the read limit" $
    impatient [] stored $ \port -> connected port $ \sock -> do
      sendAll sock
        "POST / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\
        \Content-Length: 5\r\n\r\n"
      forM_ ["h", "e", "l", "l", "o"] $ \byte -> pause 0.4 >> sendAll sock byte
      body <$> drain 4 sock `shouldReturn` "stored 5"

  it "answers 504 when the backend stays silent" $
    impatient [] (\_ _ -> False <$ pause 4) $ \port -> do
      replicateConcurrently 20 (status <$> http1 port "GET" "/" [] "")
        `shouldReturn` replicate 20 "504"
      http2Status <$> http2 port [] [] Nothing `shouldReturn` Just "504"

  it "gives a connection more time than a backend, so that the 504 gets out" $
    tcConnectionIdle defaultTimeoutConfig
      `shouldSatisfy` (> tcUpstreamReadSeconds defaultTimeoutConfig)

  it "closes a connection that stays quiet for longer than that" $
    withBackend stored $ \backend -> do
      config <- proxyConfig backend []
      withProxyTimeouts defaultTimeoutConfig { tcConnectionIdle = 1 } config $
        \port -> connected port $ \sock ->
          within 4 (recv sock 1) `shouldReturn` Just ""

  it "answers 504 when the backend does not accept the connection" $
    withFullQueue $ \crowded -> do
      backend <- Backend (loopback crowded) <$> newTVarIO []
      config  <- proxyConfig backend []
      withProxyTimeouts quick config $ \port ->
        status <$> http1 port "GET" "/" [] "" `shouldReturn` "504"

  it "answers 504 when the backend stops reading an upload" $
    bracket openFreePort (close . snd) $ \(unread, _) -> do
      backend <- Backend (loopback unread) <$> newTVarIO []
      config  <- proxyConfig backend []
      withProxyTimeouts quick config $ \port -> connected port $ \sock -> do
        sendAll sock
          "POST / HTTP/1.1\r\nHost: app.test\r\nContent-Length: 1000000000\r\n\r\n"
        withAsync (forever (sendAll sock (BS.replicate 65536 0))) $ \_ ->
          status <$> drain 4 sock `shouldReturn` "504"

  it "closes the connection when a sized body stalls" $
    impatient [] (halves 4) $ \port -> do
      reply <- http1 port "GET" "/" [] ""
      (body reply, occurrences "HTTP/1.1 " reply) `shouldBe` ("first", 1)

  it "writes one response when the backend dies mid-body" $
    through diesMidBody $ \port _ -> do
      reply <- http1 port "GET" "/" [] ""
      reply `shouldSatisfy` BS.isInfixOf "hello"
      occurrences "HTTP/1.1 " reply `shouldBe` 1
      reply `shouldNotSatisfy` BS.isSuffixOf "0\r\n\r\n"

  it "resets the HTTP/2 stream when the backend dies mid-body" $
    through diesMidBody $ \port _ -> do
      reply <- http2 port [] [] Nothing
      (replyBody reply, replyEnd reply)
        `shouldBe` ("hello", StreamReset InternalError)

  it "gives up on an HTTP/2 upload that stalls" $
    impatient [] stored $ \port -> do
      reply <- http2 port [(":method", "POST")] [("content-length", "5")]
        (Just ("he", False))
      http2Status reply `shouldBe` Just "400"

  it "lets go of the backend when an HTTP/2 client stops reading" $ do
    released <- newIORef False
    impatient [] (endless `finallyMark` released) $ \port ->
      withAsync (http2With [(SettingsInitialWindowSize, 0)] port [] [] Nothing) $
        \_ -> eventually "the backend connection to close" (readIORef released) id
  where
    quick = defaultTimeoutConfig { tcUpstreamReadSeconds = 1, tcHttpIdle = 1 }

    impatient extra reply action = withBackend reply $ \backend -> do
      config <- proxyConfig backend extra
      withProxyTimeouts quick config action

    endless sock _ = do
      sendAll sock "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
      forever (sendAll sock (BS.replicate 65536 0))

    finallyMark reply released sock request =
      reply sock request `finally` writeIORef released True

    shortListenerTimeout = ["ddos: {slowloris_seconds: 2}"]

    plainGet = "GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"

    eventStream :: Double -> Int -> Reply
    eventStream gap count sock _ = do
      sendAll sock "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
      forM_ [1 .. count] $ \n -> do
        pause gap
        sendAll sock ("data: " <> BC.pack (show n) <> "\n\n")
      pure False

    halves gap sock _ = do
      sendAll sock "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfirst"
      pause gap
      False <$ sendAll sock "-last"

    diesMidBody sock _ = do
      sendAll sock
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"
      False <$ pause 0.2

everySecond :: HealthCheckConfig
everySecond = defaultHealthCheckConfig
  { hcInterval = 1, hcTimeout = 10, hcMaxFailures = 1 }

checking
  :: HealthCheckConfig -> [T.Text] -> ([RuntimeBackend] -> IO a) -> IO a
checking config addresses action = do
  manager <- newManager defaultManagerSettings
  servers <- zipWithM createRuntimeBackend [0 ..]
    [Server address 1 | address <- addresses]
  bracket (startHealthChecker manager config servers)
          stopHealthChecker (const (action servers))

failingWhile :: IORef Bool -> Reply
failingWhile failing sock request = do
  down <- readIORef failing
  answer (if down then "500 Down" else "200 OK") [] "" sock request

healthSpec :: Spec
healthSpec = describe "health checks" $ do
  it "takes a failing server out of rotation and brings it back" $ do
    failing <- newIORef True
    withBackend ok $ \steady -> withBackend (failingWhile failing) $ \flappy ->
      checking everySecond (map backendAddress [steady, flappy]) $ \servers -> do
        balancer <- createLoadBalancer RoundRobin servers
        let inRotation =
              nub . map (fmap rbHost) <$> replicateM 4 (selectBackend balancer)
        eventually "the failing server to leave" inRotation
          (== [Just (backendAddress steady)])
        writeIORef failing False
        eventually "the recovered server to return" inRotation
          ((== 2) . length)

  it "keeps checking when a server refuses connections" $
    withBackend ok $ \steady -> withRefusingPort $ \unheard ->
      checking everySecond [backendAddress steady, loopback unheard] $ \servers -> do
        eventually "a second round of probes" (received steady)
          ((>= 2) . length)
        mapM (atomically . isHealthy) servers `shouldReturn` [True, False]

  it "judges a probe by its status, whatever body follows" $
    withBackend unfinished $ \endless ->
      checking everySecond [backendAddress endless] $ \servers -> do
        eventually "a second round of probes" (received endless)
          ((>= 2) . length)
        mapM (atomically . isHealthy) servers `shouldReturn` [True]

  it "takes a redirect for a failure and does not follow it" $
    withBackend ok $ \elsewhere -> do
      let moved = "Location: http://" <> TE.encodeUtf8 (backendAddress elsewhere)
      withBackend (answer "302 Found" [moved <> "/login"] "") $ \backend ->
        checking everySecond [backendAddress backend] $ \servers -> do
          eventually "the server to leave the rotation"
            (mapM (atomically . isHealthy) servers) (== [False])
          received elsewhere `shouldReturn` []

  it "probes as often as the file says" $
    withBackend ok $ \backend -> do
      config <- yamlConfig
        [ "upstreams:"
        , "  - name: app"
        , "    servers: [" <> server backend <> "]"
        , "    health_check: {path: /health, interval: 1s}"
        , "routes: [{host: app.test, paths: [{path: /, upstream: app}]}]"
        ]
      withProxyState defaultTimeoutConfig config $ \_ ->
        eventually "a third probe" (received backend) ((>= 3) . length)

  it "probes the servers that take the traffic, where health_check is set" $
    withBackend ok $ \checked -> withBackend ok $ \unchecked -> do
      config <- yamlConfig
        [ "upstreams:"
        , "  - name: checked"
        , "    servers: [" <> server checked <> "]"
        , "    health_check: {path: '/ready?full=1', interval: 10s}"
        , "  - name: unchecked"
        , "    servers: [" <> server unchecked <> "]"
        , "routes: [{host: app.test, paths: [{path: /, upstream: checked}]}]"
        ]
      withProxyState defaultTimeoutConfig config $ \state -> do
        let serving = V.toList (lbBackends (psLoadBalancers state Map.! "checked"))
        eventually "the first probe"
          (mapM (readTVarIO . rbLastHealthCheck) serving) (all isJust)
        map requestLine <$> received checked
          `shouldReturn` ["GET /ready?full=1 HTTP/1.1"]
        received unchecked `shouldReturn` []
  where
    unfinished sock _ = do
      sendAll sock "HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\nstart"
      False <$ pause 4

balancingSpec :: Spec
balancingSpec = describe "balancing strategies" $ do
  it "takes the strategy from the file, or else from the weights" $
    mapM chosen
      [ ("", 1), ("", 5)
      , ("strategy: round_robin,", 5)
      , ("strategy: weighted_round_robin,", 1)
      , ("strategy: least_connections,", 5)
      ]
      `shouldReturn`
        [ RoundRobin, WeightedRoundRobin
        , RoundRobin
        , WeightedRoundRobin
        , LeastConnections
        ]

  forM_ [("a request in progress", held), ("an open tunnel", tunnelled)] $
    \(kind, occupying) ->
      it ("least_connections passes over a server with " <> kind) $
        balanced $ \port servers -> occupying port $ do
          eventually "one server to be busy" (load servers) ((== 1) . sum)
          visit port 4
          sort <$> load servers `shouldReturn` [1, 4]

  it "least_connections takes turns among servers that are equally busy" $
    balanced $ \port servers -> do
      visit port 4
      load servers `shouldReturn` [2, 2]
  where
    chosen (strategy, weight) = do
      config <- yamlConfig
        [ "upstreams: [{name: app, " <> strategy <> " servers: ["
            <> "{host: 'a:1', weight: 1}, {host: 'b:1', weight: "
            <> BC.pack (show (weight :: Int)) <> "}]}]"
        , "routes: [{host: app.test, paths: [{path: /, upstream: app}]}]"
        ]
      withProxyState defaultTimeoutConfig config $ \state ->
        pure (lbStrategy (psLoadBalancers state Map.! "app"))

    balanced action = withBackend holding $ \first ->
      withBackend holding $ \second -> do
        config <- yamlConfig
          [ "upstreams: [{name: app, strategy: least_connections, servers: ["
              <> server first <> ", " <> server second <> "]}]"
          , "routes: [{host: app.test, paths: [{path: /, upstream: app}]}]"
          ]
        withProxy config (`action` [first, second])

    holding sock request
      | requestLine request == "GET /hold HTTP/1.1" = pause 4 >> ok sock request
      | otherwise = echoing sock request

    held port = withAsync (http1 port "GET" "/hold" [] "") . const
    tunnelled port action = connected port $ \sock -> sendAll sock upgrade >> action

    visit port times = replicateM_ times (http1 port "GET" "/" [] "")
    load = mapM (fmap length . received)

limitSpec :: Spec
limitSpec = describe "configured limits" $ do
  it "enforces rate_limit on the path that carries it" $
    withBackend ok $ \backend -> do
      config <- yamlConfig
        [ "upstreams: [{name: app, servers: [" <> server backend <> "]}]"
        , "routes:"
        , "  - host: app.test"
        , "    paths:"
        , "      - {path: /api, upstream: app, rate_limit: 2/minute}"
        , "      - {path: /, upstream: app}"
        ]
      withProxy config $ \port -> do
        let codes target =
              replicateM 4 (status <$> http1 port "GET" target [] "")
        codes "/api/users" `shouldReturn` ["200", "200", "429", "429"]
        codes "/web" `shouldReturn` replicate 4 "200"

  it "forgets a client once its limits have refilled" $ do
    config <- yamlConfig
      [ "upstreams: [{name: app, servers: []}]"
      , "routes:"
      , "  - host: app.test"
      , "    paths: [{path: /, upstream: app, rate_limit: 1/second}]"
      , "rate_limit: 1/second"
      ]
    withProxyState defaultTimeoutConfig { tcRateLimitSweep = 1 } config $
      \state -> do
        let limiters = maybeToList (psRateLimiter state)
              <> Map.elems (psRouteLimiters state)
        longAgo <- subtract 3600 <$> getPOSIXTime
        visited <- forM limiters $ \limiter -> atomically $
          checkLimit limiter ("192.0.2.1", "/") longAgo *> bucketCount limiter
        visited `shouldBe` [1, 1]
        eventually "the sweep" (mapM (atomically . bucketCount) limiters)
          (== [0, 0])

  it "keeps exactly as many connections of an address as the limit says" $
    withBackend ok $ \backend -> do
      config <- proxyConfig backend ["ddos: {per_ip_connections: 2}"]
      withProxy config $ \port -> do
        let answered = holding 6 port $ fmap (length . filter (== "200"))
              . mapM (fmap (either lost status) . try . (`exchange` plainGet))
        answered `shouldReturn` 2
        eventually "the slots to be free again" answered (== 2)

  it "refuses a memory budget it has no heap statistics for" $
    withBackend ok $ \backend -> do
      config <- proxyConfig backend ["ddos: {memory_shed_bytes: 1000000}"]
      void (initProxyState defaultTimeoutConfig config)
        `shouldThrow` (== ExitFailure 1)

  forM_ jailers $ \(section, settings, ownTime, visit) ->
    it ("jails for ddos.jail_cooldown_seconds unless " <> section
          <> " has a time of its own") $ do
      let stillJailed extra = do
            config <- yamlConfig
              [ "upstreams: [{name: app, servers: []}]"
              , "routes: [{host: app.test, paths: [{path: /, upstream: app}]}]"
              , "ddos: {jail_cooldown_seconds: 60}"
              , BC.pack section <> ": {" <> settings <> extra <> "}"
              ]
            withProxyState defaultTimeoutConfig config $ \state -> do
              forM_ (configListen config) $
                Wai.runSession (Wai.request visit) . listenerApp state
              now <- getPOSIXTime
              forM [5, 30, 90] $ \seconds -> atomically $
                maybe (pure Nothing)
                  (\jail -> isJailed jail (clientIPKey visit) (now + seconds))
                  (psIPJail state)
      map isJust <$> stillJailed "" `shouldReturn` [True, True, False]
      map isJust <$> stillJailed (", " <> ownTime <> ": 15")
        `shouldReturn` [True, False, False]
  where
    holding :: Int -> Port -> ([Socket] -> IO a) -> IO a
    holding 0 _ action = action []
    holding n port action = connected port $ \sock ->
      holding (n - 1) port (action . (sock :))

    plainGet = "GET / HTTP/1.1\r\nHost: app.test\r\n\r\n"

    lost :: IOException -> ByteString
    lost _ = ""

    jailers =
      [ ( "honeypot"
        , "use_default_traps: false, extra_exact_paths: [/trap]"
        , "cooldown_seconds"
        , Wai.setPath Wai.defaultRequest "/trap"
        )
      , ( "geo"
        , "enabled: true, action: jail, threshold: 1, flagged_asns: [1221], \
          \asn_db: test/fixtures/geo/GeoLite2-ASN-Test.mmdb"
        , "jail_cooldown_seconds"
        , (Wai.setPath Wai.defaultRequest "/page")
            { remoteHost =
                SockAddrInet 40000 (tupleToHostAddress (1, 128, 0, 1)) }
        )
      ]

firewallSpec :: Spec
firewallSpec = describe "web application firewall" $ do
  it "keeps attacks away from the backend" $
    through ok $ \port backend -> do
      let attacks =
            [ "/items?id=1%20union%20select%20name"
            , "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
            , "/files?name=../../etc/passwd"
            , "/go?to=%0d%0aSet-Cookie:%20a=b"
            ]
      codes port attacks `shouldReturn` map (const "403") attacks
      received backend `shouldReturn` []

  it "lets ordinary requests through" $
    through ok $ \port _ -> do
      let ordinary =
            [ "/", "/api/users?page=2&sort=name", "/search?q=red+shoes&lang=en-US"
            , "/blog/2026/12/how-to-bake-bread", "/static/app.min.js?v=1.2.3"
            ]
      codes port ordinary `shouldReturn` map (const "200") ordinary
  where
    codes port = mapM (\target -> status <$> http1 port "GET" target [] "")

redirectSpec :: Spec
redirectSpec = describe "HTTPS redirect" $ do
  it "sends the visitor to the port of the TLS listener" $
    mapM (locationFrom (plain "" <> tlsOn 8443))
      ["app.test:8080", "app.test:8080 ", "app.test", "[::1]:8080"]
      `shouldReturn`
        [ Just "https://app.test:8443/x?y=1"
        , Just "https://app.test:8443/x?y=1"
        , Just "https://app.test:8443/x?y=1"
        , Just "https://[::1]:8443/x?y=1"
        ]

  it "leaves the default HTTPS port out of the address" $
    mapM (`locationFrom` "app.test:8080")
      [plain "" <> tlsOn 443, plain ", redirect_port: 443" <> tlsOn 8443, plain ""]
      `shouldReturn` replicate 3 (Just "https://app.test/x?y=1")

  it "prefers the port the file names" $
    locationFrom (plain ", redirect_port: 9443" <> tlsOn 8443) "app.test:8080"
      `shouldReturn` Just "https://app.test:9443/x?y=1"
  where
    plain extra = "{port: 8080, redirect_https: true" <> extra <> "}"
    tlsOn port = ", {port: " <> BC.pack (show (port :: Int))
      <> ", tls: {cert: c, key: k}}"

    locationFrom listeners host = do
      config <- yamlListening listeners
        [ "upstreams: [{name: app, servers: []}]"
        , "routes: [{host: app.test, paths: [{path: /, upstream: app}]}]"
        ]
      withProxyState defaultTimeoutConfig config $ \state -> do
        replies <- mapM
          (Wai.runSession (Wai.request (visit host)) . listenerApp state)
          (take 1 (configListen config))
        pure (listToMaybe replies >>= lookup "Location" . Wai.simpleHeaders)

    visit host = (Wai.setPath Wai.defaultRequest "/x?y=1")
      { requestHeaderHost = Just host }

securityHeaderSpec :: Spec
securityHeaderSpec = describe "security headers" $ do
  it "adds the policies the backend left out" $
    withPreset "default" [] $ \reply -> do
      map (`field` reply) ["X-Frame-Options", "X-Content-Type-Options"]
        `shouldBe` [["DENY"], ["nosniff"]]
      policyOf reply `shouldSatisfy` any (BS.isInfixOf "frame-ancestors 'none'")

  it "adds them to the answers that the proxy gives itself" $
    withBackend ok $ \backend -> do
      config <- proxyConfig backend
        [ "rate_limit: 1/hour"
        , "ddos: {jail_cooldown_seconds: 60}"
        , "honeypot: {action: jail}"
        ]
      let redirecting = config { configListen =
            [ listener { listenRedirectHTTPS = Just True }
            | listener <- configListen config
            ] }
      redirect <- withProxy redirecting $ \port -> http1 port "GET" "/" [] ""
      others   <- withProxy config $ \port ->
        forM ownAnswers $ \(_, method, target, fields) ->
          http1 port method target fields ""
      let replies = redirect : others
      map status replies
        `shouldBe` "301" : [code | (code, _, _, _) <- ownAnswers]
      map (field "X-Content-Type-Options") replies
        `shouldBe` map (const ["nosniff"]) replies

  it "does not tell what the backend runs on" $
    withPreset "default" ["Server: app/1.0", "X-Powered-By: app"] $ \reply ->
      map (`field` reply) ["Server", "X-Powered-By"]
        `shouldBe` [["Aenebris"], []]

  it "keeps every policy the backend stated" $ do
    let stated =
          [ ("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")
          , ("X-Frame-Options", "SAMEORIGIN")
          , ("X-Content-Type-Options", "none")
          , ("Referrer-Policy", "origin")
          , ("Permissions-Policy", "camera=(self)")
          ]
    withPreset "default" [name <> ": " <> value | (name, value) <- stated] $
      \reply -> [(name, field name reply) | (name, _) <- stated]
        `shouldBe` [(name, [value]) | (name, value) <- stated]

  it "takes a frame policy in either header as the last word" $ do
    withPreset "default" ["X-Frame-Options: SAMEORIGIN"] $ \reply -> do
      length (policyOf reply) `shouldBe` 1
      policyOf reply `shouldNotSatisfy` any (BS.isInfixOf "frame-ancestors")
    withPreset "default"
      ["Content-Security-Policy: Frame-Ancestors https://partner.test"] $ \reply ->
        field "X-Frame-Options" reply `shouldBe` []

  it "promises HTTPS only on a connection that has it" $
    withPreset "default" [] $ \reply ->
      map (`field` reply) ["Strict-Transport-Security", "Expect-CT"]
        `shouldBe` [[], []]

  it "relays the backend's headers untouched when switched off" $
    withPreset "off" ["Server: app/1.0", "X-Powered-By: app"] $ \reply -> do
      map (`field` reply) ["Server", "X-Powered-By"]
        `shouldBe` [["app/1.0"], ["app"]]
      map (`field` reply) ["Content-Security-Policy", "X-Frame-Options"]
        `shouldBe` [[], []]

  it "offers a stricter and a looser set" $ do
    withPreset "strict" ["Server: app/1.0"] $ \reply -> do
      policyOf reply `shouldSatisfy` any (BS.isPrefixOf "default-src 'none'")
      field "Server" reply `shouldBe` []
    withPreset "testing" [] $ \reply ->
      policyOf reply `shouldSatisfy` any (BS.isInfixOf "'unsafe-inline'")
  where
    policyOf = field "Content-Security-Policy"

    ownAnswers =
      [ ("400", "GET", "/", ["X Note: 1"])
      , ("400", "GET", "/", ["X-Note: " <> BC.replicate 60000 'a'])
      , ("200", "GET", "/robots.txt", [])
      , ("429", "GET", "/robots.txt", [])
      , ("425", "POST", "/order", ["Early-Data: 1"])
      , ("403", "GET", "/search?q=%3Cscript%3E", [])
      , ("404", "GET", "/.env", [])
      , ("403", "GET", "/page", [])
      ]

    withPreset preset fields check =
      withBackend (answer "200 OK" fields "page") $ \backend -> do
        config <- proxyConfig backend ["security_headers: " <> preset]
        reply  <- withProxy config $ \port -> http1 port "GET" "/" [] ""
        status reply `shouldBe` "200"
        check reply

errorLogSpec :: Spec
errorLogSpec = describe "error log" $ do
  it "names the backend that failed, and leaves the request out" $
    withBackend (\_ _ -> pure False) $ \backend -> do
      config <- proxyConfig backend []
      logged <- loggedAbout backend $ withProxy config $ \port ->
        http1 port "GET" "/" ["Authorization: Bearer secret"] ""
      length logged `shouldBe` 1
      filter ("secret" `isInfixOf`) logged `shouldBe` []

  it "does not blame the backend for an upload the client resets" $
    withBackend stored $ \backend -> do
      config <- proxyConfig backend []
      logged <- loggedAbout backend $ withProxy config $ \port -> do
        connected port $ \sock -> do
          sendAll sock
            "POST / HTTP/1.1\r\nHost: app.test\r\nContent-Length: 5\r\n\r\nhe"
          pause 0.3
          setSockOpt sock Linger (StructLinger 1 0)
        pause 0.3
      logged `shouldBe` []

  it "names the client that the framing check refuses, and the reason" $
    withBackend stored $ \backend -> do
      config <- proxyConfig backend []
      (logged, _) <- capturingStderr $ withProxy config $ \port -> do
        void $ http1 port "GET" "/" ["X Note: 1"] ""
        void $ http1 port "GET" "@app.test" [] ""
        void $ http1 port "POST" "/" ["Transfer-Encoding: chunked"] "xyz\r\n\r\n"
      filter ("[REQUEST]" `isInfixOf`) (lines logged) `shouldBe`
        [ "[REQUEST] ip=127.0.0.1 refused: " <> reason
        | reason <-
            [ "invalid header name", "invalid request target"
            , "invalid chunked body" ]
        ]

  it "tells why a server leaves the rotation, and that it is back" $ do
    failing <- newIORef True
    withBackend (failingWhile failing) $ \backend -> do
      let address = backendAddress backend
          probes  = length <$> received backend
      logged <- loggedAbout backend $
        checking everySecond { hcInterval = 0 } [address] $ \servers ->
          forM_ [False, True] $ \healthy -> do
            eventually "the server to change its state"
              (mapM (atomically . isHealthy) servers) (== [healthy])
            seen <- probes
            eventually "the round after that" probes (> seen)
            writeIORef failing False
      logged `shouldBe` map (("[HEALTH] " <> T.unpack address) <>)
        [" left the rotation: status 500", " is back in rotation"]

data KeyPair = KeyPair
  { commonName      :: !String
  , certificateFile :: !FilePath
  , privateKeyFile  :: !FilePath
  }

type KeyType = (String, [String])

rsaKey, ecdsaKey :: KeyType
rsaKey   = ("rsa", ["-newkey", "rsa:2048"])
ecdsaKey = ellipticKey "P-256"

ellipticKey :: String -> KeyType
ellipticKey curve =
  ("ecdsa-" <> curve, ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:" <> curve])

generateKeyPair :: FilePath -> KeyType -> IO KeyPair
generateKeyPair directory (name, keyOptions) = do
  let pair = KeyPair name (directory <> "/" <> name <> ".crt")
                          (directory <> "/" <> name <> ".key")
  callProcess "openssl" $
    [ "req", "-x509", "-nodes", "-days", "1", "-subj", "/CN=" <> name
    , "-out", certificateFile pair, "-keyout", privateKeyFile pair
    ] <> keyOptions
  pure pair

withShortPoint :: FilePath -> KeyPair -> IO KeyPair
withShortPoint directory pair = do
  let short = KeyPair "short" (directory <> "/short.crt") (directory <> "/short.key")
  callProcess "openssl"
    [ "pkey", "-ec_conv_form", "compressed"
    , "-in", privateKeyFile pair, "-out", privateKeyFile short
    ]
  callProcess "openssl"
    [ "req", "-x509", "-days", "1", "-subj", "/CN=short"
    , "-key", privateKeyFile short, "-out", certificateFile short
    ]
  pure short

withKeyPairs :: ((KeyPair, KeyPair) -> IO ()) -> IO ()
withKeyPairs action = withTemporaryDirectory $ \directory -> do
  rsa   <- generateKeyPair directory rsaKey
  ecdsa <- generateKeyPair directory ecdsaKey
  action (rsa, ecdsa)

withTLS
  :: (TLS.ClientParams -> TLS.ClientParams) -> Port -> (TLS.Context -> IO a)
  -> IO a
withTLS adjust port action = connected port $ \sock -> do
  session <- TLS.contextNew sock (adjust trusting)
  TLS.handshake session
  action session
  where
    trusting = (TLS.defaultParamsClient "app.test" "")
      { TLS.clientHooks = TLS.defaultClientHooks
          { TLS.onServerCertificate = \_ _ _ _ -> pure [] }
      , TLS.clientSupported = TLS.defaultSupported
          { TLS.supportedCiphers = Cipher.ciphersuite_default }
      }

tlsSpec :: Spec
tlsSpec = describe "TLS listeners" $ aroundAll withKeyPairs $ do
  it "serves the certificate of the requested name whatever the key types" $
    \(rsa, ecdsa) -> forM_ [(rsa, ecdsa), (ecdsa, rsa)] $
      \(fallback, named) -> withNames fallback [("api.test", named)] $ \port ->
        forM_ [TLS.TLS12, TLS.TLS13] $ \version -> do
          servedTo (Just "api.test") version port
            `shouldReturn` commonName named
          servedTo (Just "other.test") version port
            `shouldReturn` commonName fallback
          servedTo Nothing version port `shouldReturn` commonName fallback

  it "compares server names without case" $ \(rsa, ecdsa) ->
    withNames rsa [("api.test", ecdsa), ("Web.test", ecdsa)] $ \port ->
      forM_ ["API.test", "web.test"] $ \name ->
        servedTo (Just name) TLS.TLS13 port `shouldReturn` commonName ecdsa

  forM_ listenerShapes $ \(shape, certificates) ->
    it ("applies the ddos limits to a listener with " <> shape) $ \(rsa, _) ->
      withListener (tlsConfig (certificates rsa) strictLimits) $ \port -> do
        let plainGet  = "GET / HTTP/1.1\r\nHost: app.test\r\n"
            bigHeader = "X-Big: " <> LBS.fromStrict (BC.replicate 5000 'a')
        withTLS id port (send (plainGet <> bigHeader <> "\r\n\r\n"))
          >>= (`shouldBe` Just "400") . fmap status
        withTLS id port (send plainGet) `shouldReturn` Just ""
        withTLS id port $ \first -> withTLS id port $ \second -> do
          held <- mapM (send (plainGet <> "\r\n")) [first, second]
          map (fmap status) held `shouldBe` [Just "502", Just "502"]
          withTLS id port (send (plainGet <> "\r\n")) `shouldReturn` Just ""

  it "offers HTTP/2 unless its idle timer would cut off a slow backend" $
    \(rsa, _) -> do
      let negotiated extra =
            withListener (tlsConfig (oneCertificate rsa) extra) $ \port ->
              withTLS offeringHttp2 port TLS.getNegotiatedProtocol
      negotiated [] `shouldReturn` Just "h2"
      negotiated ["ddos: {slowloris_seconds: 31}"] `shouldReturn` Just "h2"
      negotiated ["ddos: {slowloris_seconds: 30}"] `shouldReturn` Nothing

  it "promises the browser HTTPS for the visits to come" $ \(rsa, _) ->
    withListener (tlsConfig (oneCertificate rsa) []) $ \port -> do
      reply <- withTLS id port (send "GET / HTTP/1.1\r\nHost: app.test\r\n\r\n")
      foldMap (field "Strict-Transport-Security") reply
        `shouldBe` ["max-age=2592000; includeSubDomains"]

  forM_ (usableKeys <> otherCurves) $ \keyType ->
    it ("starts with a key only if a handshake can use it: " <> fst keyType) $
      \(rsa, _) -> withTemporaryDirectory $ \directory -> do
        pair <- generateKeyPair directory keyType
        let usable = keyType `elem` usableKeys
        served <- servingWith
          (tlsSettings (certificateFile pair) (privateKeyFile pair)) $ \port ->
            forM [TLS.TLS12, TLS.TLS13] $ \version ->
              isRight <$> attempted (servedTo Nothing version port)
        served `shouldBe` [usable, usable]
        loadedAs rsa pair `shouldReturn` replicate 3
          (if usable then "loaded" else "invalid key " <> privateKeyFile pair)

  forM_ usableKeys $ \keyType ->
    it ("takes a certificate only with its own key: " <> fst keyType) $
      \(rsa, ecdsa) -> withTemporaryDirectory $ \directory ->
        withTemporaryDirectory $ \elsewhere -> do
          own  <- generateKeyPair directory keyType
          twin <- generateKeyPair elsewhere keyType
          loadedAs rsa own `shouldReturn` replicate 3 "loaded"
          forM_ (map privateKeyFile [twin, rsa, ecdsa]) $ \key ->
            loadedAs rsa own { privateKeyFile = key }
              `shouldReturn` replicate 3 ("invalid key " <> key)

  it "knows the key of a certificate that states its point in short form" $
    \(rsa, ecdsa) -> withTemporaryDirectory $ \directory -> do
      short <- withShortPoint directory ecdsa
      twin  <- generateKeyPair directory ecdsaKey
      loadedAs rsa short `shouldReturn` replicate 3 "loaded"
      loadedAs rsa short { privateKeyFile = privateKeyFile twin }
        `shouldReturn` replicate 3 ("invalid key " <> privateKeyFile twin)

  it "names the file that holds no certificate or no key" $ \(rsa, _) ->
    withTemporaryDirectory $ \directory -> do
      let blank = directory <> "/blank.pem"
      writeFile blank "nothing to see here"
      loadedAs rsa rsa { certificateFile = blank }
        `shouldReturn` replicate 3 ("invalid certificate " <> blank)
      loadedAs rsa rsa { privateKeyFile = blank }
        `shouldReturn` replicate 3 ("invalid key " <> blank)
  where
    usableKeys =
      [ rsaKey
      , ecdsaKey
      , ("ed25519", ["-newkey", "ed25519"])
      , ("ed448", ["-newkey", "ed448"])
      ]

    otherCurves = [ellipticKey "P-384", ellipticKey "P-521"]

    attempted :: IO a -> IO (Either TLS.TLSException a)
    attempted = try

    loadedAs :: KeyPair -> KeyPair -> IO [String]
    loadedAs companion pair = mapM (fmap outcome)
      [ createTLSSettings (certificateFile pair) (privateKeyFile pair)
      , createSNISettings [domainWith companion]
          (certificateFile pair) (privateKeyFile pair)
      , createSNISettings [domainWith pair]
          (certificateFile companion) (privateKeyFile companion)
      ]

    domainWith pair = ("api.test", certificateFile pair, privateKeyFile pair)

    outcome loaded = case loaded of
      Right _                          -> "loaded"
      Left (InvalidCertificate file _) -> "invalid certificate " <> file
      Left (InvalidKey file _)         -> "invalid key " <> file
      Left err                         -> show err

    strictLimits =
      [ "ddos: {per_ip_connections: 2, max_header_bytes: 1000, "
          <> "slowloris_seconds: 1}" ]

    send bytes session = do
      TLS.sendData session bytes
      within 4 (TLS.recvData session)

    offeringHttp2 params = params
      { TLS.clientHooks = (TLS.clientHooks params)
          { TLS.onSuggestALPN = pure (Just ["h2", "http/1.1"]) }
      }

    listenerShapes =
      [ ("one certificate", oneCertificate)
      , ("a certificate per name", certificatePerName)
      ]

    oneCertificate pair = "{" <> filesOf "" pair <> "}"

    certificatePerName pair = "{" <> filesOf "default_" pair
      <> ", sni: [{domain: app.test, " <> filesOf "" pair <> "}]}"

    filesOf prefix pair =
      prefix <> "cert: '" <> BC.pack (certificateFile pair) <> "', "
        <> prefix <> "key: '" <> BC.pack (privateKeyFile pair) <> "'"

    tlsConfig certificates extra port = yamlListening
      ("{port: " <> BC.pack (show port) <> ", tls: " <> certificates <> "}") $
      [ "upstreams: [{name: app, servers: [{host: '127.0.0.1:1', weight: 1}]}]"
      , "routes: [{host: app.test, paths: [{path: /, upstream: app}]}]"
      ] <> extra

    withNames :: KeyPair -> [(T.Text, KeyPair)] -> (Port -> IO a) -> IO a
    withNames fallback names action = do
      loaded <- createSNISettings
        [ (name, certificateFile pair, privateKeyFile pair)
        | (name, pair) <- names
        ]
        (certificateFile fallback) (privateKeyFile fallback)
      settings <- either (fail . show) pure loaded
      servingWith settings action

    servingWith :: TLSSettings -> (Port -> IO a) -> IO a
    servingWith settings action =
      bracket openFreePort (close . snd) $ \(port, sock) ->
        withAsync (runTLSSocket settings defaultSettings sock okApp)
          (const (action port))

    okApp _ respond = respond (responseLBS status200 [] "ok")

    servedTo :: Maybe String -> TLS.Version -> Port -> IO String
    servedTo name version port = do
      seen <- newIORef ""
      let recording params = params
            { TLS.clientServerIdentification = (fromMaybe "" name, "")
            , TLS.clientUseServerNameIndication = isJust name
            , TLS.clientSupported = (TLS.clientSupported params)
                { TLS.supportedVersions = [version] }
            , TLS.clientHooks = (TLS.clientHooks params)
                { TLS.onServerCertificate = \_ _ _ chain ->
                    [] <$ writeIORef seen (foldMap BC.unpack (subject chain)) }
            }
      withTLS recording port (const (pure ()))
      readIORef seen

    subject (CertificateChain chain) =
      getCharacterStringRawData <$>
        (listToMaybe chain
          >>= getDnElement DnCommonName . certSubjectDN . getCertificate)
