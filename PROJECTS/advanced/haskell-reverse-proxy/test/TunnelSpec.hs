{-
©AngelaMos | 2026
TunnelSpec.hs

Tests for WebSockets through the whole proxy

After a 101 the proxy copies bytes without reading them, so plain text stands in for
WebSocket frames here. Only logSpec does not run in parallel, as it captures stderr.

Tests:
  Messages pass both ways, and a quiet tunnel outlives the listener's idle limit
  A refusal is relayed whole, and what follows it is a new request to the proxy
  Backends by IPv6 address and by name, and a 502 or 504 when one does not answer
  The log reports an idle tunnel and a reset by the backend, but not one by the client

Connects to:
  Upstream.hs, Tunnel.hs - the code under test, which runs inside the proxy
  Harness.hs - echoing, a backend that accepts every upgrade
  Spec.hs - runs tunnelSpec
-}
{-# LANGUAGE OverloadedStrings #-}

module TunnelSpec (tunnelSpec) where

import Aenebris.Connection (TimeoutConfig(..), defaultTimeoutConfig)
import Control.Concurrent.STM (newTVarIO)
import Control.Exception (IOException, try)
import Control.Monad (forM_, replicateM_)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.List (isInfixOf)
import qualified Data.Text as T
import Harness
import Network.Socket
  ( HostName
  , Socket
  , SocketOption(Linger)
  , StructLinger(..)
  , close
  , setSockOpt
  )
import Network.Socket.ByteString (sendAll)
import Network.Wai.Handler.Warp (Port)
import Test.Hspec

ticking :: Double -> Int -> Reply
ticking gap count sock _ = do
  sendAll sock upgraded
  replicateM_ count (pause gap >> sendAll sock "tick;")
  False <$ pause 10

refusing :: [ByteString] -> [ByteString] -> Bool -> Reply
refusing fields parts again sock _ = do
  sendAll sock $ BS.intercalate "\r\n" ("HTTP/1.1 401 Unauthorized" : fields)
    <> "\r\n\r\n"
  forM_ parts $ \part -> pause 0.2 >> sendAll sock part
  pure again

opening :: TimeoutConfig -> [ByteString] -> Reply -> (Socket -> IO a) -> IO a
opening timeouts extra reply action = withBackend reply $ \backend -> do
  config <- proxyConfig backend extra
  withProxyTimeouts timeouts config (`connected` action)

codesFrom :: Port -> IO [ByteString]
codesFrom port = do
  plain  <- http1 port "GET" "/" [] ""
  socket <- connected port (`exchange` upgrade)
  pure (map status [plain, socket])

tunnelSpec :: Spec
tunnelSpec = describe "WebSocket tunnels" $ do
  parallel $ do
    relaySpec
    refusalSpec
    addressSpec
  logSpec

relaySpec :: Spec
relaySpec = do
  it "relays messages both ways once the backend accepts" $
    through echoing $ \port backend -> connected port $ \sock -> do
      opened <- exchange sock upgrade
      (status opened, field "Sec-WebSocket-Accept" opened)
        `shouldBe` ("101", ["s3pPLMBiTxaQ9kYGzzhZRbK+xOo="])
      exchange sock "one" `shouldReturn` "echo:one"
      heads <- map receivedHead <$> received backend
      [map (`field` front) ["Upgrade", "Connection"] | front <- heads]
        `shouldBe` [[["websocket"], ["Upgrade"]]]

  it "keeps a message that arrives together with the backend's answer" $
    opening defaultTimeoutConfig [] greeting $ \sock ->
      body <$> exchange sock upgrade `shouldReturn` "welcome"

  forM_ silences $ \(situation, messages) ->
    it ("outlives the listener timeout when " <> situation) $
      opening defaultTimeoutConfig ["ddos: {slowloris_seconds: 1}"] echoing $
        \sock -> do
          status <$> exchange sock upgrade `shouldReturn` "101"
          mapM_ (sendAll sock) messages
          _ <- drain 0.5 sock
          hungUp 3 sock `shouldReturn` False
          exchange sock "two" `shouldReturn` "echo:two"

  it "closes once nothing has moved for its own limit, and not before" $
    opening defaultTimeoutConfig { tcWebSocketTunnel = 2 } [] (ticking 0.5 6) $
      \sock -> do
        sendAll sock upgrade
        occurrences "tick;" <$> drain 5 sock `shouldReturn` 6
        hungUp 0.2 sock `shouldReturn` True
  where
    silences =
      [ ("nobody has spoken yet", [])
      , ("the backend spoke last", ["one"])
      , ("the client spoke last", ["hush"])
      ]

    greeting sock _ = False <$ (sendAll sock (upgraded <> "welcome") >> pause 2)

refusalSpec :: Spec
refusalSpec = do
  forM_ refusals $ \(framing, reply) ->
    it ("relays a refusal with " <> framing) $
      opening defaultTimeoutConfig [] reply $ \sock -> do
        answered <- exchange sock upgrade
        status answered `shouldBe` "401"
        map (`occurrences` body answered) ["token ", "expired"] `shouldBe` [1, 1]

  it "passes nothing to the backend after a refusal" $
    through (answer "403 Forbidden" [] "no") $ \port backend ->
      connected port $ \sock -> do
        answered <- exchange sock $
          upgrade <> "GET /admin HTTP/1.1\r\nHost: other.test\r\n\r\n"
        map (`occurrences` answered) ["HTTP/1.1 403", "HTTP/1.1 404"]
          `shouldBe` [1, 1]
        map requestLine <$> received backend
          `shouldReturn` ["GET /chat HTTP/1.1"]
  where
    refusals =
      [ ( "a sized body"
        , refusing ["Content-Length: 13"] ["token ", "expired"] True
        )
      , ( "a chunked body"
        , refusing ["Transfer-Encoding: chunked"]
            ["6\r\ntoken \r\n", "7\r\nexpired\r\n0\r\n\r\n"] True
        )
      , ( "a body that ends with the connection"
        , refusing ["Connection: close"] ["token ", "expired"] False
        )
      ]

addressSpec :: Spec
addressSpec = do
  forM_ addresses $ \(kind, host) ->
    it ("reaches a backend by " <> kind) $ listeningOn host $ \backend -> do
      config <- proxyConfig backend []
      withProxy config codesFrom `shouldReturn` ["200", "101"]

  it "answers 502 when the backend refuses the connection" $
    withRefusingPort $ \unheard -> do
      backend <- Backend (loopback unheard) <$> newTVarIO []
      config  <- proxyConfig backend []
      withProxy config codesFrom `shouldReturn` ["502", "502"]

  it "answers 504 when the backend does not answer the upgrade" $
    opening defaultTimeoutConfig { tcUpstreamReadSeconds = 1 } []
      (\_ _ -> False <$ pause 4) $ \sock ->
        status <$> exchange sock upgrade `shouldReturn` "504"
  where
    addresses =
      [ ("an IPv6 address", "::1")
      , ("a name whose first address does not answer", "localhost")
      ]

    listeningOn :: HostName -> (Backend -> IO ()) -> IO ()
    listeningOn host action = do
      attempt <- try (withBackendOn host echoing (const (pure ())))
      case attempt :: Either IOException () of
        Left _  -> pendingWith ("cannot listen on " <> host)
        Right _ -> withBackendOn host echoing action

logSpec :: Spec
logSpec = do
  it "logs a tunnel it closes for being idle" $
    withBackend echoing $ \backend ->
      loggedDuring defaultTimeoutConfig { tcWebSocketTunnel = 1 } backend (hungUp 3)
        `shouldReturn` [ "[TUNNEL] " <> T.unpack (backendAddress backend)
                           <> " closed: nothing sent for 1 s" ]

  it "does not blame the backend when the client resets a tunnel" $
    withBackend echoing $ \backend ->
      loggedDuring defaultTimeoutConfig backend resetting `shouldReturn` []

  it "names the backend that resets a tunnel" $
    withBackend (\sock _ -> sendAll sock upgraded >> pause 0.2 >> resetting sock) $
      \backend -> do
        logged <- loggedDuring defaultTimeoutConfig backend (hungUp 3)
        map ("broke off a tunnel" `isInfixOf`) logged `shouldBe` [True]
  where
    loggedDuring timeouts backend action = do
      config <- proxyConfig backend []
      loggedAbout backend $ withProxyTimeouts timeouts config $ \port ->
        connected port $ \sock -> do
          sendAll sock upgrade
          status <$> nextBytes sock `shouldReturn` "101"
          action sock <* pause 0.3

    resetting sock = False <$ do
      setSockOpt sock Linger (StructLinger 1 0)
      close sock
