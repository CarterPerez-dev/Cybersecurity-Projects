{-
©AngelaMos | 2026
Upstream.hs

Sends a request to a backend and relays the answer piece by piece

Requests that may run twice share a pool of open connections. Every other one gets a new
connection, because http-client repeats a request if the pooled connection was closed.
An upgrade becomes a tunnel only after a 101. A header of our own has to be added after
endToEnd, as X-JA4H is, or a client can strip it by naming it in Connection. http-client
looks at maxHeaderLineBytes only while a line is incomplete. Unless it stays well above
maxHeaderFieldBytes, the same header passes or fails by the pieces it arrives in.

Key exports:
  UpstreamManagers, newUpstreamManagers - the pool, and a manager that keeps nothing
  forwardRequest, forwardUpgrade - one request, and one that asks for a WebSocket
  upstreamRequest, upstreamFailure - also used by the health checks

Connects to:
  Connection.hs - the time limits, and which responses are streams
  Tunnel.hs, JA4H.hs - relay a WebSocket, fingerprint a request
  Proxy.hs, HealthCheck.hs - forward requests, probe servers
-}
{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

module Aenebris.Upstream
  ( UpstreamManagers(..)
  , newUpstreamManagers
  , upstreamRequest
  , upstreamFailure
  , forwardRequest
  , forwardUpgrade
  ) where

import Aenebris.Connection
  ( TimeoutConfig(..)
  , isStreamingResponse
  , microsPerSecond
  )
import Aenebris.Fingerprint.JA4H (computeJA4H, ja4hHeaderName, renderJA4H)
import Aenebris.Tunnel (Peer(..), TunnelEnd(..), relayBothWays)
import Control.Exception
  ( AsyncException(ThreadKilled)
  , BlockedIndefinitelyOnMVar(..)
  , IOException
  , SomeAsyncException(..)
  , SomeException
  , bracket
  , bracketOnError
  , fromException
  , handle
  , handleJust
  , onException
  , throwIO
  , toException
  , tryJust
  )
import Control.Monad (unless, void, when)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC
import Data.ByteString.Builder (byteString)
import qualified Data.ByteString.Lazy as LBS
import qualified Data.CaseInsensitive as CI
import Data.Char (isAlphaNum, isAscii, ord)
import Data.Foldable (asum)
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import qualified Data.Text as T
import Network.HTTP.Client
  ( HttpException(..)
  , HttpExceptionContent(..)
  , Manager
  , ManagerSettings
  , RequestBody(..)
  , defaultManagerSettings
  , managerIdleConnectionCount
  , managerRawConnection
  , newManager
  , parseRequest
  , rawConnectionModifySocket
  , responseTimeoutMicro
  )
import qualified Network.HTTP.Client as HTTP
import Network.HTTP.Client.Internal
  ( Connection(..)
  , MaxHeaderLength(..)
  , MaxNumberHeaders(..)
  , dummyManaged
  , getResponse
  , managerMaxHeaderLength
  , managerMaxNumberHeaders
  , openSocketConnectionSize
  , requestBuilder
  , throwHttp
  , unHttpExceptionContentWrapper
  )
import Network.HTTP.Types
import Network.HTTP.Types.Header
import Network.HTTP2.Server (NextTrailersMaker(..), TrailersMaker)
import Network.Wai
import Network.Wai.Handler.Warp
  ( HTTP2Data(..)
  , InvalidRequest(ConnectionClosedByPeer)
  , defaultHTTP2Data
  , pauseTimeout
  , setHTTP2Data
  )
import System.IO (hPutStrLn, stderr)
import System.Timeout (timeout)
import Text.Printf (printf)

httpScheme :: String
httpScheme = "http://"

targetPunctuation :: ByteString
targetPunctuation = "-._~:/?[]@!$&'()*+,;=%"

contentTypePlain :: ByteString
contentTypePlain = "text/plain"

bodyBadGateway :: LBS.ByteString
bodyBadGateway = "Bad Gateway: No valid response from the backend server"

bodyGatewayTimeout :: LBS.ByteString
bodyGatewayTimeout = "504 Gateway Timeout: upstream did not respond in time"

bodyUpgradeUnsupported :: LBS.ByteString
bodyUpgradeUnsupported = "WebSocket upgrade failed"

webSocketProtocol :: ByteString
webSocketProtocol = "websocket"

noIdleConnections :: Int
noIdleConnections = 0

noRedirects :: Int
noRedirects = 0

maxHeaderLineBytes :: Maybe MaxHeaderLength
maxHeaderLineBytes = Just (MaxHeaderLength 65_536)

maxHeaderFields :: Maybe MaxNumberHeaders
maxHeaderFields = Just (MaxNumberHeaders 1_000)

maxHeaderFieldBytes :: Int
maxHeaderFieldBytes = 60_000

tunnelChunkBytes :: Int
tunnelChunkBytes = 65_536

hopByHopHeaders :: [HeaderName]
hopByHopHeaders =
  [ hConnection
  , "Keep-Alive"
  , hProxyAuthenticate
  , hProxyAuthorization
  , "Proxy-Connection"
  , hTE
  , hTrailer
  , hTransferEncoding
  , hUpgrade
  ]

data UpstreamManagers = UpstreamManagers
  { umPooled :: !Manager
  , umFresh  :: !Manager
  }

newUpstreamManagers :: TimeoutConfig -> IO UpstreamManagers
newUpstreamManagers timeouts = UpstreamManagers
  <$> newManager settings
  <*> newManager settings { managerIdleConnectionCount = noIdleConnections }
  where
    settings = upstreamManagerSettings timeouts

upstreamManagerSettings :: TimeoutConfig -> ManagerSettings
upstreamManagerSettings timeouts = defaultManagerSettings
  { managerRawConnection = do
      open <- rawConnectionModifySocket (const (pure ()))
      pure $ \address host port -> boundWrites <$> open address host port
  , managerMaxHeaderLength  = maxHeaderLineBytes
  , managerMaxNumberHeaders = maxHeaderFields
  }
  where
    boundWrites connection = connection
      { connectionWrite =
          within (tcUpstreamReadSeconds timeouts) (throwHttp ResponseTimeout)
            . connectionWrite connection
      }

within :: Int -> IO a -> IO a -> IO a
within seconds expire action =
  timeout (seconds * microsPerSecond) action >>= maybe expire pure

managerFor :: UpstreamManagers -> Request -> Manager
managerFor managers req
  | isRepeatable = umPooled managers
  | otherwise    = umFresh managers
  where
    isRepeatable = requestMethod req `elem` [methodGet, methodHead, methodOptions]
      && case requestBodyLength req of
           KnownLength size -> size == 0
           ChunkedBody      -> False

upstreamRequest :: Text -> ByteString -> ByteString -> IO HTTP.Request
upstreamRequest address path query = do
  base <- parseRequest (httpScheme ++ T.unpack address)
  pure base
    { HTTP.path          = escapeTarget path
    , HTTP.queryString   = escapeTarget query
    , HTTP.decompress    = const False
    , HTTP.redirectCount = noRedirects
    , HTTP.cookieJar     = Nothing
    }

escapeTarget :: ByteString -> ByteString
escapeTarget = BC.concatMap escaped
  where
    escaped c
      | isAscii c && isAlphaNum c || c `BC.elem` targetPunctuation =
          BC.singleton c
      | otherwise = BC.pack (printf "%%%02X" (ord c))

upstreamFailure :: SomeException -> Maybe HttpExceptionContent
upstreamFailure err = asum
  [ content <$> fromException err
  , unHttpExceptionContentWrapper <$> fromException err
  , InternalException . toException <$> (fromException err :: Maybe IOException)
  ]
  where
    content (HttpExceptionRequest _ reason) = reason
    content (InvalidUrlException url _)     = InvalidDestinationHost (BC.pack url)

failureResponse :: HttpExceptionContent -> Response
failureResponse failure = responseLBS code [(hContentType, contentTypePlain)] body
  where
    (code, body) = case failure of
      ResponseTimeout   -> (status504, bodyGatewayTimeout)
      ConnectionTimeout -> (status504, bodyGatewayTimeout)
      _                 -> (status502, bodyBadGateway)

forwardRequest :: UpstreamManagers -> TimeoutConfig -> Text -> Application
forwardRequest managers timeouts address req respond = do
  pauseTimeout req
  bracket (tryJust upstreamFailure open) (mapM_ HTTP.responseClose) $
    either (refuse address respond) (relayResponse timeouts address req respond)
  where
    open = do
      request <- forwardedRequest timeouts address req
      HTTP.responseOpen request
        { HTTP.responseTimeout = responseTimeoutMicro
            (tcUpstreamReadSeconds timeouts * microsPerSecond)
        } (managerFor managers req)

forwardUpgrade :: TimeoutConfig -> Text -> Application
forwardUpgrade timeouts address req respond =
  bracket (tryJust upstreamFailure (openUpgrade timeouts address req))
          (mapM_ (connectionClose . fst)) $
    either (refuse address respond) $ \(backend, answer) ->
      if HTTP.responseStatus answer == switchingProtocols101
        then respond (responseRaw (tunnel timeouts address req backend answer)
                                  upgradeUnsupported)
        else relayResponse timeouts address req respond answer
  where
    upgradeUnsupported = responseLBS status502
      [(hContentType, contentTypePlain)] bodyUpgradeUnsupported

openUpgrade
  :: TimeoutConfig -> Text -> Request
  -> IO (Connection, HTTP.Response HTTP.BodyReader)
openUpgrade timeouts address req = do
  request <- forwardedRequest timeouts address req
  within (tcUpstreamReadSeconds timeouts) (throwHttp ResponseTimeout) $
    bracketOnError (dial request) connectionClose $ \backend -> do
      void $ requestBuilder request
        { HTTP.requestHeaders = HTTP.requestHeaders request <> upgradeFields
        } backend
      answer <- getResponse maxHeaderLineBytes maxHeaderFields Nothing
        request (dummyManaged backend) Nothing
      pure (backend, answer)
  where
    dial request = openSocketConnectionSize (const (pure ())) tunnelChunkBytes
      Nothing (BC.unpack (HTTP.host request)) (HTTP.port request)
    upgradeFields = [(hConnection, "Upgrade"), (hUpgrade, webSocketProtocol)]

tunnel
  :: TimeoutConfig -> Text -> Request -> Connection -> HTTP.Response a
  -> IO ByteString -> (ByteString -> IO ()) -> IO ()
tunnel timeouts address req backend answer receive send =
  handleJust clientGone pure $ do
    peerSend client (switchingHead answer)
    end <- relayBothWays idleSeconds client Peer
      { peerReceive = guarded (connectionRead backend)
      , peerSend    = guarded . connectionWrite backend
      }
    when (end == IdleForTooLong) $ hPutStrLn stderr $
      "[TUNNEL] " ++ T.unpack address ++ " closed: nothing sent for "
        ++ show idleSeconds ++ " s"
  where
    idleSeconds = tcWebSocketTunnel timeouts
    client = Peer
      { peerReceive = receive <* pauseTimeout req
      , peerSend    = \bytes -> send bytes <* pauseTimeout req
      }
    guarded = handleJust upstreamFailure (breakOff address "a tunnel")
    clientGone err = case fromException err of
      Just (SomeAsyncException _) -> Nothing
      Nothing                     -> Just ()

forwardedRequest :: TimeoutConfig -> Text -> Request -> IO HTTP.Request
forwardedRequest timeouts address req = do
  base <- upstreamRequest address (rawPathInfo req) (rawQueryString req)
  body <- upstreamBody timeouts req
  pure base
    { HTTP.method         = requestMethod req
    , HTTP.requestHeaders = upstreamHeaders req
    , HTTP.requestBody    = body
    }

refuse
  :: Text -> (Response -> IO ResponseReceived) -> HttpExceptionContent
  -> IO ResponseReceived
refuse address respond failure = do
  hPutStrLn stderr $ "ERROR: " ++ T.unpack address ++ ": " ++ show failure
  respond (failureResponse failure)

breakOff :: Text -> String -> HttpExceptionContent -> IO a
breakOff address transfer failure = do
  hPutStrLn stderr $ "ERROR: " ++ T.unpack address
    ++ " broke off " ++ transfer ++ ": " ++ show failure
  throwIO ThreadKilled

switchingHead :: HTTP.Response a -> ByteString
switchingHead answer = BS.intercalate "\r\n" $
  BC.unwords ["HTTP/1.1", BC.pack (show (statusCode code)), statusMessage code]
    : [ CI.original name <> ": " <> value
      | (name, value) <- HTTP.responseHeaders answer
      ] <> ["", ""]
  where
    code = HTTP.responseStatus answer

upstreamBody :: TimeoutConfig -> Request -> IO RequestBody
upstreamBody timeouts req = case requestBodyLength req of
  KnownLength 0    -> pure mempty
  KnownLength size -> pure (RequestBodyStream (fromIntegral size) ($ nextChunk))
  ChunkedBody      -> pure (RequestBodyStreamChunked ($ nextChunk))
  where
    nextChunk = do
      chunk <- handle clientGone $
        within (tcHttpIdle timeouts) (throwIO ConnectionClosedByPeer)
          (getRequestBodyChunk req)
      when (BS.null chunk) (pauseTimeout req)
      pure chunk

    clientGone :: IOException -> IO a
    clientGone _ = throwIO ConnectionClosedByPeer

upstreamHeaders :: Request -> RequestHeaders
upstreamHeaders req =
  [(hAcceptEncoding, "") | isNothing (lookup hAcceptEncoding kept)]
    <> kept
    <> [(ja4hHeaderName, renderJA4H (computeJA4H req))]
  where
    kept = without [hContentLength, hExpect, ja4hHeaderName]
      (endToEnd (requestHeaders req))

relayedHeaders :: ResponseHeaders -> ResponseHeaders
relayedHeaders headers
  | isJust (lookup hTransferEncoding headers) = without [hContentLength] kept
  | otherwise                                 = kept
  where
    kept = endToEnd headers

endToEnd :: [Header] -> [Header]
endToEnd headers = without (hopByHopHeaders <> named) headers
  where
    named =
      [ name
      | (header, value) <- headers
      , header == hConnection
      , name <- map (CI.mk . BC.strip) (BC.split ',' value)
      , name /= hHost
      ]

without :: [HeaderName] -> [Header] -> [Header]
without names = filter ((`notElem` names) . fst)

relayResponse
  :: TimeoutConfig
  -> Text
  -> Request
  -> (Response -> IO ResponseReceived)
  -> HTTP.Response HTTP.BodyReader
  -> IO ResponseReceived
relayResponse timeouts address req respond upstream
  | any isOverlong relayed = refuse address respond OverlongHeaders
  | otherwise = do
      complete <- newIORef False
      setHTTP2Data req $ Just defaultHTTP2Data
        { http2dataTrailers = resetUnless complete }
      handle endReset $ respond $
        responseStream code relayed $ \write flush ->
          (`onException` HTTP.responseClose upstream) $ do
            let copy = do
                  chunk <- nextChunk
                  unless (BS.null chunk) $ do
                    toClient (write (byteString chunk) >> flush)
                    copy
            flush
            copy
            writeIORef complete True
  where
    code     = HTTP.responseStatus upstream
    headers  = HTTP.responseHeaders upstream
    toClient = within (tcHttpIdle timeouts) (throwIO ThreadKilled)

    relayed = without [hDate | httpVersion req == http20] (relayedHeaders headers)

    isOverlong (name, value) =
      BS.length (CI.original name) + BS.length value > maxHeaderFieldBytes

    idleSeconds
      | isStreamingResponse code headers = tcStreamingResponse timeouts
      | otherwise                        = tcUpstreamReadSeconds timeouts

    nextChunk = handleJust upstreamFailure (breakOff address "a response") $
      within idleSeconds (throwHttp ResponseTimeout)
        (HTTP.brRead (HTTP.responseBody upstream))

endReset :: BlockedIndefinitelyOnMVar -> IO a
endReset BlockedIndefinitelyOnMVar = throwIO ThreadKilled

resetUnless :: IORef Bool -> TrailersMaker
resetUnless complete chunk
  | isJust chunk = pure (NextTrailersMaker (resetUnless complete))
  | otherwise    = do
      done <- readIORef complete
      if done then pure (Trailers []) else throwIO (userError "body cut short")
