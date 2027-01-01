{-
©AngelaMos | 2026
Harness.hs

Puts the proxy between backends that record requests and clients that send raw bytes

A backend answers with a Reply, which writes to the socket itself and so can also stall
or hang up. The clients check nothing, so a test can send what an HTTP library would
refuse. withRefusingPort keeps its port bound, or another test could take it meanwhile.
Linux lets one client into a listen queue of length 0, so withFullQueue first connects
one of its own. capturingStderr redirects the whole process, so tests that use it must
not overlap, and it also catches what other tests log at the same time.

Key exports:
  withBackend, received - a backend on a free port, and the requests it has got so far
  withProxy, through - the proxy over plain HTTP, for a config or just for one backend
  withListener - the proxy as startProxy runs it, for listeners with TLS
  http1, http2 - one request each, and everything that comes back

Connects to:
  Proxy.hs - initProxyState, listenerApp and startProxy
  Spec.hs, ProxySpec.hs, TunnelSpec.hs, CommandSpec.hs - the tests that use it
-}
{-# LANGUAGE OverloadedStrings #-}

module Harness
  ( Backend(..)
  , Http2End(..)
  , Http2Reply(..)
  , Received(..)
  , Reply
  , answer
  , awaitListener
  , body
  , capturingStderr
  , connected
  , drain
  , echoing
  , eventually
  , exchange
  , field
  , hungUp
  , http1
  , http2
  , http2With
  , loggedAbout
  , loopback
  , nextBytes
  , occurrences
  , ok
  , pause
  , proxyConfig
  , received
  , requestLine
  , server
  , status
  , through
  , upgrade
  , upgraded
  , withBackend
  , withBackendOn
  , withFullQueue
  , withListener
  , withProxy
  , withProxyState
  , withProxyTimeouts
  , withRefusingPort
  , withTemporaryDirectory
  , within
  , yamlConfig
  , yamlListening
  ) where

import Aenebris.Config (Config(..))
import Aenebris.Connection (TimeoutConfig, defaultTimeoutConfig, microsPerSecond)
import Aenebris.HealthCheck (stopHealthChecker)
import Aenebris.Proxy
  ( ProxyState(..)
  , initProxyState
  , listenerApp
  , listenerSettings
  , startProxy
  )
import Control.Concurrent (forkFinally, threadDelay)
import Control.Concurrent.Async (withAsync)
import Control.Concurrent.STM
  ( TVar
  , atomically
  , modifyTVar'
  , newTVarIO
  , readTVarIO
  )
import Control.Exception (IOException, bracket, bracketOnError, try)
import Control.Monad (forM_, forever, when)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC
import qualified Data.CaseInsensitive as CI
import Data.IORef (IORef, modifyIORef', newIORef, readIORef, writeIORef)
import Data.List (isInfixOf)
import Data.Maybe (fromMaybe, isNothing, listToMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Yaml (decodeThrow)
import GHC.IO.Handle (hDuplicate, hDuplicateTo)
import Network.HPACK
  ( DynamicTable
  , decodeHeader
  , defaultDynamicTableSize
  , defaultEncodeStrategy
  , encodeHeader
  , withDynamicTableForDecoding
  , withDynamicTableForEncoding
  )
import Network.HTTP2.Frame
import Network.HTTP.Types (Header)
import Network.Socket
  ( AddrInfo(..)
  , Family(AF_INET)
  , HostName
  , SockAddr(..)
  , Socket
  , SocketType(Stream)
  , accept
  , bind
  , close
  , connect
  , defaultHints
  , defaultProtocol
  , getAddrInfo
  , listen
  , openSocket
  , socket
  , socketPort
  , tupleToHostAddress
  )
import Network.Socket.ByteString (recv, sendAll)
import Network.Wai.Handler.Warp
  ( Port
  , openFreePort
  , withApplicationSettings
  )
import Numeric (readHex)
import System.Directory
  ( createDirectory
  , getTemporaryDirectory
  , removeDirectoryRecursive
  , removeFile
  )
import System.IO (hClose, hFlush, openTempFile, stderr)
import System.Timeout (timeout)
import Test.Hspec (expectationFailure)

recvBytes :: Int
recvBytes = 65536

patienceSeconds :: Double
patienceSeconds = 6

quietSeconds :: Double
quietSeconds = 1

pollSeconds :: Double
pollSeconds = 0.05

lineEnd :: ByteString
lineEnd = "\r\n"

headEnd :: ByteString
headEnd = "\r\n\r\n"

http2Stream :: StreamId
http2Stream = 1

waitingConnections :: Int
waitingConnections = 64

micros :: Double -> Int
micros seconds = round (seconds * fromIntegral microsPerSecond)

pause :: Double -> IO ()
pause = threadDelay . micros

within :: Double -> IO a -> IO (Maybe a)
within = timeout . micros

data Source = Source !Socket !(IORef ByteString)

sourceOf :: Socket -> IO Source
sourceOf sock = Source sock <$> newIORef BS.empty

pull :: Source -> IO Bool
pull (Source sock pending) = do
  chunk <- recv sock recvBytes
  modifyIORef' pending (<> chunk)
  pure (not (BS.null chunk))

readUntil :: ByteString -> Source -> IO (Maybe ByteString)
readUntil mark source@(Source _ pending) = do
  (found, rest) <- BS.breakSubstring mark <$> readIORef pending
  if BS.null rest
    then pull source >>= \more ->
      if more then readUntil mark source else pure Nothing
    else do
      writeIORef pending (BS.drop (BS.length mark) rest)
      pure (Just found)

readExactly :: Int -> Source -> IO (Maybe ByteString)
readExactly size source@(Source _ pending) = do
  (wanted, rest) <- BS.splitAt size <$> readIORef pending
  if BS.length wanted < size
    then pull source >>= \more ->
      if more then readExactly size source else pure Nothing
    else do
      writeIORef pending rest
      pure (Just wanted)

data Received = Received
  { receivedHead :: !ByteString
  , receivedBody :: !ByteString
  } deriving (Eq, Show)

type Reply = Socket -> Received -> IO Bool

data Backend = Backend
  { backendAddress :: !Text
  , backendSeen    :: !(TVar [Received])
  }

received :: Backend -> IO [Received]
received = fmap reverse . readTVarIO . backendSeen

requestLine :: Received -> ByteString
requestLine = fst . BS.breakSubstring lineEnd . receivedHead

field :: ByteString -> ByteString -> [ByteString]
field name message =
  [ BC.strip (BS.drop 1 value)
  | line <- drop 1 (BC.lines front)
  , let (key, value) = BC.break (== ':') line
  , CI.mk key == CI.mk name
  ]
  where
    front = fst (BS.breakSubstring headEnd message)

status :: ByteString -> ByteString
status = BS.take 3 . BS.drop (BS.length "HTTP/1.1 ")

body :: ByteString -> ByteString
body = BS.drop (BS.length headEnd) . snd . BS.breakSubstring headEnd

answer :: ByteString -> [ByteString] -> ByteString -> Reply
answer code fields content sock _ = True <$ sendAll sock response
  where
    response = BS.intercalate lineEnd
      ("HTTP/1.1 " <> code : fields <> ["Content-Length: " <> size])
      <> headEnd <> content
    size = BC.pack (show (BS.length content))

ok :: Reply
ok = answer "200 OK" [] "ok"

upgrade :: ByteString
upgrade =
  "GET /chat HTTP/1.1\r\nHost: app.test\r\nUpgrade: websocket\r\n\
  \Connection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\n\
  \Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"

upgraded :: ByteString
upgraded =
  "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
  \Connection: Upgrade\r\n\
  \Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"

echoing :: Reply
echoing sock request
  | null (field "Upgrade" (receivedHead request)) = ok sock request
  | otherwise = sendAll sock upgraded >> echo
  where
    echo = recv sock recvBytes >>= \message -> case message of
      ""     -> pure False
      "hush" -> echo
      _      -> sendAll sock ("echo:" <> message) >> echo

boundTo :: HostName -> IO Socket
boundTo host = do
  address <- last <$> getAddrInfo
    (Just defaultHints { addrSocketType = Stream }) (Just host) (Just "0")
  bracketOnError (openSocket address) close $ \sock ->
    sock <$ bind sock (addrAddress address)

withBackend :: Reply -> (Backend -> IO a) -> IO a
withBackend = withBackendOn loopbackHost

withBackendOn :: HostName -> Reply -> (Backend -> IO a) -> IO a
withBackendOn host reply action = bracket (boundTo host) close $ \listener -> do
  listen listener waitingConnections
  seen <- newTVarIO []
  port <- socketPort listener
  let accepting = forever $ do
        (sock, _) <- accept listener
        forkFinally (serve seen reply sock) (const (close sock))
      address = T.pack (bracketed <> ":" <> show port)
  withAsync accepting $ \_ -> action (Backend address seen)
  where
    bracketed = if ':' `elem` host then "[" <> host <> "]" else host

withRefusingPort :: (Port -> IO a) -> IO a
withRefusingPort action = bracket (boundTo loopbackHost) close $ \sock ->
  socketPort sock >>= action . fromIntegral

withFullQueue :: (Port -> IO a) -> IO a
withFullQueue action = bracket (boundTo loopbackHost) close $ \listener -> do
  listen listener 0
  port <- fromIntegral <$> socketPort listener
  connected port $ \_ -> action port

serve :: TVar [Received] -> Reply -> Socket -> IO ()
serve seen reply sock = sourceOf sock >>= loop
  where
    loop source = do
      next <- readRequest source
      forM_ next $ \request -> do
        atomically (modifyTVar' seen (request :))
        again <- reply sock request
        when again (loop source)

readRequest :: Source -> IO (Maybe Received)
readRequest source = readUntil headEnd source >>= maybe (pure Nothing) complete
  where
    complete front = fmap (Received front) <$> content front
    content front
      | field "Transfer-Encoding" front == ["chunked"] = readChunks source
      | otherwise = readExactly (declaredLength front) source
    declaredLength front =
      maybe 0 fst (listToMaybe (field "Content-Length" front) >>= BC.readInt)

readChunks :: Source -> IO (Maybe ByteString)
readChunks source = go []
  where
    go chunks = do
      size <- readUntil lineEnd source
      case readHex . BC.unpack <$> size of
        Just [(0, "")] ->
          Just (BS.concat (reverse chunks)) <$ readUntil lineEnd source
        Just [(n, "")] ->
          readExactly (n + BS.length lineEnd) source
            >>= maybe (pure Nothing) (go . (: chunks) . BS.take n)
        _ -> pure Nothing

loopbackHost :: HostName
loopbackHost = "127.0.0.1"

loopback :: Port -> Text
loopback port = T.pack (loopbackHost <> ":" <> show port)

connected :: Port -> (Socket -> IO a) -> IO a
connected port = bracket dial close
  where
    dial = do
      sock <- socket AF_INET Stream defaultProtocol
      connect sock (SockAddrInet (fromIntegral port)
                                 (tupleToHostAddress (127, 0, 0, 1)))
      pure sock

arriving :: Double -> Socket -> IO ByteString
arriving seconds sock =
  maybe BS.empty (either lost id) <$> within seconds (try (recv sock recvBytes))
  where
    lost :: IOException -> ByteString
    lost _ = BS.empty

drain :: Double -> Socket -> IO ByteString
drain seconds sock = do
  chunk <- arriving seconds sock
  if BS.null chunk then pure chunk else (chunk <>) <$> drain seconds sock

nextBytes :: Socket -> IO ByteString
nextBytes = arriving patienceSeconds

exchange :: Socket -> ByteString -> IO ByteString
exchange sock bytes = do
  sendAll sock bytes
  (<>) <$> nextBytes sock <*> drain quietSeconds sock

hungUp :: Double -> Socket -> IO Bool
hungUp seconds sock =
  maybe False (either gone BS.null) <$> within seconds (try (recv sock recvBytes))
  where
    gone :: IOException -> Bool
    gone _ = True

occurrences :: ByteString -> ByteString -> Int
occurrences needle text = case BS.breakSubstring needle text of
  (_, rest)
    | BS.null rest -> 0
    | otherwise    -> 1 + occurrences needle (BS.drop (BS.length needle) rest)

http1
  :: Port -> ByteString -> ByteString -> [ByteString] -> ByteString
  -> IO ByteString
http1 port method target fields content = connected port $ \sock -> do
  sendAll sock $
    BS.intercalate lineEnd (start : host <> fields <> ["Connection: close"])
      <> headEnd <> content
  drain patienceSeconds sock
  where
    start = method <> " " <> target <> " HTTP/1.1"
    host  = ["Host: app.test" | not (any ("Host:" `BS.isPrefixOf`) fields)]

data Http2End
  = StreamEnded
  | StreamReset !ErrorCode
  | ConnectionLost
  | StillOpen
  deriving (Eq, Show)

data Http2Reply = Http2Reply
  { replyHeaders :: ![Header]
  , replyBody    :: !ByteString
  , replyEnd     :: !Http2End
  } deriving (Eq, Show)

http2
  :: Port
  -> [(ByteString, ByteString)]
  -> [(ByteString, ByteString)]
  -> Maybe (ByteString, Bool)
  -> IO Http2Reply
http2 = http2With []

http2With
  :: SettingsList
  -> Port
  -> [(ByteString, ByteString)]
  -> [(ByteString, ByteString)]
  -> Maybe (ByteString, Bool)
  -> IO Http2Reply
http2With settings port pseudo fields content = connected port $ \sock -> do
  block <- withDynamicTableForEncoding defaultDynamicTableSize $ \table ->
    encodeHeader defaultEncodeStrategy recvBytes table
      [(CI.mk name, value) | (name, value) <- defaulted <> fields]
  sendAll sock $ connectionPreface
    <> encodeFrame (encodeInfo id 0) (SettingsFrame settings)
    <> encodeFrame
         (encodeInfo (setEndHeader . endWhen (isNothing content)) http2Stream)
         (HeadersFrame Nothing block)
    <> foldMap
         (\(bytes, ends) ->
           encodeFrame (encodeInfo (endWhen ends) http2Stream) (DataFrame bytes))
         content
  source <- sourceOf sock
  reply  <- newIORef (Http2Reply [] BS.empty StillOpen)
  _ <- withDynamicTableForDecoding defaultDynamicTableSize recvBytes $
    within patienceSeconds . collect source reply
  readIORef reply
  where
    endWhen ends = if ends then setEndStream else id
    defaulted =
      [ (name, fromMaybe value (lookup name pseudo))
      | (name, value) <-
          [ (":method", "GET"), (":scheme", "http")
          , (":authority", "app.test"), (":path", "/")
          ]
      ]

collect :: Source -> IORef Http2Reply -> DynamicTable -> IO ()
collect source reply table = next
  where
    next = frame >>= maybe (end ConnectionLost) handle

    frame = readExactly frameHeaderLength source >>= mapM (\start -> do
      let (kind, header) = decodeFrameHeader start
      payload <- fromMaybe BS.empty <$> readExactly (payloadLength header) source
      pure (kind, header, payload))

    fieldBlock header payload
      | testEndHeader (flags header) = pure payload
      | otherwise = frame >>= maybe (pure payload) (\(_, following, rest) ->
          (payload <>) <$> fieldBlock following rest)

    handle (kind, header, payload)
      | kind == FrameHeaders = do
          fields <- fieldBlock header payload >>= decodeHeader table
          modifyIORef' reply (\r -> r { replyHeaders = replyHeaders r <> fields })
          continue header
      | kind == FrameData = do
          modifyIORef' reply (\r -> r { replyBody = replyBody r <> payload })
          continue header
      | kind == FrameRSTStream
      , Right (RSTStreamFrame code) <- decodeFramePayload kind header payload =
          end (StreamReset code)
      | kind == FrameGoAway = end ConnectionLost
      | otherwise = next

    continue header
      | testEndStream (flags header) = end StreamEnded
      | otherwise                    = next

    end how = modifyIORef' reply (\r -> r { replyEnd = how })

server :: Backend -> ByteString
server backend =
  "{host: '" <> TE.encodeUtf8 (backendAddress backend) <> "', weight: 1}"

proxyConfig :: Backend -> [ByteString] -> IO Config
proxyConfig backend extra = yamlConfig $
  [ "upstreams: [{name: app, servers: [" <> server backend <> "]}]"
  , "routes: [{host: app.test, paths: [{path: /, upstream: app}]}]"
  ] <> extra

yamlConfig :: [ByteString] -> IO Config
yamlConfig = yamlListening "{port: 1}"

yamlListening :: ByteString -> [ByteString] -> IO Config
yamlListening listener rest = decodeThrow . BC.unlines $
  ["version: 1", "listen: [" <> listener <> "]"] <> rest

through :: Reply -> (Port -> Backend -> IO a) -> IO a
through reply action = withBackend reply $ \backend -> do
  config <- proxyConfig backend []
  withProxy config (`action` backend)

withProxy :: Config -> (Port -> IO a) -> IO a
withProxy = withProxyTimeouts defaultTimeoutConfig

withProxyTimeouts :: TimeoutConfig -> Config -> (Port -> IO a) -> IO a
withProxyTimeouts timeouts config action =
  withProxyState timeouts config $ \state -> case configListen config of
    [listener] -> withApplicationSettings
      (listenerSettings state listener)
      (pure (listenerApp state listener))
      action
    _ -> fail "expected a configuration with one listener"

withProxyState :: TimeoutConfig -> Config -> (ProxyState -> IO a) -> IO a
withProxyState timeouts config =
  bracket (initProxyState timeouts config)
          (mapM_ stopHealthChecker . psHealthCheckers)

withListener :: (Port -> IO Config) -> (Port -> IO a) -> IO a
withListener configFor action = do
  port  <- bracket openFreePort (close . snd) (pure . fst)
  state <- configFor port >>= initProxyState defaultTimeoutConfig
  withAsync (startProxy state) $ \_ -> awaitListener port >> action port

awaitListener :: Port -> IO ()
awaitListener port =
  eventually "the listener to accept connections" reachable id
  where
    reachable = do
      attempt <- try (connected port (const (pure ())))
      pure (either (const False :: IOException -> Bool) (const True) attempt)

eventually :: String -> IO a -> (a -> Bool) -> IO ()
eventually description probe accepted = go attempts
  where
    attempts = ceiling (patienceSeconds / pollSeconds) :: Int
    go left
      | left <= 0 = expectationFailure ("gave up waiting for " <> description)
      | otherwise = do
          value <- probe
          if accepted value then pure () else pause pollSeconds >> go (left - 1)

capturingStderr :: IO a -> IO (String, a)
capturingStderr action = do
  directory <- getTemporaryDirectory
  bracket (openTempFile directory "aenebris.log") (removeFile . fst) $
    \(path, capture) -> do
      result <- bracket (hDuplicate stderr) restore $ \_ ->
        hDuplicateTo capture stderr >> action
      hClose capture
      text <- BC.readFile path
      pure (BC.unpack text, result)
  where
    restore saved = do
      hFlush stderr
      hDuplicateTo saved stderr
      hClose saved

loggedAbout :: Backend -> IO a -> IO [String]
loggedAbout backend action = do
  (logged, _) <- capturingStderr action
  pure (filter (T.unpack (backendAddress backend) `isInfixOf`) (lines logged))

withTemporaryDirectory :: (FilePath -> IO a) -> IO a
withTemporaryDirectory = bracket create removeDirectoryRecursive
  where
    create = do
      parent <- getTemporaryDirectory
      (path, handle) <- openTempFile parent "aenebris"
      hClose handle
      removeFile path
      path <$ createDirectory path
