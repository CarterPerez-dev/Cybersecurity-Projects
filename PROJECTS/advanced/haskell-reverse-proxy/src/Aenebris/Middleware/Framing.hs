{-
©AngelaMos | 2026
Framing.hs

Refuses requests that another HTTP/1.1 server could read in a different way

A method, target, header or length with two readings could hide a second request behind
the first (request smuggling), so it is refused, usually with a 400. On HTTP/1.1 the
connection ends too, because what follows may be that second request. Warp refuses some
of these before any middleware runs. On HTTP/1.1 it sends a 400, or a 501 if another
transfer coding stands before chunked. reportingRefusals keeps that status and adds our
text and log line, except for a request line that Warp cannot parse, such as one with a
space in the target. Then Warp sends its own 400 or just hangs up, and nothing is
logged. On HTTP/2, Warp only resets the stream, and our log line is missing there too.

Key exports:
  framingGuard - the middleware, the first check of every listener
  framingError - why a request is refused, or Nothing
  reportingRefusals - our text and log line if Warp refuses an HTTP/1.1 header or length

Connects to:
  IP.hs - the address for the log line
  Proxy.hs - sets up both for every listener
-}
{-# LANGUAGE OverloadedStrings #-}

module Aenebris.Middleware.Framing
  ( framingGuard
  , framingError
  , reportingRefusals
  ) where

import Aenebris.Net.IP (sockAddrToIPBytes)
import Control.Exception
  ( AsyncException(ThreadKilled)
  , SomeException
  , fromException
  , throwIO
  )
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC
import qualified Data.ByteString.Lazy as LBS
import qualified Data.CaseInsensitive as CI
import Data.Char (isAlphaNum, isAscii, isDigit)
import Data.Int (Int64)
import Data.Word (Word64)
import Network.HTTP.Types
  ( Status(..)
  , hConnection
  , hContentLength
  , http20
  , status400
  )
import Network.HTTP.Types.Header (hTransferEncoding)
import Network.Socket (SockAddr)
import Network.Wai
  ( Middleware
  , Request
  , RequestBodyLength(..)
  , Response
  , httpVersion
  , rawPathInfo
  , rawQueryString
  , remoteHost
  , requestBodyLength
  , requestHeaderHost
  , requestHeaders
  , requestMethod
  , responseLBS
  , responseStatus
  )
import Network.Wai.Handler.Warp
  ( InvalidRequest(..)
  , Settings
  , defaultOnException
  , defaultOnExceptionResponse
  , setOnConnectionException
  , setOnException
  , setOnExceptionResponse
  )
import System.IO (hPutStrLn, stderr)

tokenPunctuation :: ByteString
tokenPunctuation = "!#$%&'*+-.^_`|~"

lineBreaking :: ByteString
lineBreaking = "\NUL\r\n"

optionalWhitespace :: ByteString
optionalWhitespace = " \t"

maxBodyLength :: Word64
maxBodyLength = fromIntegral (maxBound :: Int64)

framingGuard :: Middleware
framingGuard app received respond = case framingError req of
  Nothing     -> app req respond
  Just reason -> do
    logRefusal (remoteHost req) reason
    answered <- respond (refusal status400 reason)
    if httpVersion req == http20 then pure answered else throwIO ThreadKilled
  where
    req = withoutTrailingSpace received

reportingRefusals :: (Response -> Response) -> Settings -> Settings
reportingRefusals complete =
  setOnExceptionResponse (complete . answerTo)
    . setOnException (\req -> observe req (remoteHost <$> req))
    . setOnConnectionException (observe Nothing . Just)
  where
    answerTo err =
      let fallback = defaultOnExceptionResponse err
      in maybe fallback (refusal (responseStatus fallback)) (unreadable err)

    observe req client err = case (client, unreadable err) of
      (Just address, Just reason) -> logRefusal address reason
      _                           -> defaultOnException req err

unreadable :: SomeException -> Maybe ByteString
unreadable err = fromException err >>= reasonFor
  where
    reasonFor invalid = case invalid of
      UnsupportedTransferEncoding -> Just "unsupported transfer-encoding"
      AmbiguousBodyLength         -> Just "ambiguous body length"
      BadChunkedBody              -> Just "invalid chunked body"
      BadFieldName _              -> Just "invalid header name"
      BadHeaderLine               -> Just "invalid header value"
      BadHost                     -> Just "missing or repeated host"
      OverLargeHeader             -> Just "header too large"
      RequestHeaderFieldsTooLarge -> Just "header too large"
      _                           -> Nothing

refusal :: Status -> ByteString -> Response
refusal code reason = responseLBS code
  [ ("Content-Type", "text/plain; charset=utf-8")
  , ("Cache-Control", "no-store")
  , (hConnection, "close")
  ]
  (LBS.fromStrict (BC.unwords [number, statusMessage code] <> ": " <> reason))
  where
    number = BC.pack (show (statusCode code))

logRefusal :: SockAddr -> ByteString -> IO ()
logRefusal client reason = hPutStrLn stderr $
  "[REQUEST] ip=" ++ BC.unpack (sockAddrToIPBytes client)
    ++ " refused: " ++ BC.unpack reason

withoutTrailingSpace :: Request -> Request
withoutTrailingSpace req = req
  { requestHeaders    = map (fmap trimmed) (requestHeaders req)
  , requestHeaderHost = trimmed <$> requestHeaderHost req
  }
  where
    trimmed = BC.dropWhileEnd (`BC.elem` optionalWhitespace)

framingError :: Request -> Maybe ByteString
framingError req
  | not (isToken (requestMethod req)) = Just "invalid method"
  | not (isAbsolutePath target)       = Just "invalid request target"
  | not (all (isToken . CI.original . fst) headers) = Just "invalid header name"
  | any (BC.any (`BC.elem` lineBreaking) . snd) headers =
      Just "invalid header value"
  | not (null codings || isReadAsChunked) = Just "unsupported transfer-encoding"
  | not (null codings || null lengths) =
      Just "both content-length and transfer-encoding"
  | not (all isBodyLength lengths)    = Just "invalid content-length"
  | otherwise                         = Nothing
  where
    headers = requestHeaders req
    target  = rawPathInfo req <> rawQueryString req
    codings = map CI.mk (valuesOf hTransferEncoding)
    lengths = valuesOf hContentLength
    valuesOf name = [value | (field, value) <- headers, field == name]

    isReadAsChunked = case requestBodyLength req of
      KnownLength _ -> False
      ChunkedBody   -> codings == ["chunked"]

    isBodyLength value = case requestBodyLength req of
      KnownLength size -> BC.all isDigit value && size <= maxBodyLength
        && (fst <$> BC.readInteger value) == Just (toInteger size)
      ChunkedBody      -> False

isToken :: ByteString -> Bool
isToken bytes = not (BC.null bytes) && BC.all isTokenChar bytes
  where
    isTokenChar c =
      (isAscii c && isAlphaNum c) || c `BC.elem` tokenPunctuation

isAbsolutePath :: ByteString -> Bool
isAbsolutePath target = "/" `BC.isPrefixOf` target && BC.all isVisible target
  where
    isVisible c = c > ' ' && c /= '\DEL'
