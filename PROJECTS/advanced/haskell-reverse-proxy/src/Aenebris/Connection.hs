{-
©AngelaMos | 2026
Connection.hs

Time limits of the proxy, and how it recognizes upgrades and streams

The limits are in seconds and apply to pauses, such as the wait for the next piece of a
body, so a transfer as a whole may take as long as it likes. A connection may be idle
for longer than a backend may take to answer, because Warp ends a quiet HTTP/2
connection even while a request on it is waiting for its backend.

Key exports:
  TimeoutConfig, defaultTimeoutConfig - the limits, and how often rate limits are swept
  isWebSocketUpgrade - whether a request asks for a WebSocket
  isStreamingResponse - true for event streams and bodies of unknown length

Connects to:
  Upstream.hs - applies the limits to backends, streams and tunnels
  Proxy.hs - gives Warp its idle limit, and turns HTTP/2 off if that is too short
-}
{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

module Aenebris.Connection
  ( TimeoutConfig(..)
  , defaultTimeoutConfig
  , isWebSocketUpgrade
  , isStreamingResponse
  , microsPerSecond
  , httpOkStatusCode
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.CaseInsensitive as CI
import Data.Maybe (isJust)
import Network.HTTP.Types (HeaderName, Status, statusCode)

microsPerSecond :: Int
microsPerSecond = 1_000_000

httpOkStatusCode :: Int
httpOkStatusCode = 200

data TimeoutConfig = TimeoutConfig
  { tcConnectionIdle      :: !Int
  , tcHttpIdle            :: !Int
  , tcWebSocketTunnel     :: !Int
  , tcStreamingResponse   :: !Int
  , tcUpstreamReadSeconds :: !Int
  , tcRateLimitSweep      :: !Int
  }

defaultTimeoutConfig :: TimeoutConfig
defaultTimeoutConfig = TimeoutConfig
  { tcConnectionIdle      = 35
  , tcHttpIdle            = 60
  , tcWebSocketTunnel     = 3600
  , tcStreamingResponse   = 3600
  , tcUpstreamReadSeconds = 30
  , tcRateLimitSweep      = 30
  }

isWebSocketUpgrade :: [(HeaderName, ByteString)] -> Bool
isWebSocketUpgrade headers =
  hasUpgradeWebsocket && hasConnectionUpgrade
  where
    hasUpgradeWebsocket = case lookup "Upgrade" headers of
      Just val -> CI.mk val == CI.mk ("websocket" :: ByteString)
      Nothing -> False

    hasConnectionUpgrade = case lookup "Connection" headers of
      Just val -> "upgrade" `BS.isInfixOf` CI.foldedCase (CI.mk val)
      Nothing -> False

isStreamingResponse :: Status -> [(HeaderName, ByteString)] -> Bool
isStreamingResponse status headers =
  isSSE || isChunkedWithoutLength || isUnknownLength
  where
    isSSE = case lookup "Content-Type" headers of
      Just ct -> "text/event-stream" `BS.isInfixOf` ct
      Nothing -> False

    isChunkedWithoutLength =
      hasTransferEncodingChunked && not hasContentLength

    hasTransferEncodingChunked = case lookup "Transfer-Encoding" headers of
      Just te -> "chunked" `BS.isInfixOf` CI.foldedCase (CI.mk te)
      Nothing -> False

    hasContentLength = isJust (lookup "Content-Length" headers)

    isUnknownLength =
      statusCode status == httpOkStatusCode
        && not hasContentLength
        && not hasTransferEncodingChunked
