{-
©AngelaMos | 2026
EarlyData.hs

Refuses requests in TLS 1.3 early data that must not run twice

Whoever records early data can send it again. So a request that carries Early-Data: 1
passes only if it is a GET or a HEAD, and any other gets a 425 (RFC 8470). The proxy's
own TLS listeners accept no early data. The header comes from a TLS terminator that
stands in front of it.

Key exports:
  earlyDataGuard - the middleware
  isIdempotent - true for GET and HEAD only

Connects to:
  Proxy.hs - installs it unless ddos.early_data_reject is false
-}
{-# LANGUAGE OverloadedStrings #-}

module Aenebris.DDoS.EarlyData
  ( earlyDataGuard
  , isIdempotent
  , isEarlyData
  , status425
  ) where

import Data.ByteString (ByteString)
import Network.HTTP.Types (Status, mkStatus, methodGet, methodHead)
import Network.Wai
  ( Middleware
  , Request
  , requestHeaders
  , requestMethod
  , responseLBS
  )

status425 :: Status
status425 = mkStatus 425 "Too Early"

isIdempotent :: Request -> Bool
isIdempotent req = requestMethod req == methodGet || requestMethod req == methodHead

isEarlyData :: Request -> Bool
isEarlyData req = lookup "Early-Data" (requestHeaders req) == Just earlyDataHeaderValue

earlyDataHeaderValue :: ByteString
earlyDataHeaderValue = "1"

earlyDataGuard :: Middleware
earlyDataGuard app req respond
  | isEarlyData req && not (isIdempotent req) =
      respond $ responseLBS status425
        [ ("Content-Type", "text/plain; charset=utf-8")
        , ("Cache-Control", "no-store")
        ]
        "425 Too Early: non-idempotent method in 0-RTT data (RFC 8470)"
  | otherwise = app req respond
