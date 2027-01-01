{-
©AngelaMos | 2026
Redirect.hs

Sends plain HTTP requests to the same address over HTTPS

The answer is a 301 that keeps host, path and query. The new address names the HTTPS
port, unless that is 443. A request that came over TLS is passed on.

Key exports:
  httpsRedirect - the middleware for a given HTTPS port
  standardHttpsPort - 443

Connects to:
  Host.hs - takes the old port off the Host header
  Proxy.hs - finds the port, and installs this on listeners with redirect_https
-}
{-# LANGUAGE OverloadedStrings #-}

module Aenebris.Middleware.Redirect
  ( httpsRedirect
  , standardHttpsPort
  ) where

import Aenebris.Net.Host (withoutPort)
import qualified Data.ByteString.Char8 as BS
import Network.HTTP.Types (hLocation, status301)
import Network.Wai
  ( Middleware
  , isSecure
  , rawPathInfo
  , rawQueryString
  , requestHeaderHost
  , responseLBS
  )

defaultHostFallback :: BS.ByteString
defaultHostFallback = "localhost"

httpsScheme :: BS.ByteString
httpsScheme = "https://"

standardHttpsPort :: Int
standardHttpsPort = 443

redirectBody :: BS.ByteString
redirectBody = "Redirecting to HTTPS"

httpsRedirect :: Int -> Middleware
httpsRedirect httpsPort app req respond
  | isSecure req = app req respond
  | otherwise = respond $ responseLBS
      status301
      [(hLocation, location)]
      (BS.fromStrict redirectBody)
  where
    host = maybe defaultHostFallback withoutPort (requestHeaderHost req)
    port
      | httpsPort == standardHttpsPort = ""
      | otherwise                      = ":" <> BS.pack (show httpsPort)
    location = httpsScheme <> host <> port <> rawPathInfo req <> rawQueryString req
