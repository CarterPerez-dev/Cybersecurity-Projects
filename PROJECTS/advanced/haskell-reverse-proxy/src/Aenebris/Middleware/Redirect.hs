{-
©AngelaMos | 2026
Redirect.hs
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
