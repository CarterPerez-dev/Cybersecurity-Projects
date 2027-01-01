{-
©AngelaMos | 2026
Host.hs

Takes the port off the value of a Host header

Only digits behind a colon are a port, so [::1] and app.test:http stay as they are.

Connects to:
  Proxy.hs - looks for a route by host alone if none names the port
  Redirect.hs - puts another port behind the host
-}
{-# LANGUAGE OverloadedStrings #-}

module Aenebris.Net.Host
  ( withoutPort
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC
import Data.Char (isDigit)

withoutPort :: ByteString -> ByteString
withoutPort host = case BC.spanEnd isDigit host of
  (name, _port) | ":" `BC.isSuffixOf` name -> BC.init name
  _                                        -> host
