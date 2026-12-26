{-
©AngelaMos | 2026
Host.hs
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
