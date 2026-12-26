{-
©AngelaMos | 2026
Security.hs
-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TupleSections #-}

module Aenebris.Middleware.Security
  ( addSecurityHeaders
  , withSecurityHeaders
  , SecurityConfig(..)
  , securityConfigFor
  , defaultSecurityConfig
  , strictSecurityConfig
  , testingSecurityConfig
  , announcedServer
  ) where

import Aenebris.Config (SecurityPreset(..))
import Control.Monad (guard)
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC
import qualified Data.CaseInsensitive as CI
import Data.Maybe (catMaybes, fromMaybe, isJust, isNothing)
import Network.HTTP.Types (ResponseHeaders, hServer)
import Network.Wai (Middleware, Response, isSecure, mapResponseHeaders)

productName :: ByteString
productName = "Aenebris"

frameAncestors :: ByteString
frameAncestors = "frame-ancestors"

data SecurityConfig = SecurityConfig
  { scHSTS                :: !(Maybe ByteString)
  , scCSP                 :: !(Maybe ByteString)
  , scFrameOptions        :: !(Maybe ByteString)
  , scContentTypeOptions  :: !Bool
  , scReferrerPolicy      :: !(Maybe ByteString)
  , scPermissionsPolicy   :: !(Maybe ByteString)
  , scXSSProtection       :: !(Maybe ByteString)
  , scExpectCT            :: !(Maybe ByteString)
  , scServerHeader        :: !(Maybe ByteString)
  , scRemovePoweredBy     :: !Bool
  } deriving (Show, Eq)

testingSecurityConfig :: SecurityConfig
testingSecurityConfig = SecurityConfig
  { scHSTS                = Just "max-age=300"
  , scCSP                 = Just "default-src 'self' 'unsafe-inline' 'unsafe-eval'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'"
  , scFrameOptions        = Just "SAMEORIGIN"
  , scContentTypeOptions  = True
  , scReferrerPolicy      = Just "strict-origin-when-cross-origin"
  , scPermissionsPolicy   = Just "geolocation=(), microphone=(), camera=()"
  , scXSSProtection       = Just "1; mode=block"
  , scExpectCT            = Nothing
  , scServerHeader        = Just "Aenebris/0.1.0"
  , scRemovePoweredBy     = True
  }

defaultSecurityConfig :: SecurityConfig
defaultSecurityConfig = SecurityConfig
  { scHSTS                = Just "max-age=2592000; includeSubDomains"
  , scCSP                 = Just "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
  , scFrameOptions        = Just "DENY"
  , scContentTypeOptions  = True
  , scReferrerPolicy      = Just "strict-origin-when-cross-origin"
  , scPermissionsPolicy   = Just "geolocation=(), microphone=(), camera=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()"
  , scXSSProtection       = Just "1; mode=block"
  , scExpectCT            = Just "max-age=86400, enforce"
  , scServerHeader        = Just productName
  , scRemovePoweredBy     = True
  }

strictSecurityConfig :: SecurityConfig
strictSecurityConfig = SecurityConfig
  { scHSTS                = Just "max-age=63072000; includeSubDomains; preload"
  , scCSP                 = Just "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; upgrade-insecure-requests"
  , scFrameOptions        = Just "DENY"
  , scContentTypeOptions  = True
  , scReferrerPolicy      = Just "no-referrer"
  , scPermissionsPolicy   = Just "geolocation=(), microphone=(), camera=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=(), bluetooth=(), display-capture=(), document-domain=()"
  , scXSSProtection       = Just "1; mode=block"
  , scExpectCT            = Just "max-age=86400, enforce"
  , scServerHeader        = Nothing
  , scRemovePoweredBy     = True
  }

securityConfigFor :: SecurityPreset -> Maybe SecurityConfig
securityConfigFor preset = case preset of
  SecurityOff     -> Nothing
  SecurityTesting -> Just testingSecurityConfig
  SecurityDefault -> Just defaultSecurityConfig
  SecurityStrict  -> Just strictSecurityConfig

-- Warp puts its own name and version into a response without a Server header,
-- unless it is given another name. An empty one stands for no header at all.
announcedServer :: SecurityPreset -> ByteString
announcedServer =
  maybe productName (fromMaybe "" . scServerHeader) . securityConfigFor

addSecurityHeaders :: SecurityConfig -> Middleware
addSecurityHeaders config app req respond =
  app req (respond . withSecurityHeaders config (isSecure req))

withSecurityHeaders :: SecurityConfig -> Bool -> Response -> Response
withSecurityHeaders config overTLS =
  mapResponseHeaders (addHeaders config overTLS)

-- A browser applies every policy it receives, so one that the backend has set
-- must not get a second one beside it. X-Frame-Options and the frame-ancestors
-- directive are the same policy in two places.
addHeaders :: SecurityConfig -> Bool -> ResponseHeaders -> ResponseHeaders
addHeaders config overTLS headers =
  filter (not . isHidden) headers <> filter isMissing policies <> server
  where
    isHidden (name, _) =
      name == hServer || (scRemovePoweredBy config && name == "X-Powered-By")
    isMissing (name, _) = isNothing (lookup name headers)
    server = foldMap (\name -> [(hServer, name)]) (scServerHeader config)

    policies = catMaybes
      [ ("Strict-Transport-Security", ) <$> (guard overTLS *> scHSTS config)
      , ("Content-Security-Policy", ) . withoutFraming <$> scCSP config
      , ("X-Frame-Options", ) <$> (guard (not hasFraming) *> scFrameOptions config)
      , ("X-Content-Type-Options", "nosniff") <$ guard (scContentTypeOptions config)
      , ("Referrer-Policy", ) <$> scReferrerPolicy config
      , ("Permissions-Policy", ) <$> scPermissionsPolicy config
      , ("X-XSS-Protection", ) <$> scXSSProtection config
      , ("Expect-CT", ) <$> (guard overTLS *> scExpectCT config)
      ]

    hasFraming = isJust (lookup "X-Frame-Options" headers)
      || or [ frameAncestors `BC.isInfixOf` CI.foldCase value
            | (name, value) <- headers, name == "Content-Security-Policy" ]
    withoutFraming
      | hasFraming = BC.intercalate ";" . filter (not . isFraming) . BC.split ';'
      | otherwise  = id
    isFraming = BC.isPrefixOf frameAncestors . BC.dropSpace
