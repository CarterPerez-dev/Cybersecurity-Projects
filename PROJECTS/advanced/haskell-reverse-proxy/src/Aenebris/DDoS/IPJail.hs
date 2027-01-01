{-
©AngelaMos | 2026
IPJail.hs

Refuses an address for a while once the honeypot or the geo rules have jailed it

An address is in here because it asked for a honeypot trap, or because it came from a
flagged network that had reached the geo threshold. So ordinary visitors can be jailed
too. The jail maps each address to the end of its sentence and the reason for it.
isJailed compares that end with the clock on every request, so a sentence is over on
time. The sweeper behind startJailSweeper only keeps the map from growing.

Key exports:
  jail, isJailed - send an address there, and ask about one
  ipJailMiddleware - answers with a 403 and logs the reason
  IPJail, newIPJail - the jail, empty at first

Connects to:
  Honeypot.hs, Geo.hs - send addresses to jail, unless their action is log
  RateLimit.hs - clientIPKey, the address of a request
  Proxy.hs - creates the jail if ddos.jail_cooldown_seconds is set
-}
{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

module Aenebris.DDoS.IPJail
  ( IPJail
  , JailedEntry(..)
  , IPJailConfig(..)
  , defaultIPJailConfig
  , newIPJail
  , jail
  , isJailed
  , purgeExpired
  , startJailSweeper
  , ipJailMiddleware
  , defaultJailCooldown
  , defaultSweepIntervalMicros
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async)
import Control.Concurrent.STM
  ( STM
  , TVar
  , atomically
  , modifyTVar'
  , newTVarIO
  , readTVar
  )
import Control.Monad (forever)
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Time.Clock.POSIX (POSIXTime, getPOSIXTime)
import Network.HTTP.Types (status403)
import Network.Wai (Middleware, responseLBS)
import System.IO (hPutStrLn, stderr)

import Aenebris.RateLimit (clientIPKey)

defaultJailCooldown :: POSIXTime
defaultJailCooldown = 300

defaultSweepIntervalMicros :: Int
defaultSweepIntervalMicros = 30_000_000

data JailedEntry = JailedEntry
  { jeExpiresAt :: !POSIXTime
  , jeReason :: !ByteString
  } deriving (Show, Eq)

data IPJailConfig = IPJailConfig
  { ijcDefaultCooldown :: !POSIXTime
  , ijcSweepIntervalMicros :: !Int
  } deriving (Show, Eq)

defaultIPJailConfig :: IPJailConfig
defaultIPJailConfig = IPJailConfig
  { ijcDefaultCooldown = defaultJailCooldown
  , ijcSweepIntervalMicros = defaultSweepIntervalMicros
  }

newtype IPJail = IPJail (TVar (Map ByteString JailedEntry))

newIPJail :: IO IPJail
newIPJail = IPJail <$> newTVarIO Map.empty

jail :: IPJail -> ByteString -> POSIXTime -> ByteString -> POSIXTime -> STM ()
jail (IPJail tv) ip cooldown reason now =
  modifyTVar' tv (Map.insert ip entry)
  where
    entry = JailedEntry { jeExpiresAt = now + cooldown, jeReason = reason }

isJailed :: IPJail -> ByteString -> POSIXTime -> STM (Maybe JailedEntry)
isJailed (IPJail tv) ip now = do
  m <- readTVar tv
  case Map.lookup ip m of
    Just e | jeExpiresAt e > now -> pure (Just e)
    _ -> pure Nothing

purgeExpired :: IPJail -> POSIXTime -> STM Int
purgeExpired (IPJail tv) now = do
  m <- readTVar tv
  let (stale, fresh) = Map.partition (\e -> jeExpiresAt e <= now) m
  modifyTVar' tv (const fresh)
  pure (Map.size stale)

startJailSweeper :: IPJailConfig -> IPJail -> IO (Async ())
startJailSweeper cfg j = async $ forever $ do
  threadDelay (ijcSweepIntervalMicros cfg)
  now <- getPOSIXTime
  _ <- atomically (purgeExpired j now)
  pure ()

ipJailMiddleware :: IPJail -> Middleware
ipJailMiddleware j app req respond = do
  now <- getPOSIXTime
  let ip = clientIPKey req
  jailed <- atomically (isJailed j ip now)
  case jailed of
    Just entry -> do
      hPutStrLn stderr $ "[JAIL] ip=" ++ BC.unpack ip
        ++ " refused: jailed for " ++ BC.unpack (jeReason entry)
      respond $ responseLBS status403
        [ ("Content-Type", "text/plain; charset=utf-8")
        , ("Cache-Control", "no-store")
        ]
        "403 Forbidden: source address is temporarily restricted"
    Nothing -> app req respond
