{-
©AngelaMos | 2026
MemoryShed.hs

Refuses new requests with a 503 while the heap is too large

A poller asks the GHC runtime for the size of the live heap and sets a flag, which the
middleware checks on every request. The size is the one after the last garbage
collection. The runtime only measures it if the program runs with the RTS flag -T, which
aenebris.cabal sets. Without it, startMemoryShedPoller returns Nothing.

Key exports:
  startMemoryShedPoller - watches the heap, and logs when the flag changes
  memoryShedMiddleware - the 503, with a Retry-After
  MemoryShedConfig - the budget, the share of it that is too much, and the interval

Connects to:
  Proxy.hs - sets it up for ddos.memory_shed_bytes, and exits if it cannot measure
-}
{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

module Aenebris.DDoS.MemoryShed
  ( MemoryShed
  , MemoryShedConfig(..)
  , defaultMemoryShedConfig
  , newMemoryShed
  , startMemoryShedPoller
  , memoryShedMiddleware
  , isShedding
  , updateShedding
  , defaultPollIntervalMicros
  , defaultHighWaterFraction
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async)
import Control.Monad (forever, when)
import Control.Concurrent.STM (STM, TVar, atomically, newTVarIO, readTVar, writeTVar)
import Data.Word (Word64)
import GHC.Stats (RTSStats(..), GCDetails(..), getRTSStats, getRTSStatsEnabled)
import Network.HTTP.Types (status503)
import Network.Wai (Middleware, responseLBS)
import System.IO (hPutStrLn, stderr)

defaultPollIntervalMicros :: Int
defaultPollIntervalMicros = 1_000_000

defaultHighWaterFraction :: Double
defaultHighWaterFraction = 0.70

data MemoryShedConfig = MemoryShedConfig
  { mscHeapBudgetBytes :: !Word64
  , mscHighWaterFraction :: !Double
  , mscPollIntervalMicros :: !Int
  } deriving (Show, Eq)

defaultMemoryShedConfig :: Word64 -> MemoryShedConfig
defaultMemoryShedConfig budget = MemoryShedConfig
  { mscHeapBudgetBytes = budget
  , mscHighWaterFraction = defaultHighWaterFraction
  , mscPollIntervalMicros = defaultPollIntervalMicros
  }

newtype MemoryShed = MemoryShed { msFlag :: TVar Bool }

newMemoryShed :: IO MemoryShed
newMemoryShed = MemoryShed <$> newTVarIO False

isShedding :: MemoryShed -> STM Bool
isShedding = readTVar . msFlag

updateShedding :: MemoryShed -> Bool -> STM ()
updateShedding (MemoryShed tv) = writeTVar tv

startMemoryShedPoller
  :: MemoryShedConfig -> MemoryShed -> IO (Maybe (Async ()))
startMemoryShedPoller cfg shed = do
  enabled <- getRTSStatsEnabled
  if enabled
    then Just <$> async (forever poll)
    else pure Nothing
  where
    threshold = floor (fromIntegral (mscHeapBudgetBytes cfg) * mscHighWaterFraction cfg :: Double) :: Word64
    poll = do
      threadDelay (mscPollIntervalMicros cfg)
      live <- gcdetails_live_bytes . gc <$> getRTSStats
      let shedNow = live > threshold
      shedBefore <- atomically (isShedding shed <* updateShedding shed shedNow)
      when (shedNow /= shedBefore) $ hPutStrLn stderr $
        "[SHED] live heap is " ++ show live ++ " bytes, "
          ++ (if shedNow then "refusing requests" else "accepting requests again")

memoryShedMiddleware :: MemoryShed -> Middleware
memoryShedMiddleware shed app req respond = do
  shedding <- atomically (isShedding shed)
  if shedding
    then respond $ responseLBS status503
      [ ("Content-Type", "text/plain; charset=utf-8")
      , ("Retry-After", "1")
      ]
      "503 Service Unavailable: memory pressure, shedding load"
    else app req respond
