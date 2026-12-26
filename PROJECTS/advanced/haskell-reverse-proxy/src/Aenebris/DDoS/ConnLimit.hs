{-
©AngelaMos | 2026
ConnLimit.hs
-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module Aenebris.DDoS.ConnLimit
  ( ConnLimiter
  , ConnLimitConfig(..)
  , Slot
  , defaultConnLimitConfig
  , newConnLimiter
  , tryAcquire
  , release
  , currentCount
  , connLimitOnOpen
  , connLimitOnClose
  , defaultPerIPLimit
  , ipBytesFromSockAddr
  ) where

import Control.Concurrent.STM
  ( STM
  , TVar
  , atomically
  , modifyTVar'
  , newTVarIO
  , readTVar
  , writeTVar
  )
import Control.Monad (when)
import Aenebris.Net.IP (sockAddrToIPBytes)
import Data.ByteString (ByteString)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Set (Set)
import qualified Data.Set as Set
import Network.Socket (SockAddr)

defaultPerIPLimit :: Int
defaultPerIPLimit = 16

data ConnLimitConfig = ConnLimitConfig
  { clcPerIPLimit :: !Int
  } deriving (Show, Eq)

defaultConnLimitConfig :: ConnLimitConfig
defaultConnLimitConfig = ConnLimitConfig { clcPerIPLimit = defaultPerIPLimit }

-- The port of the listener and the address of the client. A client can use
-- one source port for two listeners, so its address alone may stand for two
-- connections.
type Slot = (Int, SockAddr)

-- Warp runs the close hook for refused connections as well. Only a slot that
-- is in here was let in and may be given back.
data ConnLimiter = ConnLimiter
  { clHeld   :: TVar (Map ByteString (Set Slot))
  , clConfig :: !ConnLimitConfig
  }

newConnLimiter :: ConnLimitConfig -> IO ConnLimiter
newConnLimiter cfg = do
  held <- newTVarIO Map.empty
  pure ConnLimiter { clHeld = held, clConfig = cfg }

tryAcquire :: ConnLimiter -> Slot -> STM Bool
tryAcquire ConnLimiter{..} slot = do
  held <- readTVar clHeld
  let ip     = slotIP slot
      others = Map.findWithDefault Set.empty ip held
      isFree = Set.size others < clcPerIPLimit clConfig
  when isFree $
    writeTVar clHeld (Map.insert ip (Set.insert slot others) held)
  pure isFree

release :: ConnLimiter -> Slot -> STM ()
release ConnLimiter{..} slot =
  modifyTVar' clHeld (Map.update without (slotIP slot))
  where
    without slots =
      let left = Set.delete slot slots
      in if Set.null left then Nothing else Just left

currentCount :: ConnLimiter -> ByteString -> STM Int
currentCount ConnLimiter{..} ip =
  maybe 0 Set.size . Map.lookup ip <$> readTVar clHeld

connLimitOnOpen :: ConnLimiter -> Int -> SockAddr -> IO Bool
connLimitOnOpen limiter port client =
  atomically (tryAcquire limiter (port, client))

connLimitOnClose :: ConnLimiter -> Int -> SockAddr -> IO ()
connLimitOnClose limiter port client =
  atomically (release limiter (port, client))

slotIP :: Slot -> ByteString
slotIP = sockAddrToIPBytes . snd

ipBytesFromSockAddr :: SockAddr -> ByteString
ipBytesFromSockAddr = sockAddrToIPBytes
