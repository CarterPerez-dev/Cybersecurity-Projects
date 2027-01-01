{-
©AngelaMos | 2026
Tunnel.hs

Copies bytes between a client and a backend after a WebSocket upgrade

relayBothWays runs a thread for each direction and a third that watches the clock, and
ends all of them as soon as one is done. That is when one side closes, or when nothing
has moved in either direction for the given time. The watcher sleeps until the limit
could be reached at the earliest, so messages do not wake it up.

Key exports:
  relayBothWays - runs the tunnel and says how it ended
  Peer - how to receive from one side and send to it
  TunnelEnd - ClosedByPeer or IdleForTooLong

Connects to:
  Upstream.hs - opens the tunnel, and logs one that was idle for too long
  Connection.hs - microsPerSecond
-}

module Aenebris.Tunnel
  ( Peer(..)
  , TunnelEnd(..)
  , relayBothWays
  ) where

import Aenebris.Connection (microsPerSecond)
import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (race, race_)
import Control.Monad (unless, when)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import GHC.Clock (getMonotonicTime)

data Peer = Peer
  { peerReceive :: !(IO ByteString)
  , peerSend    :: !(ByteString -> IO ())
  }

data TunnelEnd
  = ClosedByPeer
  | IdleForTooLong
  deriving (Eq, Show)

relayBothWays :: Int -> Peer -> Peer -> IO TunnelEnd
relayBothWays idleSeconds client backend = do
  lastMove <- getMonotonicTime >>= newIORef
  either (const IdleForTooLong) (const ClosedByPeer) <$> race
    (waitUntilIdle (fromIntegral idleSeconds) lastMove)
    (race_ (relay lastMove client backend) (relay lastMove backend client))

relay :: IORef Double -> Peer -> Peer -> IO ()
relay lastMove from to = do
  chunk <- peerReceive from
  unless (BS.null chunk) $ do
    peerSend to chunk
    getMonotonicTime >>= writeIORef lastMove
    relay lastMove from to

waitUntilIdle :: Double -> IORef Double -> IO ()
waitUntilIdle limit lastMove = do
  idle <- subtract <$> readIORef lastMove <*> getMonotonicTime
  when (idle < limit) $ do
    threadDelay (ceiling ((limit - idle) * fromIntegral microsPerSecond))
    waitUntilIdle limit lastMove
