{-
©AngelaMos | 2026
Tunnel.hs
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
