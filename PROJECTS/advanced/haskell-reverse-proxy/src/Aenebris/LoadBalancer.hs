{-
©AngelaMos | 2026
LoadBalancer.hs

Picks the backend for a request in one of three ways

None of them picks a server that is not healthy. Round robin takes turns. Weighted round
robin spreads the turns of a heavy server out, the way nginx does: every pick adds each
weight to a running score, and the winner pays the sum. Least connections begins its
search one server further each time, so that servers with equal load take turns too.

Key exports:
  LoadBalancer, createLoadBalancer - the backends, the strategy and whose turn it is
  selectBackend - the backend to use, or Nothing when none is healthy

Connects to:
  Backend.hs - health, weight and open connections of each server
  Config.hs - LoadBalancerStrategy
  Proxy.hs - asks for a backend once per request
-}
{-# LANGUAGE RecordWildCards #-}

module Aenebris.LoadBalancer
  ( LoadBalancerStrategy(..)
  , LoadBalancer(..)
  , createLoadBalancer
  , selectBackend
  ) where

import Aenebris.Backend
import Aenebris.Config (LoadBalancerStrategy(..))
import Control.Concurrent.STM
import Control.Monad (filterM, forM_)
import Data.IORef
import Data.List (maximumBy, minimumBy)
import Data.Ord (comparing)
import qualified Data.Vector as V
import Data.Vector (Vector, (!))

initialRoundRobinIndex :: Int
initialRoundRobinIndex = 0

data LoadBalancer = LoadBalancer
  { lbBackends  :: !(Vector RuntimeBackend)
  , lbStrategy  :: !LoadBalancerStrategy
  , lbRRCounter :: !(IORef Int)
  }

createLoadBalancer
  :: LoadBalancerStrategy -> [RuntimeBackend] -> IO LoadBalancer
createLoadBalancer strategy backends = do
  counter <- newIORef initialRoundRobinIndex
  pure LoadBalancer
    { lbBackends  = V.fromList backends
    , lbStrategy  = strategy
    , lbRRCounter = counter
    }

selectBackend :: LoadBalancer -> IO (Maybe RuntimeBackend)
selectBackend lb = case lbStrategy lb of
  RoundRobin         -> selectRoundRobin lb
  LeastConnections   -> selectLeastConnections lb
  WeightedRoundRobin -> selectWeightedRR lb

nextTurn :: LoadBalancer -> IO Int
nextTurn LoadBalancer{..} = atomicModifyIORef' lbRRCounter $ \i ->
  ((i + 1) `mod` max 1 (V.length lbBackends), i)

selectRoundRobin :: LoadBalancer -> IO (Maybe RuntimeBackend)
selectRoundRobin lb = do
  idx <- nextTurn lb
  findHealthyBackend (lbBackends lb) idx (V.length (lbBackends lb))

findHealthyBackend
  :: Vector RuntimeBackend -> Int -> Int -> IO (Maybe RuntimeBackend)
findHealthyBackend backends startIdx totalBackends = go startIdx totalBackends
  where
    len = V.length backends
    go currentIdx remaining
      | remaining <= 0 = pure Nothing
      | otherwise = do
          let backend = backends ! currentIdx
          healthy <- atomically (isHealthy backend)
          if healthy
            then pure (Just backend)
            else go ((currentIdx + 1) `mod` len) (remaining - 1)

selectLeastConnections :: LoadBalancer -> IO (Maybe RuntimeBackend)
selectLeastConnections lb = do
  (before, after) <- (`splitAt` V.toList (lbBackends lb)) <$> nextTurn lb
  atomically $ do
    healthy <- filterM isHealthy (after <> before)
    case healthy of
      [] -> pure Nothing
      chosen -> do
        counts <- mapM getConnectionCount chosen
        let (_, minBackend) = minimumBy (comparing fst) (zip counts chosen)
        pure (Just minBackend)

selectWeightedRR :: LoadBalancer -> IO (Maybe RuntimeBackend)
selectWeightedRR LoadBalancer{..} = atomically $ do
  let backends = V.toList lbBackends
  healthy <- filterM isHealthy backends
  case healthy of
    [] -> pure Nothing
    chosen -> do
      forM_ chosen $ \rb ->
        modifyTVar' (rbCurrentWeight rb) (+ rbWeight rb)
      tagged <- mapM
        (\rb -> (\w -> (w, rb)) <$> readTVar (rbCurrentWeight rb))
        chosen
      let (_, picked) = maximumBy (comparing fst) tagged
          totalWeight = sum (map rbWeight chosen)
      modifyTVar' (rbCurrentWeight picked) (subtract totalWeight)
      pure (Just picked)
