{-
©AngelaMos | 2026
HealthCheck.hs

Probes servers in the background and takes failing ones out of the rotation

One loop per upstream asks all of its servers at once and then sleeps for the interval.
Only a 200 in time counts as good. performHealthCheck reports a server that is down as a
result, because an exception would end the loop and with it every later check.

Key exports:
  startHealthChecker, stopHealthChecker - start the loop and end it
  performHealthCheck - one probe, with the reason if it failed
  HealthCheckConfig - path, interval, timeout, and how many results change a state

Connects to:
  Upstream.hs - builds the probe, and tells network failures from other errors
  Backend.hs - recordFailure and recordSuccess
  Proxy.hs - starts one checker for each upstream that has a health_check
-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module Aenebris.HealthCheck
  ( HealthCheckConfig(..)
  , defaultHealthCheckConfig
  , startHealthChecker
  , stopHealthChecker
  , performHealthCheck
  ) where

import Aenebris.Backend
import Aenebris.Connection (httpOkStatusCode, microsPerSecond)
import Aenebris.Upstream (upstreamFailure, upstreamRequest)
import Control.Concurrent (threadDelay)
import Control.Concurrent.Async
import Control.Concurrent.STM
import Control.Exception (tryJust)
import Control.Monad (forever, when, zipWithM_)
import qualified Data.ByteString as BS
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Time.Clock (getCurrentTime)
import Network.HTTP.Client
import Network.HTTP.Types.Status (statusCode)
import System.IO (hPutStrLn, stderr)
import System.Timeout (timeout)

defaultHealthCheckIntervalSeconds :: Int
defaultHealthCheckIntervalSeconds = 10

defaultHealthCheckTimeoutSeconds :: Int
defaultHealthCheckTimeoutSeconds = 2

defaultHealthCheckMaxFailures :: Int
defaultHealthCheckMaxFailures = 3

defaultHealthCheckRecoveryAttempts :: Int
defaultHealthCheckRecoveryAttempts = 2

defaultHealthCheckEndpoint :: Text
defaultHealthCheckEndpoint = "/health"

data HealthCheckConfig = HealthCheckConfig
  { hcInterval         :: !Int
  , hcTimeout          :: !Int
  , hcEndpoint         :: !Text
  , hcMaxFailures      :: !Int
  , hcRecoveryAttempts :: !Int
  }

defaultHealthCheckConfig :: HealthCheckConfig
defaultHealthCheckConfig = HealthCheckConfig
  { hcInterval         = defaultHealthCheckIntervalSeconds
  , hcTimeout          = defaultHealthCheckTimeoutSeconds
  , hcEndpoint         = defaultHealthCheckEndpoint
  , hcMaxFailures      = defaultHealthCheckMaxFailures
  , hcRecoveryAttempts = defaultHealthCheckRecoveryAttempts
  }

startHealthChecker
  :: Manager -> HealthCheckConfig -> [RuntimeBackend] -> IO (Async ())
startHealthChecker manager config backends =
  async (healthCheckLoop manager config backends)

stopHealthChecker :: Async () -> IO ()
stopHealthChecker = cancel

healthCheckLoop :: Manager -> HealthCheckConfig -> [RuntimeBackend] -> IO ()
healthCheckLoop manager config backends = forever $ do
  outcomes <- mapConcurrently (performHealthCheck manager config) backends
  zipWithM_ (recordOutcome config) backends outcomes
  threadDelay (hcInterval config * microsPerSecond)

performHealthCheck
  :: Manager -> HealthCheckConfig -> RuntimeBackend -> IO (Either String ())
performHealthCheck manager config backend = do
  outcome <- tryJust upstreamFailure $
    timeout (hcTimeout config * microsPerSecond) $ do
      probe <- upstreamRequest (rbHost backend)
                               (TE.encodeUtf8 (hcEndpoint config)) BS.empty
      statusCode . responseStatus <$> httpNoBody probe manager
  now <- getCurrentTime
  atomically $ writeTVar (rbLastHealthCheck backend) (Just now)
  pure $ case outcome of
    Left failure -> Left (show failure)
    Right Nothing -> Left ("no answer within " ++ show (hcTimeout config) ++ " s")
    Right (Just code)
      | code == httpOkStatusCode -> Right ()
      | otherwise -> Left ("status " ++ show code)

recordOutcome
  :: HealthCheckConfig -> RuntimeBackend -> Either String () -> IO ()
recordOutcome config backend outcome = do
  (before, after) <- atomically $ (,)
    <$> isHealthy backend <* record
    <*> isHealthy backend
  when (before /= after) $ hPutStrLn stderr $
    "[HEALTH] " ++ T.unpack (rbHost backend)
      ++ either (" left the rotation: " ++) (const " is back in rotation") outcome
  where
    record = either
      (const (recordFailure backend (hcMaxFailures config)))
      (const (recordSuccess backend (hcRecoveryAttempts config)))
      outcome
