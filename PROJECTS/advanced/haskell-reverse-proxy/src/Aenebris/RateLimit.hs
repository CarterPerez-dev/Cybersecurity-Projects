{-
©AngelaMos | 2026
RateLimit.hs

Token buckets that limit how often one client address may ask

A client has one bucket for each path class, which nothing refills in the background.
When a request asks, checkLimit works out how many tokens have come in since the last.
Beyond 64 classes a client has one more bucket for all the rest, so invented paths
cannot fill the memory. purgeRefilled cleans up one client per transaction, because a
single one over all of them would start over with each request and under load never end.

Key exports:
  parseRateSpec, createRateLimiter - a limiter from a text such as 100/minute
  rateLimitMiddleware, rateLimitBy - the 429, by first path segment or by your own key
  clientIPKey - the address of a request, as the logs and the jail write it

Connects to:
  IP.hs - writes the address
  Proxy.hs - one limiter for the whole file, and one for each path with a rate_limit
  IPJail.hs, Honeypot.hs, Geo.hs, Engine.hs (WAF) - use clientIPKey
-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module Aenebris.RateLimit
  ( RateLimiter
  , RateSpec(..)
  , Decision(..)
  , Key
  , parseRateSpec
  , createRateLimiter
  , checkLimit
  , bucketCount
  , purgeRefilled
  , startRateLimitSweeper
  , rateLimitMiddleware
  , rateLimitBy
  , clientIPKey
  , pathClassKey
  , defaultBurstMultiplier
  , maxClassesPerClient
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
  , readTVarIO
  , writeTVar
  )
import Control.Monad (forever, void)
import Aenebris.Connection (microsPerSecond)
import Aenebris.Net.IP (sockAddrToIPBytes)
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BS8
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Read as TR
import Data.Time.Clock.POSIX (POSIXTime, getPOSIXTime)
import Network.HTTP.Types (status429)
import Network.Wai
  ( Middleware
  , Request
  , rawPathInfo
  , remoteHost
  , responseLBS
  )
import System.IO (hPutStrLn, stderr)

secondsPerMinute :: Double
secondsPerMinute = 60

secondsPerHour :: Double
secondsPerHour = 3600

defaultBurstMultiplier :: Double
defaultBurstMultiplier = 1.0

maxClassesPerClient :: Int
maxClassesPerClient = 64

overflowClass :: ByteString
overflowClass = "*"

data RateSpec = RateSpec
  { rsCapacity :: !Double
  , rsRefillPerSec :: !Double
  } deriving (Show, Eq)

data Bucket = Bucket
  { bkTokens :: !Double
  , bkLastRefill :: !POSIXTime
  } deriving (Show, Eq)

type Key = (ByteString, ByteString)

data RateLimiter = RateLimiter
  { rlClients :: TVar (Map ByteString (Map ByteString Bucket))
  , rlSpec :: !RateSpec
  }

data Decision
  = Allowed !Double
  | Denied !Double
  deriving (Show, Eq)

parseRateSpec :: Text -> Maybe RateSpec
parseRateSpec spec =
  case T.splitOn "/" (T.strip spec) of
    [countTxt, unitTxt] -> do
      count <- parsePositiveInt countTxt
      perSec <- unitToPerSecond (T.toLower (T.strip unitTxt))
      let capacity = fromIntegral count
      Just RateSpec
        { rsCapacity = capacity * defaultBurstMultiplier
        , rsRefillPerSec = capacity * perSec
        }
    _ -> Nothing
  where
    parsePositiveInt :: Text -> Maybe Int
    parsePositiveInt t = case TR.decimal (T.strip t) of
      Right (n, rest) | T.null rest && n > 0 -> Just n
      _ -> Nothing

    unitToPerSecond :: Text -> Maybe Double
    unitToPerSecond u
      | u == "s" || u == "sec" || u == "second" = Just 1
      | u == "m" || u == "min" || u == "minute" = Just (1 / secondsPerMinute)
      | u == "h" || u == "hr" || u == "hour" = Just (1 / secondsPerHour)
      | otherwise = Nothing

createRateLimiter :: RateSpec -> IO RateLimiter
createRateLimiter spec = do
  tv <- newTVarIO Map.empty
  pure RateLimiter { rlClients = tv, rlSpec = spec }

checkLimit :: RateLimiter -> Key -> POSIXTime -> STM Decision
checkLimit RateLimiter{..} (client, requested) now = do
  clients <- readTVar rlClients
  let RateSpec cap rate = rlSpec
      buckets = Map.findWithDefault Map.empty client clients
      hasRoom = Map.size buckets < maxClassesPerClient
      pathClass
        | hasRoom || Map.member requested buckets = requested
        | otherwise = overflowClass
      refilled = maybe cap (tokensAt rlSpec now) (Map.lookup pathClass buckets)
      keep tokens = writeTVar rlClients $! Map.insert client
        (Map.insert pathClass (Bucket tokens now) buckets) clients
  if refilled >= 1
    then do
      keep (refilled - 1)
      pure (Allowed (refilled - 1))
    else do
      keep refilled
      pure (Denied (if rate > 0 then (1 - refilled) / rate else 0))

tokensAt :: RateSpec -> POSIXTime -> Bucket -> Double
tokensAt RateSpec{..} now bucket =
  min rsCapacity (bkTokens bucket + max 0 elapsed * rsRefillPerSec)
  where
    elapsed = realToFrac (now - bkLastRefill bucket)

bucketCount :: RateLimiter -> STM Int
bucketCount RateLimiter{..} = sum . fmap Map.size <$> readTVar rlClients

purgeRefilled :: RateLimiter -> POSIXTime -> IO Int
purgeRefilled RateLimiter{..} now = do
  clients <- Map.keys <$> readTVarIO rlClients
  sum <$> mapM (atomically . purgeClient) clients
  where
    isRefilled bucket = tokensAt rlSpec now bucket >= rsCapacity rlSpec
    purgeClient client = do
      buckets <- Map.findWithDefault Map.empty client <$> readTVar rlClients
      let (refilled, spent) = Map.partition isRefilled buckets
      modifyTVar' rlClients $
        if Map.null spent then Map.delete client else Map.insert client spent
      pure (Map.size refilled)

startRateLimitSweeper :: Int -> RateLimiter -> IO (Async ())
startRateLimitSweeper seconds limiter = async $ forever $ do
  threadDelay (seconds * microsPerSecond)
  now <- getPOSIXTime
  void (purgeRefilled limiter now)

rateLimitMiddleware :: RateLimiter -> Middleware
rateLimitMiddleware = rateLimitBy pathClassKey

rateLimitBy :: (Request -> ByteString) -> RateLimiter -> Middleware
rateLimitBy classOf rl app req respond = do
  now <- getPOSIXTime
  let client = clientIPKey req
      pathClass = classOf req
  decision <- atomically (checkLimit rl (client, pathClass) now)
  case decision of
    Allowed _remaining -> app req respond
    Denied retry -> do
      hPutStrLn stderr $ "[RATELIMIT] ip=" ++ BS8.unpack client
        ++ " refused: over the limit for " ++ show pathClass
      respond $ responseLBS status429
        [ ("Content-Type", "text/plain; charset=utf-8")
        , ("X-RateLimit-Limit", intBS (floor (rsCapacity (rlSpec rl)) :: Int))
        , ("X-RateLimit-Remaining", "0")
        , ("X-RateLimit-Reset", intBS (ceilingInt retry))
        , ("Retry-After", intBS (ceilingInt retry))
        ]
        "Too Many Requests"
  where
    ceilingInt x = max 1 (ceiling x :: Int)
    intBS n = BS8.pack (show n)

clientIPKey :: Request -> ByteString
clientIPKey = sockAddrToIPBytes . remoteHost

pathClassKey :: Request -> ByteString
pathClassKey req =
  case BS8.split '/' (rawPathInfo req) of
    (_ : seg : _) | not (BS8.null seg) -> "/" <> seg
    _ -> "/"
