{-
©AngelaMos | 2026
Config.hs

Schema of the YAML config file: a record and a parser for every section

loadConfig refuses unknown keys, keys that stand twice and values of the wrong kind.
validateConfig has to follow. It refuses invalid or repeated listen ports, a rate_limit
that is no rate, an unknown honeypot or geo action, or a route to an upstream that does
not exist. The honeypot section is parsed in Honeypot.hs, but its keys are listed here as
well. A new one has to go into honeypotSection too, or the proxy refuses it as unknown.

Key exports:
  Config - the whole file, with a record for each of its sections
  loadConfig, validateConfig - the two steps, each with the reason if it fails

Connects to:
  Section.hs - builds the parsers and finds unknown keys
  Honeypot.hs, Geo.hs, RateLimit.hs - parse their own sections, actions and rates
  Main.hs - loads and validates the file
  Proxy.hs, LoadBalancer.hs, Backend.hs, Security.hs - use the records
-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE OverloadedStrings #-}

module Aenebris.Config
  ( Config(..)
  , ListenConfig(..)
  , TLSConfig(..)
  , SNIDomain(..)
  , Upstream(..)
  , LoadBalancerStrategy(..)
  , Server(..)
  , HealthCheck(..)
  , Interval(..)
  , Route(..)
  , PathRoute(..)
  , SecurityPreset(..)
  , DDoSConfig(..)
  , defaultDDoSConfig
  , loadConfig
  , validateConfig
  ) where

import Aenebris.Config.Section
  ( delegated
  , optional
  , optionalOr
  , optionalWith
  , required
  , section
  , unknownName
  )
import Aenebris.Honeypot (HoneypotConfigYaml(..), honeypotActionName)
import Aenebris.Geo (GeoConfigYaml(..), geoActionName)
import Aenebris.RateLimit (parseRateSpec)

import Control.Monad (forM_, guard, when)
import Data.Aeson.Types
  ( FromJSON(..)
  , Parser
  , Value(..)
  , formatError
  , withText
  )
import Data.List (find, nub, (\\))
import Data.Maybe (fromMaybe, isJust, isNothing, maybeToList)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Read as TR
import Data.Yaml
  ( ParseException(AesonException)
  , decodeFileWithWarnings
  , prettyPrintParseException
  )
import Data.Yaml.Internal (Warning(..))
import GHC.Generics

supportedConfigVersion :: Int
supportedConfigVersion = 1

minPort :: Int
minPort = 1

maxPort :: Int
maxPort = 65535

minServerWeight :: Int
minServerWeight = 1

intervalUnits :: [(Text, Integer)]
intervalUnits = [("s", 1), ("m", 60), ("h", 3600)]

maxIntervalSeconds :: Integer
maxIntervalSeconds = 86400

data Config = Config
  { configVersion         :: !Int
  , configListen          :: ![ListenConfig]
  , configUpstreams       :: ![Upstream]
  , configRoutes          :: ![Route]
  , configRateLimit       :: !(Maybe Text)
  , configSecurityHeaders :: !SecurityPreset
  , configDDoS            :: !(Maybe DDoSConfig)
  , configHoneypot        :: !(Maybe HoneypotConfigYaml)
  , configGeo             :: !(Maybe GeoConfigYaml)
  } deriving (Show, Eq, Generic)

instance FromJSON Config where
  parseJSON = section "configuration" $ Config
    <$> required "version"
    <*> required "listen"
    <*> required "upstreams"
    <*> required "routes"
    <*> optional "rate_limit"
    <*> optionalOr SecurityDefault "security_headers"
    <*> optional "ddos"
    <*> optionalWith honeypotSection "honeypot"
    <*> optional "geo"

honeypotSection :: Value -> Parser HoneypotConfigYaml
honeypotSection = section "honeypot" $ delegated
  [ "enabled"
  , "action"
  , "cooldown_seconds"
  , "response_delay_millis"
  , "extra_exact_paths"
  , "extra_prefix_paths"
  , "use_default_traps"
  , "allowed_ips"
  , "serve_robots_txt"
  , "labyrinth_fanout"
  ]

data SecurityPreset
  = SecurityOff
  | SecurityTesting
  | SecurityDefault
  | SecurityStrict
  deriving (Bounded, Enum, Show, Eq, Generic)

instance FromJSON SecurityPreset where
  parseJSON (Bool False) = pure SecurityOff
  parseJSON value = parseName "security_headers" name value
    where
      name preset = case preset of
        SecurityOff     -> "off"
        SecurityTesting -> "testing"
        SecurityDefault -> "default"
        SecurityStrict  -> "strict"

data DDoSConfig = DDoSConfig
  { ddosEarlyDataReject     :: !Bool
  , ddosPerIPConnections    :: !(Maybe Int)
  , ddosMemoryShedBytes     :: !(Maybe Integer)
  , ddosMemoryShedHighWater :: !(Maybe Double)
  , ddosMaxHeaderBytes      :: !(Maybe Int)
  , ddosSlowlorisSeconds    :: !(Maybe Int)
  , ddosJailCooldownSeconds :: !(Maybe Int)
  } deriving (Show, Eq, Generic)

instance FromJSON DDoSConfig where
  parseJSON = section "ddos" $ DDoSConfig
    <$> optionalOr True "early_data_reject"
    <*> optional "per_ip_connections"
    <*> optional "memory_shed_bytes"
    <*> optional "memory_shed_high_water"
    <*> optional "max_header_bytes"
    <*> optional "slowloris_seconds"
    <*> optional "jail_cooldown_seconds"

defaultDDoSConfig :: DDoSConfig
defaultDDoSConfig = DDoSConfig
  { ddosEarlyDataReject     = True
  , ddosPerIPConnections    = Nothing
  , ddosMemoryShedBytes     = Nothing
  , ddosMemoryShedHighWater = Nothing
  , ddosMaxHeaderBytes      = Nothing
  , ddosSlowlorisSeconds    = Nothing
  , ddosJailCooldownSeconds = Nothing
  }

data ListenConfig = ListenConfig
  { listenPort          :: !Int
  , listenTLS           :: !(Maybe TLSConfig)
  , listenRedirectHTTPS :: !(Maybe Bool)
  , listenRedirectPort  :: !(Maybe Int)
  } deriving (Show, Eq, Generic)

instance FromJSON ListenConfig where
  parseJSON = section "listen" $ ListenConfig
    <$> required "port"
    <*> optional "tls"
    <*> optional "redirect_https"
    <*> optional "redirect_port"

data TLSConfig = TLSConfig
  { tlsCert        :: !(Maybe FilePath)
  , tlsKey         :: !(Maybe FilePath)
  , tlsSNI         :: !(Maybe [SNIDomain])
  , tlsDefaultCert :: !(Maybe FilePath)
  , tlsDefaultKey  :: !(Maybe FilePath)
  } deriving (Show, Eq, Generic)

instance FromJSON TLSConfig where
  parseJSON = section "tls" $ TLSConfig
    <$> optional "cert"
    <*> optional "key"
    <*> optional "sni"
    <*> optional "default_cert"
    <*> optional "default_key"

data SNIDomain = SNIDomain
  { sniDomain :: !Text
  , sniCert   :: !FilePath
  , sniKey    :: !FilePath
  } deriving (Show, Eq, Generic)

instance FromJSON SNIDomain where
  parseJSON = section "sni" $ SNIDomain
    <$> required "domain"
    <*> required "cert"
    <*> required "key"

data Upstream = Upstream
  { upstreamName        :: !Text
  , upstreamServers     :: ![Server]
  , upstreamStrategy    :: !(Maybe LoadBalancerStrategy)
  , upstreamHealthCheck :: !(Maybe HealthCheck)
  } deriving (Show, Eq, Generic)

instance FromJSON Upstream where
  parseJSON = section "upstreams" $ Upstream
    <$> required "name"
    <*> required "servers"
    <*> optional "strategy"
    <*> optional "health_check"

data LoadBalancerStrategy
  = RoundRobin
  | WeightedRoundRobin
  | LeastConnections
  deriving (Bounded, Enum, Show, Eq, Generic)

instance FromJSON LoadBalancerStrategy where
  parseJSON = parseName "strategy" $ \strategy -> case strategy of
    RoundRobin         -> "round_robin"
    WeightedRoundRobin -> "weighted_round_robin"
    LeastConnections   -> "least_connections"

data Server = Server
  { serverHost   :: !Text
  , serverWeight :: !Int
  } deriving (Show, Eq, Generic)

instance FromJSON Server where
  parseJSON = section "servers" $ Server
    <$> required "host"
    <*> required "weight"

data HealthCheck = HealthCheck
  { healthCheckPath     :: !Text
  , healthCheckInterval :: !Interval
  } deriving (Show, Eq, Generic)

instance FromJSON HealthCheck where
  parseJSON = section "health_check" $ HealthCheck
    <$> required "path"
    <*> required "interval"

newtype Interval = Interval { intervalSeconds :: Int }
  deriving (Show, Eq, Generic)

instance FromJSON Interval where
  parseJSON value = maybe (fail expected) pure $ do
    String text   <- Just value
    (count, unit) <- either (const Nothing) Just (TR.decimal (T.strip text))
    seconds       <- (count *) <$> lookup (T.toLower (T.strip unit)) intervalUnits
    guard (seconds > 0 && seconds <= maxIntervalSeconds)
    pure (Interval (fromInteger seconds))
    where
      expected = "Expected a time from 1s to 24h, such as 10s, 5m or 1h"

data Route = Route
  { routeHost  :: !Text
  , routePaths :: ![PathRoute]
  } deriving (Show, Eq, Generic)

instance FromJSON Route where
  parseJSON = section "routes" $ Route
    <$> required "host"
    <*> required "paths"

data PathRoute = PathRoute
  { pathRoutePath      :: !Text
  , pathRouteUpstream  :: !Text
  , pathRouteRateLimit :: !(Maybe Text)
  } deriving (Show, Eq, Generic)

instance FromJSON PathRoute where
  parseJSON = section "paths" $ PathRoute
    <$> required "path"
    <*> required "upstream"
    <*> optional "rate_limit"

parseName :: (Bounded a, Enum a) => String -> (a -> Text) -> Value -> Parser a
parseName key nameOf = withText key $ \text ->
  maybe (fail (unknownName key (map nameOf choices) text)) pure
    (find ((== T.toLower text) . nameOf) choices)
  where
    choices = [minBound ..]

loadConfig :: FilePath -> IO (Either String Config)
loadConfig path = do
  result <- decodeFileWithWarnings path
  pure $ case result of
    Left (AesonException reason)      -> Left reason
    Left err                          -> Left (prettyPrintParseException err)
    Right (DuplicateKey place : _, _) ->
      Left (formatError place "This key appears more than once")
    Right ([], config)                -> Right config

validateConfig :: Config -> Either String ()
validateConfig config = do
  when (configVersion config /= supportedConfigVersion) $
    Left ("Unsupported config version (expected: "
            ++ show supportedConfigVersion ++ ")")

  when (null (configListen config)) $
    Left "At least one listen port must be specified"

  forM_ (configListen config) $ \listen -> do
    forM_ (listenPort listen : maybeToList (listenRedirectPort listen)) $ \port ->
      when (port < minPort || port > maxPort) $
        Left ("Invalid port number: " ++ show port)
    when (isJust (listenRedirectPort listen)
            && listenRedirectHTTPS listen /= Just True) $
      Left "redirect_port needs redirect_https: true on the same listener"
    case listenTLS listen of
      Nothing       -> pure ()
      Just tlsConf  -> validateTLS tlsConf

  requireUnique "Listen ports" (map (T.pack . show . listenPort) (configListen config))

  when (null (configUpstreams config)) $
    Left "At least one upstream must be specified"

  let upstreamNames = map upstreamName (configUpstreams config)
  requireUnique "Upstream names" upstreamNames

  forM_ (configUpstreams config) $ \upstream -> do
    when (null (upstreamServers upstream)) $
      Left ("Upstream '" ++ T.unpack (upstreamName upstream)
              ++ "' has no servers")
    forM_ (upstreamServers upstream) $ \server ->
      when (serverWeight server < minServerWeight) $
        Left ("Server weight must be positive: "
                ++ T.unpack (serverHost server))

  when (null (configRoutes config)) $
    Left "At least one route must be specified"

  requireUnique "Route hosts" (map (T.toLower . routeHost) (configRoutes config))

  forM_ (configRoutes config) $ \route -> do
    when (null (routePaths route)) $
      Left ("Route for host '" ++ T.unpack (routeHost route)
              ++ "' has no paths")
    requireUnique ("Paths for host '" ++ T.unpack (routeHost route) ++ "'")
      (map pathRoutePath (routePaths route))
    forM_ (routePaths route) $ \pathRoute -> do
      let upstreamRef = pathRouteUpstream pathRoute
      when (upstreamRef `notElem` upstreamNames) $
        Left ("Unknown upstream referenced: '"
                ++ T.unpack upstreamRef ++ "'")
      forM_ (pathRouteRateLimit pathRoute) validateRateSpec

  forM_ (configRateLimit config) validateRateSpec

  forM_ (configHoneypot config) $
    validateAction "honeypot" (map honeypotActionName [minBound ..]) . hpyAction

  forM_ (configGeo config >>= gcyAction) $
    validateAction "geo" (map geoActionName [minBound ..])

requireUnique :: String -> [Text] -> Either String ()
requireUnique what names = forM_ (names \\ nub names) $ \name ->
  Left (what ++ " must be unique, but '" ++ T.unpack name
          ++ "' appears more than once")

validateRateSpec :: Text -> Either String ()
validateRateSpec spec = when (isNothing (parseRateSpec spec)) $
  Left ("Invalid rate_limit '" ++ T.unpack spec
          ++ "' (expected <count>/second, <count>/minute or <count>/hour)")

validateAction :: String -> [Text] -> Text -> Either String ()
validateAction owner known action = when (T.toLower action `notElem` known) $
  Left (unknownName (owner ++ " action") known action)

validateTLS :: TLSConfig -> Either String ()
validateTLS tlsConf = do
  let hasSingleCert = case (tlsCert tlsConf, tlsKey tlsConf) of
        (Just _, Just _) -> True
        _                -> False
      hasSNI = case (tlsSNI tlsConf, tlsDefaultCert tlsConf, tlsDefaultKey tlsConf) of
        (Just sniDomains, Just _, Just _) -> not (null sniDomains)
        _                                  -> False

  when (not hasSingleCert && not hasSNI) $
    Left "TLS configuration must specify either (cert + key) or (sni + default_cert + default_key)"

  when (hasSingleCert && hasSNI) $
    Left "TLS configuration cannot have both single cert and SNI configuration"

  requireUnique "SNI domains"
    (map (T.toLower . sniDomain) (fromMaybe [] (tlsSNI tlsConf)))

  when hasSingleCert $
    case (tlsCert tlsConf, tlsKey tlsConf) of
      (Just _, Nothing) -> Left "TLS cert specified but key missing"
      (Nothing, Just _) -> Left "TLS key specified but cert missing"
      _                 -> pure ()

  when hasSNI $
    case (tlsDefaultCert tlsConf, tlsDefaultKey tlsConf) of
      (Just _, Nothing)     -> Left "SNI default_cert specified but default_key missing"
      (Nothing, Just _)     -> Left "SNI default_key specified but default_cert missing"
      (Nothing, Nothing)    -> Left "SNI configuration requires default_cert and default_key"
      _                     -> pure ()

  pure ()
