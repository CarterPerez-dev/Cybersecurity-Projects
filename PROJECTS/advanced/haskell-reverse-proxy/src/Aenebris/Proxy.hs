{-
©AngelaMos | 2026
Proxy.hs

Puts the proxy together: listeners, the order of the checks, and routing

initProxyState turns the config into the state that all requests share, such as
balancers, limiters and the jail. listenerApp wraps the stages around each other from
the inside out, so the one at its end is the first that a request meets. A route that
names the port goes before one that does not, and the longest path wins.

Key exports:
  initProxyState, startProxy - build the state, then open every listener
  listenerApp, listenerSettings - the stages and the Warp settings of one listener

Connects to:
  Main.hs - builds the state and starts the proxy
  LoadBalancer.hs, HealthCheck.hs, Upstream.hs - pick, probe and ask the backends
  Framing.hs, RateLimit.hs, IPJail.hs, Honeypot.hs, Engine.hs (WAF) - some of the stages
-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module Aenebris.Proxy
  ( ProxyState(..)
  , initProxyState
  , startProxy
  , listenerApp
  , listenerSettings
  , proxyApp
  , selectUpstream
  ) where

import Aenebris.Backend
import Aenebris.Config
import Aenebris.Connection
  ( TimeoutConfig
  , isWebSocketUpgrade
  , microsPerSecond
  , tcConnectionIdle
  , tcRateLimitSweep
  , tcUpstreamReadSeconds
  )
import Aenebris.HealthCheck
import Aenebris.LoadBalancer
import Aenebris.Net.Host (withoutPort)
import Aenebris.TLS
import Aenebris.Upstream
import Aenebris.Middleware.Framing (framingGuard, reportingRefusals)
import Aenebris.Middleware.Security
  ( addSecurityHeaders
  , announcedServer
  , securityConfigFor
  , withSecurityHeaders
  )
import Aenebris.Middleware.Redirect (httpsRedirect, standardHttpsPort)
import Aenebris.RateLimit
  ( RateLimiter
  , RateSpec
  , createRateLimiter
  , parseRateSpec
  , rateLimitBy
  , rateLimitMiddleware
  , startRateLimitSweeper
  )
import Aenebris.DDoS.EarlyData (earlyDataGuard)
import Aenebris.DDoS.MemoryShed
  ( MemoryShed
  , MemoryShedConfig(..)
  , defaultHighWaterFraction
  , memoryShedMiddleware
  , newMemoryShed
  , startMemoryShedPoller
  )
import Aenebris.DDoS.IPJail
  ( IPJail
  , defaultIPJailConfig
  , ipJailMiddleware
  , newIPJail
  , startJailSweeper
  )
import Aenebris.DDoS.ConnLimit
  ( ConnLimiter
  , ConnLimitConfig(..)
  , connLimitOnClose
  , connLimitOnOpen
  , newConnLimiter
  )
import Aenebris.WAF.Engine (wafMiddleware)
import Aenebris.WAF.Patterns (defaultRuleSet)
import Aenebris.WAF.Rule (RuleSet)
import Aenebris.Honeypot
  ( HoneypotConfig(..)
  , HoneypotConfigYaml(..)
  , buildHoneypotConfig
  , honeypotMiddleware
  )
import Aenebris.Geo
  ( Geo
  , GeoConfig
  , GeoConfigYaml(..)
  , buildGeoConfig
  , geoConfig
  , gcCountryDb
  , gcAsnDb
  , gcFlaggedAsns
  , gcBlockedCountries
  , openGeo
  , startAsnSweeper
  , geoMiddleware
  )
import Control.Applicative ((<|>))
import Control.Concurrent.STM (TVar, newTVarIO)
import Control.Concurrent.Async (Async, async, waitAnyCancel)
import Control.Monad (forM, unless, when, zipWithM)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as LBS
import qualified Data.CaseInsensitive as CI
import Data.Function ((&))
import Data.List (find, nub, sortBy)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Maybe (catMaybes, fromMaybe, isJust, isNothing)
import Data.Ord (comparing)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Network.HTTP.Types
import Network.Wai
import Network.Wai.Handler.Warp
  ( Settings
  , defaultSettings
  , getPort
  , runSettings
  , setBeforeMainLoop
  , setHTTP2Disabled
  , setMaxTotalHeaderLength
  , setOnClose
  , setOnOpen
  , setPort
  , setServerName
  , setTimeout
  )
import Network.Wai.Handler.WarpTLS (runTLS)
import System.Exit (exitFailure)
import System.IO (hPutStrLn, stderr)

memoryShedPollIntervalMicros :: Int
memoryShedPollIntervalMicros = microsPerSecond

contentTypePlain :: ByteString
contentTypePlain = "text/plain"

bodyNotFound :: LBS.ByteString
bodyNotFound = "Not Found: No route configured for this host/path"

bodyUpstreamMisconfigured :: LBS.ByteString
bodyUpstreamMisconfigured = "Internal Server Error: Upstream configuration error"

bodyNoHealthyBackends :: LBS.ByteString
bodyNoHealthyBackends = "Service Unavailable: No healthy backends available"

type RouteKey = (Text, Text)

data ProxyState = ProxyState
  { psConfig         :: !Config
  , psLoadBalancers  :: !(Map Text LoadBalancer)
  , psHealthCheckers :: ![Async ()]
  , psManagers       :: !UpstreamManagers
  , psTimeouts       :: !TimeoutConfig
  , psRateLimiter    :: !(Maybe RateLimiter)
  , psRouteLimiters  :: !(Map RouteKey RateLimiter)
  , psMemoryShed     :: !(Maybe MemoryShed)
  , psIPJail         :: !(Maybe IPJail)
  , psConnLimiter    :: !(Maybe ConnLimiter)
  , psWafRuleSet     :: !(TVar RuleSet)
  , psGeo            :: !(Maybe Geo)
  }

initProxyState :: TimeoutConfig -> Config -> IO ProxyState
initProxyState timeouts config = do
  managers <- newUpstreamManagers timeouts

  upstreams <- forM (configUpstreams config) $ \upstream -> do
    backends <- zipWithM createRuntimeBackend [0..] (upstreamServers upstream)
    balancer <- createLoadBalancer (strategyFor upstream) backends
    checker  <- forM (upstreamHealthCheck upstream) $ \hc ->
      startHealthChecker (umFresh managers)
        defaultHealthCheckConfig
          { hcEndpoint = healthCheckPath hc
          , hcInterval = intervalSeconds (healthCheckInterval hc)
          }
        backends
    pure (upstreamName upstream, balancer, checker)

  rateLimiter   <- mapM startLimiter (configRateLimit config >>= parseRateSpec)
  routeLimiters <- mapM startLimiter (routeRateSpecs config)

  let ddos = configDDoS config

  memShed <- case ddos >>= ddosMemoryShedBytes of
    Just budgetBytes -> do
      ms <- newMemoryShed
      let cfg = MemoryShedConfig
            { mscHeapBudgetBytes = fromInteger budgetBytes
            , mscHighWaterFraction = fromMaybe defaultHighWaterFraction
                (ddos >>= ddosMemoryShedHighWater)
            , mscPollIntervalMicros = memoryShedPollIntervalMicros
            }
      poller <- startMemoryShedPoller cfg ms
      when (isNothing poller) $ do
        hPutStrLn stderr
          "ERROR: ddos.memory_shed_bytes needs heap statistics (+RTS -T)"
        exitFailure
      pure (Just ms)
    Nothing -> pure Nothing

  ipJail <- case jailCooldown config of
    Just _ -> do
      j <- newIPJail
      _ <- startJailSweeper defaultIPJailConfig j
      pure (Just j)
    Nothing -> pure Nothing

  connLimiter <- case ddos >>= ddosPerIPConnections of
    Just n -> Just <$> newConnLimiter (ConnLimitConfig n)
    Nothing -> pure Nothing

  wafVar <- newTVarIO defaultRuleSet

  geoHandle <- case geoFor config of
    Just gcfg -> do
      g <- openGeo gcfg
      _ <- startAsnSweeper g
      pure (Just g)
    Nothing -> pure Nothing

  return ProxyState
    { psConfig         = config
    , psLoadBalancers  = Map.fromList [(name, lb) | (name, lb, _) <- upstreams]
    , psHealthCheckers = catMaybes [checker | (_, _, checker) <- upstreams]
    , psManagers       = managers
    , psTimeouts       = timeouts
    , psRateLimiter    = rateLimiter
    , psRouteLimiters  = routeLimiters
    , psMemoryShed     = memShed
    , psIPJail         = ipJail
    , psConnLimiter    = connLimiter
    , psWafRuleSet     = wafVar
    , psGeo            = geoHandle
    }
  where
    strategyFor :: Upstream -> LoadBalancerStrategy
    strategyFor upstream = fromMaybe fromWeights (upstreamStrategy upstream)
      where
        fromWeights = case nub (map serverWeight (upstreamServers upstream)) of
          _ : _ : _ -> WeightedRoundRobin
          _         -> RoundRobin

    startLimiter :: RateSpec -> IO RateLimiter
    startLimiter spec = do
      limiter <- createRateLimiter spec
      limiter <$ startRateLimitSweeper (tcRateLimitSweep timeouts) limiter

jailCooldown :: Config -> Maybe Int
jailCooldown config = configDDoS config >>= ddosJailCooldownSeconds

honeypotFor :: Config -> Maybe HoneypotConfig
honeypotFor config = buildHoneypotConfig (withCooldown <$> configHoneypot config)
  where
    withCooldown honeypot = honeypot
      { hpyCooldownSeconds = hpyCooldownSeconds honeypot <|> jailCooldown config }

geoFor :: Config -> Maybe GeoConfig
geoFor config = buildGeoConfig (withCooldown <$> configGeo config)
  where
    withCooldown geo = geo
      { gcyJailCooldownSeconds =
          gcyJailCooldownSeconds geo <|> jailCooldown config }

routeRateSpecs :: Config -> Map RouteKey RateSpec
routeRateSpecs config = Map.fromList
  [ (routeKey route pathRoute, spec)
  | route <- configRoutes config
  , pathRoute <- routePaths route
  , Just spec <- [pathRouteRateLimit pathRoute >>= parseRateSpec]
  ]

routeKey :: Route -> PathRoute -> RouteKey
routeKey route pathRoute = (routeHost route, pathRoutePath pathRoute)

startProxy :: ProxyState -> IO ()
startProxy state@ProxyState{..} = do
  putStrLn "Starting Aenebris reverse proxy"
  putStrLn $ "Loaded " ++ show (length (configUpstreams psConfig)) ++ " upstream(s)"
  putStrLn $ "Loaded " ++ show (length (configRoutes psConfig)) ++ " route(s)"
  putStrLn $ "Health checking enabled for " ++ show (length psHealthCheckers)
    ++ " upstream(s)"

  case configListen psConfig of
    [] -> do
      hPutStrLn stderr "ERROR: No listen ports configured"
      exitFailure
    listenConfigs -> do
      case psRateLimiter of
        Just _  -> putStrLn "Rate limiting enabled"
        Nothing -> pure ()
      unless (Map.null psRouteLimiters) $ putStrLn $
        "Rate limiting enabled for " ++ show (Map.size psRouteLimiters)
          ++ " route path(s)"
      when (isJust psMemoryShed) $ putStrLn "Memory shedding enabled"
      putStrLn $ if http2Enabled state
        then "HTTP/2 enabled"
        else "HTTP/2 disabled: slowloris_seconds is not above the "
          ++ show (tcUpstreamReadSeconds psTimeouts)
          ++ " s a backend may take to answer"

      putStrLn "WAF enabled (Phase 1: paranoia level 2, default rule pack)"
      case honeypotFor psConfig of
        Just hp -> putStrLn $
          "Honeypot enabled ("
            ++ show (length (hpPatterns hp))
            ++ " trap patterns, action="
            ++ show (hpAction hp)
            ++ ")"
        Nothing -> pure ()
      case psGeo of
        Just g ->
          let gc = geoConfig g
              parts =
                [ "country_db=" ++ maybe "off" (const "on") (gcCountryDb gc)
                , "asn_db=" ++ maybe "off" (const "on") (gcAsnDb gc)
                , "blocked=" ++ show (length (gcBlockedCountries gc))
                , "flagged_asns=" ++ show (length (gcFlaggedAsns gc))
                ]
          in putStrLn $ "Geo/ASN enabled (" ++ unwords parts ++ ")"
        Nothing -> pure ()

      servers <- mapM (launchServer state) listenConfigs

      _ <- waitAnyCancel servers
      putStrLn "All servers stopped"

launchServer :: ProxyState -> ListenConfig -> IO (Async ())
launchServer state listenConfig =
  async $ do
    let app          = listenerApp state listenConfig
        warpSettings = listenerSettings state listenConfig
                         & setPort (listenPort listenConfig)

    case listenTLS listenConfig of
      Nothing -> do
        let announce = do
              putStrLn $ "* HTTP server listening on :" ++ show (getPort warpSettings)
              when (redirectsToHTTPS listenConfig) $
                putStrLn $ "  Redirecting all traffic to HTTPS on :"
                  ++ show (redirectPortFor (psConfig state) listenConfig)
        runSettings (setBeforeMainLoop announce warpSettings) app

      Just tlsConfig -> do
        let isSNI = case tlsSNI tlsConfig of
              Just domains -> not (null domains)
              Nothing      -> False
        if isSNI
          then launchHTTPSWithSNI warpSettings tlsConfig app
          else launchHTTPS warpSettings tlsConfig app

listenerApp :: ProxyState -> ListenConfig -> Application
listenerApp state@ProxyState{..} listenConfig =
  let ddosCfg = fromMaybe defaultDDoSConfig (configDDoS psConfig)

      wafApp           = wafMiddleware psWafRuleSet (proxyApp state)

      earlyDataApp     = if ddosEarlyDataReject ddosCfg
                           then earlyDataGuard wafApp
                           else wafApp

      honeypotApp      = case honeypotFor psConfig of
        Just hp -> honeypotMiddleware hp psIPJail earlyDataApp
        Nothing -> earlyDataApp

      geoApp = case psGeo of
        Just g  -> geoMiddleware g psIPJail honeypotApp
        Nothing -> honeypotApp

      jailedApp = case psIPJail of
        Just j  -> ipJailMiddleware j geoApp
        Nothing -> geoApp

      shedApp = case psMemoryShed of
        Just ms -> memoryShedMiddleware ms jailedApp
        Nothing -> jailedApp

      limitedApp = case psRateLimiter of
        Just rl -> rateLimitMiddleware rl shedApp
        Nothing -> shedApp

      redirectedApp = if redirectsToHTTPS listenConfig
                        then httpsRedirect (redirectPortFor psConfig listenConfig)
                               limitedApp
                        else limitedApp

  in maybe id addSecurityHeaders
       (securityConfigFor (configSecurityHeaders psConfig))
       (framingGuard redirectedApp)

redirectsToHTTPS :: ListenConfig -> Bool
redirectsToHTTPS listenConfig =
  isNothing (listenTLS listenConfig)
    && fromMaybe False (listenRedirectHTTPS listenConfig)

redirectPortFor :: Config -> ListenConfig -> Int
redirectPortFor config listenConfig = fromMaybe standardHttpsPort $
  listenRedirectPort listenConfig
    <|> listenPort <$> find (isJust . listenTLS) (configListen config)

listenerSettings :: ProxyState -> ListenConfig -> Settings
listenerSettings state@ProxyState{..} listenConfig =
  let ddos = fromMaybe defaultDDoSConfig (configDDoS psConfig)
      preset = configSecurityHeaders psConfig
      secured = maybe id
        (`withSecurityHeaders` isJust (listenTLS listenConfig))
        (securityConfigFor preset)
      named = defaultSettings
        & setServerName (announcedServer preset)
        & reportingRefusals secured
      s0 = if http2Enabled state then named else setHTTP2Disabled named
      s1 = setTimeout (connectionIdle state) s0
      s2 = case ddosMaxHeaderBytes ddos of
        Just n  -> setMaxTotalHeaderLength n s1
        Nothing -> s1
      s3 = case psConnLimiter of
        Just cl -> setOnClose (connLimitOnClose cl (listenPort listenConfig))
                     (setOnOpen (connLimitOnOpen cl (listenPort listenConfig)) s2)
        Nothing -> s2
  in s3

connectionIdle :: ProxyState -> Int
connectionIdle ProxyState{..} =
  fromMaybe (tcConnectionIdle psTimeouts)
    (configDDoS psConfig >>= ddosSlowlorisSeconds)

http2Enabled :: ProxyState -> Bool
http2Enabled state =
  connectionIdle state > tcUpstreamReadSeconds (psTimeouts state)

launchHTTPS :: Settings -> TLSConfig -> Application -> IO ()
launchHTTPS warpSettings tlsConfig app =
  case (tlsCert tlsConfig, tlsKey tlsConfig) of
    (Just certFile, Just keyFile) -> do
      tlsResult <- createTLSSettings certFile keyFile
      case tlsResult of
        Left err -> do
          hPutStrLn stderr "ERROR: Failed to load TLS certificate"
          hPutStrLn stderr $ "  " ++ show err
          exitFailure
        Right tlsSettings -> do
          let announce = do
                putStrLn $ "* HTTPS server listening on :" ++ show (getPort warpSettings)
                putStrLn $ "  Certificate: " ++ certFile
                putStrLn   "  TLS 1.2 + TLS 1.3 enabled"
                putStrLn   "  Strong cipher suites enforced"
          runTLS tlsSettings (setBeforeMainLoop announce warpSettings) app
    _ -> do
      hPutStrLn stderr "ERROR: TLS configuration requires both cert and key"
      exitFailure

launchHTTPSWithSNI :: Settings -> TLSConfig -> Application -> IO ()
launchHTTPSWithSNI warpSettings tlsConfig app =
  case (tlsSNI tlsConfig, tlsDefaultCert tlsConfig, tlsDefaultKey tlsConfig) of
    (Just sniDomains, Just defaultCert, Just defaultKey) -> do
      let domainList = [(sniDomain d, sniCert d, sniKey d) | d <- sniDomains]
      tlsResult <- createSNISettings domainList defaultCert defaultKey
      case tlsResult of
        Left err -> do
          hPutStrLn stderr "ERROR: Failed to load SNI certificates"
          hPutStrLn stderr $ "  " ++ show err
          exitFailure
        Right tlsSettings -> do
          let announce = do
                putStrLn $ "* HTTPS server with SNI listening on :"
                  ++ show (getPort warpSettings)
                putStrLn $ "  SNI domains: " ++ show (length sniDomains) ++ " configured"
                mapM_
                  (\d -> putStrLn $
                    "    " ++ T.unpack (sniDomain d) ++ " -> " ++ sniCert d)
                  sniDomains
                putStrLn $ "  Default certificate: " ++ defaultCert
                putStrLn   "  TLS 1.2 + TLS 1.3 enabled"
                putStrLn   "  Strong cipher suites enforced"
          runTLS tlsSettings (setBeforeMainLoop announce warpSettings) app
    _ -> do
      hPutStrLn stderr "ERROR: SNI requires sni, default_cert, and default_key"
      exitFailure

proxyApp :: ProxyState -> Application
proxyApp state@ProxyState{..} req respond = do
  let hostHeader  = lookup "Host" (requestHeaders req)
      requestPath = rawPathInfo req

  case selectRoute psConfig hostHeader requestPath of
    Nothing -> do
      hPutStrLn stderr "ERROR: No route found for request"
      respond $ responseLBS
        status404
        [(hContentType, contentTypePlain)]
        bodyNotFound

    Just (route, pathRoute) -> do
      let routePath = TE.encodeUtf8 (pathRoutePath pathRoute)
          limited   = maybe id (rateLimitBy (const routePath))
            (Map.lookup (routeKey route pathRoute) psRouteLimiters)
      limited (upstreamApp state (pathRouteUpstream pathRoute)) req respond

upstreamApp :: ProxyState -> Text -> Application
upstreamApp ProxyState{..} name req respond =
  case Map.lookup name psLoadBalancers of
    Nothing -> do
      hPutStrLn stderr $
        "ERROR: Load balancer not found: " ++ T.unpack name
      respond $ responseLBS
        status500
        [(hContentType, contentTypePlain)]
        bodyUpstreamMisconfigured

    Just loadBalancer -> do
      mBackend <- selectBackend loadBalancer
      case mBackend of
        Nothing -> do
          hPutStrLn stderr "ERROR: No healthy backends available"
          respond $ responseLBS
            status503
            [(hContentType, contentTypePlain)]
            bodyNoHealthyBackends

        Just backend ->
          trackConnection backend $ forward psTimeouts (rbHost backend) req respond
  where
    forward
      | isWebSocketUpgrade (requestHeaders req) = forwardUpgrade
      | otherwise                               = forwardRequest psManagers

selectRoute
  :: Config
  -> Maybe ByteString
  -> ByteString
  -> Maybe (Route, PathRoute)
selectRoute config hostHeader requestPath = do
  host      <- hostHeader
  route     <- routeFor host <|> routeFor (withoutPort host)
  pathRoute <- find (pathMatches requestPath . pathRoutePath)
                    (sortBy (comparing (negate . T.length . pathRoutePath))
                            (routePaths route))
  pure (route, pathRoute)
  where
    routeFor host = find
      ((== CI.mk host) . CI.mk . TE.encodeUtf8 . routeHost)
      (configRoutes config)

pathMatches :: ByteString -> Text -> Bool
pathMatches requestPath pattern =
  pattern == "/" || TE.encodeUtf8 pattern `BS.isPrefixOf` requestPath

selectUpstream :: Config -> Maybe ByteString -> ByteString -> Maybe Text
selectUpstream config hostHeader requestPath =
  pathRouteUpstream . snd <$> selectRoute config hostHeader requestPath
