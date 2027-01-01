{-
©AngelaMos | 2026
Main.hs

Entry point of the aenebris command

Takes the path of the YAML file as its first argument, or config.yaml without one. A
file that cannot be read or does not make sense ends the program with the reason on
stderr and exit code 1, before any port is opened. Both outputs are line buffered, so
that every line reaches a redirected log at once.

Connects to:
  Config.hs - loadConfig reads the file, validateConfig checks it
  Connection.hs - defaultTimeoutConfig, the time limits for the proxy
  Proxy.hs - initProxyState builds the state, startProxy serves it
-}
{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Aenebris.Config
import Aenebris.Connection (defaultTimeoutConfig)
import Aenebris.Proxy
import System.Environment (getArgs)
import System.Exit (exitFailure)
import System.IO (BufferMode(..), hPutStrLn, hSetBuffering, stderr, stdout)

defaultConfigPath :: FilePath
defaultConfigPath = "config.yaml"

main :: IO ()
main = do
  mapM_ (`hSetBuffering` LineBuffering) [stdout, stderr]
  args <- getArgs
  let configPath = case args of
        (path:_) -> path
        []       -> defaultConfigPath

  putStrLn $ "Loading configuration from: " ++ configPath

  result <- loadConfig configPath
  case result of
    Left err -> do
      hPutStrLn stderr "ERROR: Failed to load configuration"
      hPutStrLn stderr err
      exitFailure

    Right config -> case validateConfig config of
      Left err -> do
        hPutStrLn stderr "ERROR: Invalid configuration"
        hPutStrLn stderr err
        exitFailure

      Right () -> do
        putStrLn "Configuration loaded and validated successfully"
        initProxyState defaultTimeoutConfig config >>= startProxy
