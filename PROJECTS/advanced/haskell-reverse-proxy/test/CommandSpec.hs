{-
©AngelaMos | 2026
CommandSpec.hs

Tests for the built aenebris program: its log, its heap limit and its exit code

Main.hs sets the line buffering and the exit code, and only the executable has the RTS
flag -T, which the heap limit needs, so the program itself has to run. It is found on
the PATH, where stack test puts the fresh build in front of an installed one.

Tests:
  Its lines reach a redirected log while it is still running
  A listener that cannot bind never announces itself
  With its heap over the budget it answers 503, and the log says why
  A config that it cannot use ends it with the reason and exit code 1

Connects to:
  Main.hs, MemoryShed.hs - the code under test
  Harness.hs - eventually, http1, withTemporaryDirectory and others
  Spec.hs - runs commandSpec
-}
{-# LANGUAGE OverloadedStrings #-}

module CommandSpec (commandSpec) where

import Control.Exception (bracket)
import Control.Monad (forM_)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC
import Data.List (isInfixOf)
import Harness
import Network.Socket (close)
import Network.Wai.Handler.Warp (Port, openFreePort)
import System.Exit (ExitCode(..))
import System.IO (IOMode(WriteMode), withBinaryFile)
import System.Process
  ( CreateProcess(..)
  , ProcessHandle
  , StdStream(UseHandle)
  , getProcessExitCode
  , proc
  , readCreateProcessWithExitCode
  , withCreateProcess
  )
import Test.Hspec

commandSpec :: Spec
commandSpec = describe "the aenebris command" $ do
  it "writes its lines to a redirected log while it runs" $
    runningWith ["ddos: {memory_shed_bytes: 1000000000}"] $
      \_ written process -> do
        eventually "the startup lines" written $
          mentions ["Memory shedding enabled", "HTTP server listening on :"]
        getProcessExitCode process `shouldReturn` Nothing

  it "does not announce a listener when its port is already in use" $
    bracket openFreePort (close . snd) $ \(port, _) ->
      configuredOn port [] $ \_ _ command -> do
        ended <- within 6 (readCreateProcessWithExitCode command "")
        fmap (\(code, out, _) -> (code, "listening on :" `isInfixOf` out)) ended
          `shouldBe` Just (ExitFailure 1, False)

  it "refuses requests while its heap is over the budget, and says so" $
    runningWith ["ddos: {memory_shed_bytes: 1}"] $ \port written _ -> do
      awaitListener port
      eventually "the first look at the heap" written $
        mentions ["[SHED] live heap is ", " bytes, refusing requests"]
      status <$> http1 port "GET" "/" [] "" `shouldReturn` "503"

  it "stops with the reason when it cannot use its configuration" $
    forM_ [("rate_limt: 5/second", "rate_limt"), ("rate_limit: often", "often")] $
      \(line, reason) -> configuredWith [line] $ \_ _ command -> do
        ended <- within 6 (readCreateProcessWithExitCode command "")
        fmap (\(code, _, errors) -> (code, reason `isInfixOf` errors)) ended
          `shouldBe` Just (ExitFailure 1, True)
  where
    mentions parts text = all (`BS.isInfixOf` text) parts

runningWith
  :: [ByteString] -> (Port -> IO ByteString -> ProcessHandle -> IO a) -> IO a
runningWith extra action = configuredWith extra $ \directory port command -> do
  let logFile = directory <> "/aenebris.log"
  withBinaryFile logFile WriteMode $ \output ->
    withCreateProcess command
      { std_out = UseHandle output, std_err = UseHandle output } $
      \_ _ _ process -> action port (BS.readFile logFile) process

configuredWith
  :: [ByteString] -> (FilePath -> Port -> CreateProcess -> IO a) -> IO a
configuredWith extra action = do
  port <- bracket openFreePort (close . snd) (pure . fst)
  configuredOn port extra action

configuredOn
  :: Port -> [ByteString] -> (FilePath -> Port -> CreateProcess -> IO a) -> IO a
configuredOn port extra action = withTemporaryDirectory $ \directory -> do
  BS.writeFile (directory <> "/config.yaml") $ BC.unlines $
    [ "version: 1"
    , "listen: [{port: " <> BC.pack (show port) <> "}]"
    , "upstreams: [{name: app, servers: [{host: '127.0.0.1:1', weight: 1}]}]"
    , "routes: [{host: app.test, paths: [{path: /, upstream: app}]}]"
    ] <> extra
  action directory port
    (proc "aenebris" ["config.yaml"]) { cwd = Just directory }
