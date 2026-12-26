{-
©AngelaMos | 2026
CommandSpec.hs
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
configuredWith extra action = withTemporaryDirectory $ \directory -> do
  port <- bracket openFreePort (close . snd) (pure . fst)
  BS.writeFile (directory <> "/config.yaml") $ BC.unlines $
    [ "version: 1"
    , "listen: [{port: " <> BC.pack (show port) <> "}]"
    , "upstreams: [{name: app, servers: [{host: '127.0.0.1:1', weight: 1}]}]"
    , "routes: [{host: app.test, paths: [{path: /, upstream: app}]}]"
    ] <> extra
  action directory port
    (proc "aenebris" ["config.yaml"]) { cwd = Just directory }
