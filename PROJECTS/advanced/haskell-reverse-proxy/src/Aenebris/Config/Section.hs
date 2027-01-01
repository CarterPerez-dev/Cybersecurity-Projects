{-
©AngelaMos | 2026
Section.hs

A parser for one YAML section that refuses every key it does not read

A Section is a list of keys together with the parser that reads them. Joining two with
<*> joins their lists too, so a new field brings its key along and the check for unknown
keys needs no list of its own. delegated is the exception. There the type has a parser
elsewhere, and its keys are listed by hand.

Key exports:
  section - runs a Section and names the first key that it does not know
  required, optional, optionalOr, optionalWith - one key each
  delegated, unknownName - a section parsed elsewhere, the text of the error

Connects to:
  Config.hs, Geo.hs - build their sections from it
-}
{-# LANGUAGE OverloadedStrings #-}

module Aenebris.Config.Section
  ( Section
  , section
  , required
  , optional
  , optionalOr
  , optionalWith
  , delegated
  , unknownName
  ) where

import Data.Aeson.Key (toText)
import qualified Data.Aeson.KeyMap as KeyMap
import Data.Aeson.Types
  ( FromJSON(..)
  , Key
  , Object
  , Parser
  , Value(..)
  , explicitParseFieldMaybe
  , withObject
  , (.:)
  )
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import qualified Data.Text as T

data Section a = Section ![Key] !(Object -> Parser a)

instance Functor Section where
  fmap f (Section keys parse) = Section keys (fmap f . parse)

instance Applicative Section where
  pure value = Section [] (const (pure value))
  Section keys f <*> Section others x =
    Section (keys <> others) (\object -> f object <*> x object)

section :: String -> Section a -> Value -> Parser a
section name (Section keys parse) = withObject name $ \object ->
  case filter (`notElem` keys) (KeyMap.keys object) of
    []          -> parse object
    unknown : _ -> fail (unknownName "key" (map toText keys) (toText unknown))

required :: FromJSON a => Key -> Section a
required key = Section [key] (.: key)

optional :: FromJSON a => Key -> Section (Maybe a)
optional = optionalWith parseJSON

optionalOr :: FromJSON a => a -> Key -> Section a
optionalOr fallback key = fromMaybe fallback <$> optional key

optionalWith :: (Value -> Parser a) -> Key -> Section (Maybe a)
optionalWith parse key =
  Section [key] (\object -> explicitParseFieldMaybe parse object key)

delegated :: FromJSON a => [Key] -> Section a
delegated keys = Section keys (parseJSON . Object)

unknownName :: String -> [Text] -> Text -> String
unknownName kind known name =
  "Unknown " ++ kind ++ " '" ++ T.unpack name ++ "' (expected one of: "
    ++ T.unpack (T.intercalate ", " known) ++ ")"
