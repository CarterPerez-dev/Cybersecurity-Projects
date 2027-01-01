{-
©AngelaMos | 2026
TLS.hs

Loads certificates and builds the TLS settings of a listener

It offers TLS 1.2 and 1.3, with suites that use a fresh key for every connection. Each
pair of files is checked before the port opens: the key has to belong to the certificate
and be of a kind that the TLS library can sign with. The library also loads a key on
P-384 or another curve, but then every handshake fails, so such a key is refused here.

Key exports:
  createTLSSettings - one certificate, read at the start
  createSNISettings - a certificate per name, read again for every connection
  CertificateError - which file is wrong, and why

Connects to:
  Proxy.hs - calls one of the two per TLS listener, and exits on an error
-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}

module Aenebris.TLS
  ( TLSSettings
  , createTLSSettings
  , createSNISettings
  , CertificateError(..)
  , strongCipherSuites
  ) where

import Control.Exception (SomeException, try)
import Crypto.Number.Serialize (i2ospOf_)
import qualified Crypto.PubKey.ECC.Generate as ECC
import qualified Crypto.PubKey.ECC.Types as ECC
import qualified Crypto.PubKey.Ed25519 as Ed25519
import qualified Crypto.PubKey.Ed448 as Ed448
import qualified Crypto.PubKey.RSA as RSA
import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as LBS
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Word (Word8)
import Data.X509
  ( Certificate(..)
  , CertificateChain(..)
  , PrivKey(..)
  , PrivKeyEC(..)
  , PubKey(..)
  , PubKeyEC(..)
  , SerializedPoint(..)
  , getCertificate
  )
import Data.X509.EC (ecPrivKeyCurve, ecPrivKeyCurveName)
import qualified Network.TLS as TLS
import qualified Network.TLS.Extra.Cipher as Cipher
import Network.Wai.Handler.WarpTLS
import System.Directory (doesFileExist)
import System.IO (hPutStrLn, stderr)

httpsRequiredMessage :: LBS.ByteString
httpsRequiredMessage = "This server requires HTTPS"

evenPointTag, oddPointTag, fullPointTag :: Word8
evenPointTag = 2
oddPointTag  = 3
fullPointTag = 4

bitsPerByte :: Int
bitsPerByte = 8

data CertificateError
  = CertFileNotFound FilePath
  | KeyFileNotFound FilePath
  | InvalidCertificate FilePath String
  | InvalidKey FilePath String
  deriving (Show, Eq)

createTLSSettings
  :: FilePath
  -> FilePath
  -> IO (Either CertificateError TLSSettings)
createTLSSettings certFile keyFile =
  (hardened (tlsSettings certFile keyFile) <$) <$> loadPair certFile keyFile

createSNISettings
  :: [(Text, FilePath, FilePath)]
  -> FilePath
  -> FilePath
  -> IO (Either CertificateError TLSSettings)
createSNISettings domains defaultCert defaultKey = do
  loaded <- mapM (uncurry loadPair) (defaultPair : Map.elems pairs)
  pure (settings <$ sequence_ loaded)
  where
    settings = hardened (tlsSettingsSni (uncurry credentialsOrNone . pairFor))
    defaultPair = (defaultCert, defaultKey)
    pairs = Map.fromList
      [(T.toLower domain, (cert, key)) | (domain, cert, key) <- domains]
    pairFor hostname = fromMaybe defaultPair $
      hostname >>= \name -> Map.lookup (T.toLower (T.pack name)) pairs

hardened :: TLSSettings -> TLSSettings
hardened settings = settings
  { tlsAllowedVersions = [TLS.TLS13, TLS.TLS12]
  , tlsCiphers = strongCipherSuites
  , onInsecure = DenyInsecure httpsRequiredMessage
  }

loadPair
  :: FilePath -> FilePath -> IO (Either CertificateError TLS.Credential)
loadPair certFile keyFile = do
  certExists <- doesFileExist certFile
  keyExists  <- doesFileExist keyFile
  if not certExists
    then pure (Left (CertFileNotFound certFile))
    else if not keyExists
      then pure (Left (KeyFileNotFound keyFile))
      else do
        result <- try $ TLS.credentialLoadX509 certFile keyFile
        pure $ case result of
          Left (err :: SomeException) ->
            Left (InvalidCertificate certFile (show err))
          Right (Left err) ->
            Left (InvalidKey keyFile err)
          Right (Right (CertificateChain [], _)) ->
            Left (InvalidCertificate certFile "no certificate found")
          Right (Right credential@(CertificateChain (leaf : _), key))
            | not (canSign key) ->
                Left (InvalidKey keyFile
                  "is not an RSA, P-256, Ed25519 or Ed448 key")
            | not (certPubKey (getCertificate leaf) `belongsTo` key) ->
                Left (InvalidKey keyFile ("does not belong to " <> certFile))
            | otherwise ->
                Right credential

canSign :: PrivKey -> Bool
canSign key = case key of
  PrivKeyRSA _     -> True
  PrivKeyEC ecKey  -> ecPrivKeyCurveName ecKey == Just ECC.SEC_p256r1
  PrivKeyEd25519 _ -> True
  PrivKeyEd448 _   -> True
  _                -> False

belongsTo :: PubKey -> PrivKey -> Bool
belongsTo (PubKeyRSA public) (PrivKeyRSA key) = RSA.private_pub key == public
belongsTo (PubKeyEC public) (PrivKeyEC key) = case ecPrivKeyCurve key of
  Nothing    -> False
  Just curve -> pubkeyEC_pub public `elem`
    pointEncodings curve (ECC.generateQ curve (privkeyEC_priv key))
belongsTo (PubKeyEd25519 public) (PrivKeyEd25519 key) =
  Ed25519.toPublic key == public
belongsTo (PubKeyEd448 public) (PrivKeyEd448 key) = Ed448.toPublic key == public
belongsTo _ _ = False

pointEncodings :: ECC.Curve -> ECC.Point -> [SerializedPoint]
pointEncodings _ ECC.PointO = []
pointEncodings curve (ECC.Point x y) = map SerializedPoint
  [ BS.cons fullPointTag (coordinate x <> coordinate y)
  , BS.cons (if even y then evenPointTag else oddPointTag) (coordinate x)
  ]
  where
    coordinate = i2ospOf_ $
      (ECC.curveSizeBits curve + bitsPerByte - 1) `div` bitsPerByte

credentialsOrNone :: FilePath -> FilePath -> IO TLS.Credentials
credentialsOrNone certFile keyFile = do
  result <- TLS.credentialLoadX509 certFile keyFile
  case result of
    Left err -> do
      hPutStrLn stderr $
        "TLS: failed to load credential at "
        <> certFile <> " (" <> err <> "); SNI handler returns empty credentials"
      pure (TLS.Credentials [])
    Right credential ->
      pure (TLS.Credentials [credential])

strongCipherSuites :: [TLS.Cipher]
strongCipherSuites =
  [ Cipher.cipher13_AES_128_GCM_SHA256
  , Cipher.cipher13_AES_256_GCM_SHA384
  , Cipher.cipher13_CHACHA20_POLY1305_SHA256
  , Cipher.cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  , Cipher.cipher_ECDHE_RSA_WITH_AES_256_GCM_SHA384
  , Cipher.cipher_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
  , Cipher.cipher_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  , Cipher.cipher_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
  , Cipher.cipher_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
  ]
