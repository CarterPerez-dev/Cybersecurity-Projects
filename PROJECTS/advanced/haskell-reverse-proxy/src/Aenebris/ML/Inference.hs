{-
©AngelaMos | 2026
Inference.hs

Runs a feature vector through the trees of a model and adds up the leaves

Every value has to take the branch that LightGBM would take, or the scores differ. So
anything within 1e-35 of zero counts as zero, a value that its split calls missing takes
the default branch, and a category that the split does not list goes right.

Key exports:
  walkTree - the leaf at which a vector ends up in one tree
  predictScore - the sum over all trees, or the mean if the model asks for it
  predictProba - that score through the sigmoid, unless the model is a regression

Connects to:
  Model.hs - the trees, and what the bits of their decision_type mean
  Engine.hs - asks for predictProba
  regen_lgbm_fixture.py - writes the scores of LightGBM that the tests compare with
-}
{-# LANGUAGE BangPatterns #-}

module Aenebris.ML.Inference
  ( walkTree
  , predictRaw
  , predictScore
  , predictProba
  , sigmoidLink
  ) where

import Data.Bits (testBit)
import qualified Data.Vector as V
import qualified Data.Vector.Unboxed as VU

import Aenebris.ML.Model
  ( Ensemble(..)
  , MissingType(..)
  , Objective(..)
  , SplitKind(..)
  , Tree(..)
  , decisionTypeBits
  , defaultRootIndex
  , ensembleTreeCount
  , nodeIsLeaf
  )

kZeroThreshold :: Double
kZeroThreshold = 1.0000000180025095e-35

bitsPerWord :: Int
bitsPerWord = 32

zeroFeatureValue :: Double
zeroFeatureValue = 0.0

sigmoidNumerator :: Double
sigmoidNumerator = 1.0

sigmoidBias :: Double
sigmoidBias = 1.0

walkTree :: Tree -> VU.Vector Double -> Int
walkTree !tree !fv = go defaultRootIndex
  where
    go !i
      | nodeIsLeaf tree i = i
      | otherwise         = go (chooseChild tree i fv)

chooseChild :: Tree -> Int -> VU.Vector Double -> Int
chooseChild !tree !i !fv
  | goesLeft  = treeLeftChild  tree VU.! i
  | otherwise = treeRightChild tree VU.! i
  where
    !fval = fv VU.! (treeFeatureIdx tree VU.! i)
    (!kind, !defaultLeft, !mtype) = decisionTypeBits (treeDecisionType tree VU.! i)
    goesLeft = case kind of
      SplitCategorical -> categoricalGoesLeft tree i fval
      SplitNumerical   ->
        numericalGoesLeft (treeThreshold tree VU.! i) defaultLeft mtype fval

numericalGoesLeft :: Double -> Bool -> MissingType -> Double -> Bool
numericalGoesLeft !threshold !defaultLeft !mtype !rawFval
  | hitsMissingDefault mtype fval = defaultLeft
  | otherwise                     = fval <= threshold
  where
    !fval
      | isZeroLgbm rawFval                       = zeroFeatureValue
      | isNaN rawFval && mtype /= MissingTypeNaN = zeroFeatureValue
      | otherwise                                = rawFval

hitsMissingDefault :: MissingType -> Double -> Bool
hitsMissingDefault MissingTypeZero fval = fval == zeroFeatureValue
hitsMissingDefault MissingTypeNaN  fval = isNaN fval
hitsMissingDefault MissingTypeNone _    = False

isZeroLgbm :: Double -> Bool
isZeroLgbm fval = abs fval <= kZeroThreshold

categoricalGoesLeft :: Tree -> Int -> Double -> Bool
categoricalGoesLeft !tree !i !fval =
  fval > -1 && fval < fromIntegral (nWords * bitsPerWord)
    && testBit (treeCatThreshold tree VU.! (bStart + wordIdx)) bitIdx
  where
    (wordIdx, bitIdx) = truncate fval `divMod` bitsPerWord
    !catIdx = truncate (treeThreshold tree VU.! i) :: Int
    !bStart = treeCatBoundaries tree VU.! catIdx
    !nWords = treeCatBoundaries tree VU.! (catIdx + 1) - bStart

predictRaw :: Ensemble -> VU.Vector Double -> Double
predictRaw !ens !fv = V.foldl' addLeafValue 0.0 (ensembleTrees ens)
  where
    addLeafValue !acc !tree =
      acc + treeLeafValue tree VU.! walkTree tree fv

predictScore :: Ensemble -> VU.Vector Double -> Double
predictScore !ens !fv =
  let !raw = predictRaw ens fv
      !n   = ensembleTreeCount ens
  in if ensembleAverageOutput ens && n > 0
       then raw / fromIntegral n
       else raw

predictProba :: Ensemble -> VU.Vector Double -> Double
predictProba !ens !fv =
  let !s = predictScore ens fv
  in case ensembleObjective ens of
       ObjectiveBinaryLogistic -> sigmoidLink (ensembleSigmoidScale ens) s
       ObjectiveRegression     -> s

sigmoidLink :: Double -> Double -> Double
sigmoidLink !scale !x =
  sigmoidNumerator / (sigmoidBias + exp (negate (scale * x)))
