"""
©AngelaMos | 2026
__init__.py

ML package with autoencoder, classifier training, ONNX
export, data loading, experiment tracking, and validation

MLflow reports every training to its makers over the internet,
with the operating system, the version of Python, and an ID of
the installation. This package turns that off before one of its
modules can import MLflow. Setting MLFLOW_DISABLE_TELEMETRY to
false in the environment allows it

Connects to:
  ml/experiment - imports MLflow
"""

import os


os.environ.setdefault("MLFLOW_DISABLE_TELEMETRY", "true")
