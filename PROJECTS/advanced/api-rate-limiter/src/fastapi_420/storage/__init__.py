"""
ⒸAngelaMos | 2025
__init__.py

Storage subpackage with factory and union type

Defines the Storage type alias (MemoryStorage | RedisStorage)
for the two backends that come with the library. Provides
create_storage() which builds the right one from settings. The
rest of the library accepts every backend that has the methods
of the StorageBackend protocol in types.py.

Key exports:
  Storage - TypeAlias for MemoryStorage | RedisStorage
  create_storage() - factory that builds a storage backend

Connects to:
  base.py - re-exports BaseStorage
  memory.py - re-exports MemoryStorage
  redis_backend.py - re-exports RedisStorage
"""
from __future__ import annotations

from typing import TYPE_CHECKING, TypeAlias

from fastapi_420.storage.base import BaseStorage
from fastapi_420.storage.memory import MemoryStorage
from fastapi_420.storage.redis_backend import RedisStorage
from fastapi_420.types import StorageType

if TYPE_CHECKING:
    from fastapi_420.config import StorageSettings


Storage: TypeAlias = MemoryStorage | RedisStorage  # noqa: UP040


def create_storage(settings: StorageSettings) -> Storage:
    """
    Factory function to create appropriate storage backend.
    """
    if settings.REDIS_URL is not None:
        return RedisStorage.from_settings(settings)
    return MemoryStorage.from_settings(settings)


__all__ = [
    "BaseStorage",
    "MemoryStorage",
    "RedisStorage",
    "Storage",
    "StorageType",
    "create_storage",
]
