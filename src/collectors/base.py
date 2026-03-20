"""
Base interface for OSINT source adapters.
"""
from abc import ABC, abstractmethod
from typing import List

from src.models import NormalizedRecord


class BaseCollector(ABC):
    """Abstract collector: fetch from one source and return normalized records."""

    @property
    @abstractmethod
    def source_name(self) -> str:
        """Identifier for this source (e.g. 'urlhaus', 'malwarebazaar')."""
        pass

    @abstractmethod
    def fetch(self, limit: int | None = None, **kwargs) -> List[NormalizedRecord]:
        """
        Fetch threat data and return normalized records.
        :param limit: optional max records to return
        :param kwargs: source-specific options
        :return: list of NormalizedRecord
        """
        pass
