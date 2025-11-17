"""External scanner integrations."""

from secureai_framework.scanner.external.base import BaseExternalScanner
from secureai_framework.scanner.external.garak_adapter import GarakScanner
from secureai_framework.scanner.external.trendmicro_adapter import TrendMicroScanner

__all__ = [
    "BaseExternalScanner",
    "GarakScanner",
    "TrendMicroScanner",
]
