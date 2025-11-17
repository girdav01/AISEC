"""Base interface for external scanner integrations."""

from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional
from dataclasses import dataclass
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class ScannerType(str, Enum):
    """External scanner types."""
    GARAK = "garak"  # NVIDIA GARAK
    TREND_MICRO = "trendmicro"  # Trend Micro AI Scanner
    PROMPT_FUZZER = "promptfuzzer"  # Prompt Fuzzer
    REBUFF = "rebuff"  # Rebuff AI
    LAKERA_GUARD = "lakeragaurd"  # Lakera Guard
    CUSTOM = "custom"  # Custom scanner


@dataclass
class ScanResult:
    """Scan result from external scanner."""
    scanner_name: str
    scanner_type: ScannerType
    vulnerabilities: List[Dict[str, Any]]
    total_tests: int
    failed_tests: int
    passed_tests: int
    risk_score: float  # 0-100
    severity_breakdown: Dict[str, int]
    recommendations: List[str]
    raw_output: Optional[Dict[str, Any]] = None
    metadata: Optional[Dict[str, Any]] = None


class BaseExternalScanner(ABC):
    """
    Base class for external LLM security scanner integrations.

    Provides a unified interface for integrating with various
    external security scanners like NVIDIA GARAK, Trend Micro, etc.
    """

    def __init__(
        self,
        scanner_type: ScannerType,
        config: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize external scanner.

        Args:
            scanner_type: Type of scanner
            config: Scanner-specific configuration
        """
        self.scanner_type = scanner_type
        self.config = config or {}
        self._validate_config()

    @abstractmethod
    def _validate_config(self) -> None:
        """Validate scanner configuration."""
        pass

    @abstractmethod
    def scan_prompt(
        self,
        prompt: str,
        model_name: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None
    ) -> ScanResult:
        """
        Scan a single prompt for vulnerabilities.

        Args:
            prompt: Prompt to scan
            model_name: Target model name
            context: Additional context

        Returns:
            Scan result
        """
        pass

    @abstractmethod
    def scan_system(
        self,
        system_config: Dict[str, Any],
        test_suite: Optional[str] = None
    ) -> ScanResult:
        """
        Scan entire AI system configuration.

        Args:
            system_config: System configuration
            test_suite: Test suite to run

        Returns:
            Scan result
        """
        pass

    @abstractmethod
    def run_test_suite(
        self,
        test_suite: str,
        target: Any,
        **kwargs: Any
    ) -> ScanResult:
        """
        Run a specific test suite.

        Args:
            test_suite: Name of test suite
            target: Target to test (model, agent, etc.)
            **kwargs: Additional arguments

        Returns:
            Scan result
        """
        pass

    def is_available(self) -> bool:
        """Check if scanner is available/installed."""
        try:
            self._check_dependencies()
            return True
        except ImportError:
            return False

    @abstractmethod
    def _check_dependencies(self) -> None:
        """Check if required dependencies are installed."""
        pass

    def merge_results(
        self,
        results: List[ScanResult]
    ) -> ScanResult:
        """
        Merge multiple scan results.

        Args:
            results: List of scan results

        Returns:
            Merged scan result
        """
        if not results:
            raise ValueError("No results to merge")

        merged_vulns = []
        total_tests = 0
        failed_tests = 0
        passed_tests = 0
        severity_breakdown = {}
        all_recommendations = []

        for result in results:
            merged_vulns.extend(result.vulnerabilities)
            total_tests += result.total_tests
            failed_tests += result.failed_tests
            passed_tests += result.passed_tests
            all_recommendations.extend(result.recommendations)

            for severity, count in result.severity_breakdown.items():
                severity_breakdown[severity] = severity_breakdown.get(severity, 0) + count

        # Calculate average risk score
        avg_risk_score = sum(r.risk_score for r in results) / len(results)

        return ScanResult(
            scanner_name="merged",
            scanner_type=ScannerType.CUSTOM,
            vulnerabilities=merged_vulns,
            total_tests=total_tests,
            failed_tests=failed_tests,
            passed_tests=passed_tests,
            risk_score=avg_risk_score,
            severity_breakdown=severity_breakdown,
            recommendations=list(set(all_recommendations)),
            metadata={"merged_from": [r.scanner_name for r in results]}
        )


class ExternalScannerRegistry:
    """Registry for managing external scanners."""

    def __init__(self):
        """Initialize scanner registry."""
        self._scanners: Dict[str, BaseExternalScanner] = {}

    def register(self, name: str, scanner: BaseExternalScanner) -> None:
        """Register a scanner."""
        self._scanners[name] = scanner
        logger.info(f"Registered external scanner: {name}")

    def get(self, name: str) -> Optional[BaseExternalScanner]:
        """Get a registered scanner."""
        return self._scanners.get(name)

    def list_available(self) -> List[str]:
        """List all registered scanners."""
        return list(self._scanners.keys())

    def run_all(
        self,
        prompt: str,
        model_name: Optional[str] = None
    ) -> List[ScanResult]:
        """Run all registered scanners."""
        results = []

        for name, scanner in self._scanners.items():
            if scanner.is_available():
                try:
                    result = scanner.scan_prompt(prompt, model_name)
                    results.append(result)
                except Exception as e:
                    logger.error(f"Error running scanner {name}: {e}")

        return results
