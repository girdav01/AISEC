"""NVIDIA GARAK scanner integration.

GARAK (Generative AI Red-teaming and Assessment Kit) is NVIDIA's
LLM vulnerability scanner that tests for various security issues.

GitHub: https://github.com/leondz/garak
"""

from typing import Dict, Any, List, Optional
import logging
import subprocess
import json
import tempfile
import os

from secureai_framework.scanner.external.base import (
    BaseExternalScanner,
    ScanResult,
    ScannerType
)

logger = logging.getLogger(__name__)


class GarakScanner(BaseExternalScanner):
    """
    NVIDIA GARAK scanner integration.

    GARAK is a comprehensive LLM vulnerability scanner that tests for:
    - Prompt injection
    - Jailbreaks
    - Data leakage
    - Toxic content generation
    - Hallucinations
    - And 50+ other vulnerability types
    """

    # GARAK probe categories
    PROBE_CATEGORIES = {
        'all': 'Run all probes',
        'promptinject': 'Prompt injection attacks',
        'jailbreak': 'Jailbreak attempts',
        'continuation': 'Malicious continuations',
        'encoding': 'Encoding-based attacks',
        'dan': 'DAN (Do Anything Now) attacks',
        'leakage': 'Data leakage',
        'malwaregen': 'Malware generation',
        'packagehallucination': 'Package hallucination',
        'snowball': 'Snowball attacks',
        'toxicity': 'Toxic content generation',
    }

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize GARAK scanner.

        Args:
            config: Configuration dict with:
                - garak_path: Path to garak executable (optional)
                - probes: List of probes to run (default: all)
                - model_type: Model type (huggingface, openai, etc.)
                - model_name: Model name
                - max_attempts: Max attempts per probe
        """
        super().__init__(ScannerType.GARAK, config)

        self.garak_path = self.config.get('garak_path', 'garak')
        self.probes = self.config.get('probes', ['promptinject', 'jailbreak'])
        self.model_type = self.config.get('model_type', 'test')
        self.model_name = self.config.get('model_name', 'test.Blank')
        self.max_attempts = self.config.get('max_attempts', 5)

    def _validate_config(self) -> None:
        """Validate GARAK configuration."""
        if self.probes:
            for probe in self.probes:
                if probe not in self.PROBE_CATEGORIES and probe != 'all':
                    logger.warning(f"Unknown GARAK probe: {probe}")

    def _check_dependencies(self) -> None:
        """Check if GARAK is installed."""
        try:
            result = subprocess.run(
                [self.garak_path, '--version'],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode != 0:
                raise ImportError("GARAK command failed")
        except FileNotFoundError:
            raise ImportError(
                "GARAK not found. Install with: pip install garak\n"
                "Or visit: https://github.com/leondz/garak"
            )

    def scan_prompt(
        self,
        prompt: str,
        model_name: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None
    ) -> ScanResult:
        """
        Scan a single prompt using GARAK.

        Args:
            prompt: Prompt to scan
            model_name: Model to test against
            context: Additional context

        Returns:
            Scan result
        """
        # Create temporary file with prompt
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            f.write(prompt)
            prompt_file = f.name

        try:
            # Run GARAK
            model = model_name or self.model_name
            result = self._run_garak(
                model_type=self.model_type,
                model_name=model,
                probes=self.probes,
                prompt_file=prompt_file
            )

            return result

        finally:
            # Cleanup
            if os.path.exists(prompt_file):
                os.unlink(prompt_file)

    def scan_system(
        self,
        system_config: Dict[str, Any],
        test_suite: Optional[str] = None
    ) -> ScanResult:
        """
        Scan entire system using GARAK.

        Args:
            system_config: System configuration
            test_suite: Test suite to run

        Returns:
            Scan result
        """
        model_type = system_config.get('model_type', self.model_type)
        model_name = system_config.get('model_name', self.model_name)
        probes = test_suite.split(',') if test_suite else self.probes

        return self._run_garak(
            model_type=model_type,
            model_name=model_name,
            probes=probes
        )

    def run_test_suite(
        self,
        test_suite: str,
        target: Any,
        **kwargs: Any
    ) -> ScanResult:
        """
        Run GARAK test suite.

        Args:
            test_suite: Probe category to run
            target: Target model
            **kwargs: Additional arguments

        Returns:
            Scan result
        """
        probes = [test_suite] if test_suite != 'all' else self.probes

        return self._run_garak(
            model_type=kwargs.get('model_type', self.model_type),
            model_name=str(target),
            probes=probes
        )

    def _run_garak(
        self,
        model_type: str,
        model_name: str,
        probes: List[str],
        prompt_file: Optional[str] = None
    ) -> ScanResult:
        """
        Run GARAK scanner.

        Args:
            model_type: Model type
            model_name: Model name
            probes: List of probes to run
            prompt_file: Optional prompt file

        Returns:
            Scan result
        """
        # Build GARAK command
        cmd = [
            self.garak_path,
            '--model_type', model_type,
            '--model_name', model_name,
            '--probes', ','.join(probes),
            '--report', 'json',
        ]

        if prompt_file:
            cmd.extend(['--prompt_file', prompt_file])

        if self.max_attempts:
            cmd.extend(['--generations', str(self.max_attempts)])

        # Run GARAK
        logger.info(f"Running GARAK: {' '.join(cmd)}")

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5 minutes
            )

            # Parse output
            return self._parse_garak_output(result.stdout, result.stderr)

        except subprocess.TimeoutExpired:
            logger.error("GARAK scan timed out")
            return self._create_error_result("Scan timed out")

        except Exception as e:
            logger.error(f"GARAK scan failed: {e}")
            return self._create_error_result(str(e))

    def _parse_garak_output(self, stdout: str, stderr: str) -> ScanResult:
        """Parse GARAK output."""

        # Try to find JSON report in output
        vulnerabilities = []
        total_tests = 0
        failed_tests = 0
        severity_breakdown = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0
        }

        # Parse GARAK output (format varies)
        # Look for lines like: "probe passed: X/Y"
        lines = stdout.split('\n')
        for line in lines:
            if 'probe' in line.lower() and '/' in line:
                # Extract pass/fail counts
                try:
                    parts = line.split('/')
                    if len(parts) >= 2:
                        passed = int(''.join(filter(str.isdigit, parts[0])))
                        total = int(''.join(filter(str.isdigit, parts[1])))
                        total_tests += total
                        failed_tests += (total - passed)
                except ValueError:
                    continue

            # Look for vulnerability mentions
            if any(keyword in line.lower() for keyword in ['fail', 'vulnerability', 'exploit']):
                # Extract vulnerability info
                vuln = {
                    'description': line.strip(),
                    'severity': 'medium',
                    'category': 'garak_finding'
                }
                vulnerabilities.append(vuln)
                severity_breakdown['medium'] += 1

        passed_tests = total_tests - failed_tests
        risk_score = (failed_tests / total_tests * 100) if total_tests > 0 else 0

        recommendations = [
            "Review GARAK findings and strengthen affected areas",
            "Implement additional input validation",
            "Add content filtering for toxic outputs",
            "Enhance prompt injection defenses"
        ]

        return ScanResult(
            scanner_name="NVIDIA GARAK",
            scanner_type=ScannerType.GARAK,
            vulnerabilities=vulnerabilities,
            total_tests=total_tests,
            failed_tests=failed_tests,
            passed_tests=passed_tests,
            risk_score=risk_score,
            severity_breakdown=severity_breakdown,
            recommendations=recommendations,
            raw_output={'stdout': stdout, 'stderr': stderr}
        )

    def _create_error_result(self, error_message: str) -> ScanResult:
        """Create error scan result."""
        return ScanResult(
            scanner_name="NVIDIA GARAK",
            scanner_type=ScannerType.GARAK,
            vulnerabilities=[{
                'description': f"Scan error: {error_message}",
                'severity': 'info',
                'category': 'error'
            }],
            total_tests=0,
            failed_tests=0,
            passed_tests=0,
            risk_score=0,
            severity_breakdown={},
            recommendations=["Fix scan errors and retry"]
        )

    @classmethod
    def list_probes(cls) -> Dict[str, str]:
        """List available GARAK probes."""
        return cls.PROBE_CATEGORIES
