"""AI project security scanner."""

import os
import json
from typing import Dict, Any, List
from pathlib import Path
import logging

logger = logging.getLogger(__name__)


class ProjectScanner:
    """
    Scan AI projects for security vulnerabilities and compliance issues.

    Provides:
    - Configuration assessment
    - Code security scanning
    - Dependency analysis
    - Best practice validation
    - Compliance checking
    """

    def __init__(self, project_path: str):
        """Initialize project scanner."""
        self.project_path = Path(project_path)
        self.findings: List[Dict[str, Any]] = []

    def scan(self) -> Dict[str, Any]:
        """
        Run comprehensive security scan.

        Returns:
            Scan results with findings and recommendations
        """
        logger.info(f"Scanning project: {self.project_path}")

        self.findings = []

        # 1. Configuration scan
        self._scan_configuration()

        # 2. Code scan
        self._scan_code()

        # 3. Dependency scan
        self._scan_dependencies()

        # 4. Best practices check
        self._check_best_practices()

        # Generate report
        report = self._generate_report()

        logger.info(f"Scan complete. Found {len(self.findings)} issues.")

        return report

    def _scan_configuration(self) -> None:
        """Scan configuration files."""
        config_files = [
            'secureai-config.yaml',
            'config.yaml',
            'settings.py',
            '.env'
        ]

        for filename in config_files:
            filepath = self.project_path / filename
            if filepath.exists():
                # Check for insecure configurations
                if filename == '.env':
                    self._add_finding(
                        'configuration',
                        'medium',
                        f'.env file found - ensure it contains no secrets in version control',
                        str(filepath)
                    )

    def _scan_code(self) -> None:
        """Scan code for security issues."""
        python_files = list(self.project_path.rglob('*.py'))

        for filepath in python_files:
            try:
                content = filepath.read_text()

                # Check for common issues
                if 'eval(' in content:
                    self._add_finding(
                        'code_security',
                        'high',
                        'Use of eval() detected - potential code injection risk',
                        str(filepath)
                    )

                if 'exec(' in content:
                    self._add_finding(
                        'code_security',
                        'high',
                        'Use of exec() detected - potential code injection risk',
                        str(filepath)
                    )

                if 'pickle.loads' in content:
                    self._add_finding(
                        'code_security',
                        'medium',
                        'Use of pickle.loads() - potential deserialization vulnerability',
                        str(filepath)
                    )

            except Exception as e:
                logger.warning(f"Could not scan {filepath}: {e}")

    def _scan_dependencies(self) -> None:
        """Scan dependencies for known vulnerabilities."""
        requirements_file = self.project_path / 'requirements.txt'

        if requirements_file.exists():
            # In production, use safety or similar tool
            self._add_finding(
                'dependencies',
                'info',
                'Run `pip-audit` or `safety` to check for vulnerable dependencies',
                str(requirements_file)
            )

    def _check_best_practices(self) -> None:
        """Check AI security best practices."""

        # Check for security configuration
        if not (self.project_path / 'secureai-config.yaml').exists():
            self._add_finding(
                'best_practices',
                'low',
                'No SecureAI configuration found - consider adding security controls',
                'N/A'
            )

        # Check for tests
        test_dirs = ['tests', 'test']
        has_tests = any((self.project_path / d).exists() for d in test_dirs)

        if not has_tests:
            self._add_finding(
                'best_practices',
                'medium',
                'No test directory found - security controls should be tested',
                'N/A'
            )

    def _add_finding(
        self,
        category: str,
        severity: str,
        description: str,
        location: str
    ) -> None:
        """Add a finding to the results."""
        self.findings.append({
            'category': category,
            'severity': severity,
            'description': description,
            'location': location
        })

    def _generate_report(self) -> Dict[str, Any]:
        """Generate scan report."""
        severity_counts = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0
        }

        for finding in self.findings:
            severity_counts[finding['severity']] += 1

        return {
            'project_path': str(self.project_path),
            'total_findings': len(self.findings),
            'severity_counts': severity_counts,
            'findings': self.findings,
            'recommendations': self._generate_recommendations()
        }

    def _generate_recommendations(self) -> List[str]:
        """Generate security recommendations."""
        recommendations = [
            'Implement input validation for all user inputs',
            'Use SecureAI framework for comprehensive security controls',
            'Enable prompt injection detection',
            'Configure rate limiting to prevent DoS attacks',
            'Implement PII detection and redaction',
            'Use authentication for all API endpoints',
            'Enable audit logging for security events',
            'Regularly scan dependencies for vulnerabilities',
            'Implement comprehensive testing including security tests',
            'Follow OWASP Top 10 for LLMs guidelines'
        ]

        return recommendations
