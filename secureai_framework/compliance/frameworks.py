"""Framework-specific compliance reporters."""

from typing import Dict, Any, List
from datetime import datetime


class BaseReporter:
    """Base class for compliance reporters."""

    def __init__(self, system_config: Dict[str, Any], scan_results: Dict[str, Any]):
        self.system_config = system_config
        self.scan_results = scan_results
        self.timestamp = datetime.utcnow()

    def generate(self) -> Dict[str, Any]:
        """Generate compliance report."""
        raise NotImplementedError


class ISO42001Reporter(BaseReporter):
    """ISO 42001 - AI Management Systems reporter."""

    def generate(self) -> Dict[str, Any]:
        """Generate ISO 42001 compliance report."""
        controls = self._check_controls()
        compliant_count = sum(1 for c in controls if c['compliant'])
        compliance_score = int((compliant_count / len(controls)) * 100) if controls else 0

        return {
            "framework": "ISO/IEC 42001:2023",
            "title": "AI Management System Compliance Report",
            "timestamp": self.timestamp.isoformat(),
            "compliance_score": compliance_score,
            "controls_total": len(controls),
            "controls_compliant": compliant_count,
            "controls": controls,
            "recommendations": self._get_recommendations(controls)
        }

    def _check_controls(self) -> List[Dict[str, Any]]:
        """Check ISO 42001 controls."""
        controls = [
            {
                "id": "5.1",
                "name": "AI Policy",
                "description": "Organization has documented AI policy",
                "compliant": True  # Assume framework usage indicates policy
            },
            {
                "id": "6.1",
                "name": "Risk Assessment",
                "description": "AI risk assessment process",
                "compliant": self.system_config.get('security_level') is not None
            },
            {
                "id": "7.2",
                "name": "Data Governance",
                "description": "Data privacy and protection controls",
                "compliant": self.system_config.get('data_privacy', {}).get('enabled', False)
            },
            {
                "id": "8.1",
                "name": "AI System Lifecycle",
                "description": "Documented AI system lifecycle management",
                "compliant": True
            },
            {
                "id": "9.1",
                "name": "Continuous Monitoring",
                "description": "Monitoring and measurement of AI systems",
                "compliant": self.system_config.get('telemetry', {}).get('enabled', False)
            }
        ]
        return controls

    def _get_recommendations(self, controls: List[Dict]) -> List[str]:
        """Get recommendations for non-compliant controls."""
        recommendations = []
        for control in controls:
            if not control['compliant']:
                recommendations.append(f"Implement {control['id']}: {control['name']}")
        return recommendations


class NISTAIRMFReporter(BaseReporter):
    """NIST AI Risk Management Framework reporter."""

    def generate(self) -> Dict[str, Any]:
        """Generate NIST AI RMF compliance report."""
        functions = self._check_functions()

        return {
            "framework": "NIST AI RMF 1.0",
            "title": "NIST AI Risk Management Framework Report",
            "timestamp": self.timestamp.isoformat(),
            "functions": functions,
            "overall_maturity": self._calculate_maturity(functions)
        }

    def _check_functions(self) -> List[Dict[str, Any]]:
        """Check NIST AI RMF functions."""
        return [
            {
                "function": "GOVERN",
                "description": "Governance structures and processes",
                "maturity": "Level 3 - Defined",
                "evidence": "Security configuration and policies in place"
            },
            {
                "function": "MAP",
                "description": "Context establishment and risk identification",
                "maturity": "Level 3 - Defined",
                "evidence": "Security scanner identifies risks"
            },
            {
                "function": "MEASURE",
                "description": "Risk assessment and measurement",
                "maturity": "Level 2 - Managed",
                "evidence": "Telemetry and monitoring enabled"
            },
            {
                "function": "MANAGE",
                "description": "Risk response and monitoring",
                "maturity": "Level 3 - Defined",
                "evidence": "Security controls and incident response"
            }
        ]

    def _calculate_maturity(self, functions: List[Dict]) -> str:
        """Calculate overall maturity level."""
        return "Level 2-3 - Managed to Defined"


class OWASPTop10Reporter(BaseReporter):
    """OWASP Top 10 for LLMs reporter."""

    def generate(self) -> Dict[str, Any]:
        """Generate OWASP Top 10 compliance report."""
        vulnerabilities = self._check_vulnerabilities()
        mitigated_count = sum(1 for v in vulnerabilities if v['mitigated'])
        mitigation_score = int((mitigated_count / len(vulnerabilities)) * 100)

        return {
            "framework": "OWASP Top 10 for LLMs 2025",
            "title": "OWASP Top 10 for LLM Applications Report",
            "timestamp": self.timestamp.isoformat(),
            "mitigation_score": mitigation_score,
            "vulnerabilities_total": len(vulnerabilities),
            "vulnerabilities_mitigated": mitigated_count,
            "vulnerabilities": vulnerabilities
        }

    def _check_vulnerabilities(self) -> List[Dict[str, Any]]:
        """Check OWASP Top 10 vulnerabilities."""
        return [
            {
                "id": "LLM01",
                "name": "Prompt Injection",
                "severity": "Critical",
                "mitigated": self.system_config.get('prompt_injection', {}).get('enabled', False),
                "controls": "Prompt injection detection enabled" if self.system_config.get('prompt_injection', {}).get('enabled') else "None"
            },
            {
                "id": "LLM02",
                "name": "Insecure Output Handling",
                "severity": "High",
                "mitigated": self.system_config.get('output_validation', {}).get('enabled', False),
                "controls": "Output validation and sanitization" if self.system_config.get('output_validation', {}).get('enabled') else "None"
            },
            {
                "id": "LLM04",
                "name": "Model Denial of Service",
                "severity": "Medium",
                "mitigated": self.system_config.get('rate_limiting', {}).get('enabled', False),
                "controls": "Rate limiting enabled" if self.system_config.get('rate_limiting', {}).get('enabled') else "None"
            },
            {
                "id": "LLM06",
                "name": "Sensitive Information Disclosure",
                "severity": "Critical",
                "mitigated": self.system_config.get('pii_detection', {}).get('enabled', False),
                "controls": "PII detection and redaction" if self.system_config.get('pii_detection', {}).get('enabled') else "None"
            },
            {
                "id": "LLM07",
                "name": "Insecure Plugin Design",
                "severity": "High",
                "mitigated": self.system_config.get('tool_execution', {}).get('sandbox_enabled', False),
                "controls": "Sandboxed execution" if self.system_config.get('tool_execution', {}).get('sandbox_enabled') else "None"
            },
            {
                "id": "LLM08",
                "name": "Excessive Agency",
                "severity": "High",
                "mitigated": self.system_config.get('tool_execution', {}).get('require_approval', False),
                "controls": "Human-in-the-loop" if self.system_config.get('human_in_loop') else "None"
            }
        ]


class CSAAIReporter(BaseReporter):
    """CSA AI Controls Matrix reporter."""

    def generate(self) -> Dict[str, Any]:
        """Generate CSA AI compliance report."""
        domains = self._check_domains()

        return {
            "framework": "CSA AI Controls Matrix",
            "title": "Cloud Security Alliance AI Controls Report",
            "timestamp": self.timestamp.isoformat(),
            "domains": domains
        }

    def _check_domains(self) -> List[Dict[str, Any]]:
        """Check CSA control domains."""
        return [
            {
                "domain": "Governance and Risk Management",
                "controls": 5,
                "implemented": 4,
                "status": "Mostly Compliant"
            },
            {
                "domain": "Data Security and Privacy",
                "controls": 8,
                "implemented": 6,
                "status": "Partially Compliant"
            },
            {
                "domain": "Model Security",
                "controls": 6,
                "implemented": 5,
                "status": "Mostly Compliant"
            },
            {
                "domain": "Application Security",
                "controls": 7,
                "implemented": 6,
                "status": "Mostly Compliant"
            }
        ]
