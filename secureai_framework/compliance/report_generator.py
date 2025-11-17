"""Compliance report generation."""

from typing import Dict, Any, List
from datetime import datetime
import json
import logging

logger = logging.getLogger(__name__)


class ComplianceReportGenerator:
    """
    Generate compliance reports for various frameworks.

    Supports:
    - ISO 42001 - AI Management Systems
    - NIST AI Risk Management Framework
    - OWASP Top 10 for LLMs
    - CSA AI Controls Matrix
    """

    def __init__(self, system_config: Dict[str, Any], scan_results: Optional[Dict[str, Any]] = None):
        """
        Initialize report generator.

        Args:
            system_config: System security configuration
            scan_results: Security scan results
        """
        self.system_config = system_config
        self.scan_results = scan_results or {}
        self.timestamp = datetime.utcnow()

    def generate_report(self, framework: str, output_format: str = "json") -> str:
        """
        Generate compliance report.

        Args:
            framework: Framework name (iso42001, nist-ai-rmf, owasp-top10, csa)
            output_format: Output format (json, pdf, html)

        Returns:
            Report content
        """
        if framework == "iso42001":
            from secureai_framework.compliance.frameworks import ISO42001Reporter
            reporter = ISO42001Reporter(self.system_config, self.scan_results)

        elif framework == "nist-ai-rmf":
            from secureai_framework.compliance.frameworks import NISTAIRMFReporter
            reporter = NISTAIRMFReporter(self.system_config, self.scan_results)

        elif framework == "owasp-top10":
            from secureai_framework.compliance.frameworks import OWASPTop10Reporter
            reporter = OWASPTop10Reporter(self.system_config, self.scan_results)

        elif framework == "csa":
            from secureai_framework.compliance.frameworks import CSAAIReporter
            reporter = CSAAIReporter(self.system_config, self.scan_results)

        else:
            raise ValueError(f"Unknown framework: {framework}")

        report_data = reporter.generate()

        if output_format == "json":
            return json.dumps(report_data, indent=2)

        elif output_format == "html":
            return self._generate_html(report_data)

        elif output_format == "pdf":
            # In production, use ReportLab or similar
            return f"PDF generation not implemented. JSON: {json.dumps(report_data, indent=2)}"

        else:
            raise ValueError(f"Unknown output format: {output_format}")

    def _generate_html(self, report_data: Dict[str, Any]) -> str:
        """Generate HTML report."""
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Compliance Report - {report_data.get('framework', 'Unknown')}</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                h1 {{ color: #333; }}
                .section {{ margin: 20px 0; }}
                .control {{ padding: 10px; margin: 5px 0; border-left: 3px solid #007bff; }}
                .compliant {{ border-color: #28a745; }}
                .non-compliant {{ border-color: #dc3545; }}
            </style>
        </head>
        <body>
            <h1>{report_data.get('framework', 'Compliance Report')}</h1>
            <p>Generated: {report_data.get('timestamp', 'N/A')}</p>
            <div class="section">
                <h2>Summary</h2>
                <p>Compliance Score: {report_data.get('compliance_score', 0)}%</p>
            </div>
            <div class="section">
                <h2>Controls</h2>
                {self._render_controls_html(report_data.get('controls', []))}
            </div>
        </body>
        </html>
        """
        return html

    def _render_controls_html(self, controls: List[Dict]) -> str:
        """Render controls as HTML."""
        html = ""
        for control in controls:
            status_class = "compliant" if control.get('compliant') else "non-compliant"
            html += f"""
            <div class="control {status_class}">
                <strong>{control.get('id')}: {control.get('name')}</strong>
                <p>{control.get('description')}</p>
                <p>Status: {'✓ Compliant' if control.get('compliant') else '✗ Non-compliant'}</p>
            </div>
            """
        return html
