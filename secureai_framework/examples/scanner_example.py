"""Security scanner usage example."""

import json
from secureai_framework.scanner import ProjectScanner
from secureai_framework.compliance import ComplianceReportGenerator
from secureai_framework import SecurityConfig


def main():
    """Security scanner and compliance reporting example."""

    # 1. Scan a project for security issues
    print("="*60)
    print("SECURITY SCAN")
    print("="*60)

    scanner = ProjectScanner(project_path="./")
    results = scanner.scan()

    print(f"\nScan Results:")
    print(f"  Total Findings: {results['total_findings']}")
    print(f"\nSeverity Distribution:")
    for severity, count in results['severity_counts'].items():
        print(f"  {severity.upper()}: {count}")

    if results['findings']:
        print(f"\nTop Findings:")
        for finding in results['findings'][:5]:
            print(f"  [{finding['severity'].upper()}] {finding['description']}")
            print(f"    Location: {finding['location']}")

    print(f"\nRecommendations:")
    for i, rec in enumerate(results['recommendations'][:5], 1):
        print(f"  {i}. {rec}")

    # 2. Generate compliance reports
    print("\n" + "="*60)
    print("COMPLIANCE REPORTS")
    print("="*60)

    config = SecurityConfig()
    generator = ComplianceReportGenerator(
        system_config=config.model_dump(),
        scan_results=results
    )

    # Generate OWASP Top 10 report
    print("\n1. OWASP Top 10 for LLMs Report")
    owasp_report = generator.generate_report("owasp-top10", "json")
    owasp_data = json.loads(owasp_report)
    print(f"   Mitigation Score: {owasp_data['mitigation_score']}%")
    print(f"   Vulnerabilities Mitigated: {owasp_data['vulnerabilities_mitigated']}/{owasp_data['vulnerabilities_total']}")

    # Generate NIST AI RMF report
    print("\n2. NIST AI RMF Report")
    nist_report = generator.generate_report("nist-ai-rmf", "json")
    nist_data = json.loads(nist_report)
    print(f"   Overall Maturity: {nist_data['overall_maturity']}")

    # Generate ISO 42001 report
    print("\n3. ISO 42001 Report")
    iso_report = generator.generate_report("iso42001", "json")
    iso_data = json.loads(iso_report)
    print(f"   Compliance Score: {iso_data['compliance_score']}%")
    print(f"   Controls Compliant: {iso_data['controls_compliant']}/{iso_data['controls_total']}")

    # Generate CSA report
    print("\n4. CSA AI Controls Matrix Report")
    csa_report = generator.generate_report("csa", "json")
    csa_data = json.loads(csa_report)
    print(f"   Domains: {len(csa_data['domains'])}")

    # Save reports
    print("\n" + "="*60)
    print("Saving reports to files...")

    with open("owasp-top10-report.json", "w") as f:
        f.write(owasp_report)
    print("  ✓ owasp-top10-report.json")

    with open("nist-ai-rmf-report.json", "w") as f:
        f.write(nist_report)
    print("  ✓ nist-ai-rmf-report.json")

    with open("iso42001-report.json", "w") as f:
        f.write(iso_report)
    print("  ✓ iso42001-report.json")

    with open("csa-report.json", "w") as f:
        f.write(csa_report)
    print("  ✓ csa-report.json")

    print("\nReports generated successfully!")


if __name__ == "__main__":
    main()
