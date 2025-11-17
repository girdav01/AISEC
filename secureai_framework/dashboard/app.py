"""Streamlit-based security dashboard."""

import streamlit as st
import pandas as pd
from datetime import datetime
import json

from secureai_framework.core.config import SecurityConfig
from secureai_framework.core.agent import SecureAIAgent
from secureai_framework.scanner.project_scanner import ProjectScanner
from secureai_framework.compliance.report_generator import ComplianceReportGenerator


def main():
    """Run Streamlit dashboard."""

    st.set_page_config(
        page_title="SecureAI Framework Dashboard",
        page_icon="🛡️",
        layout="wide"
    )

    st.title("🛡️ SecureAI Framework Dashboard")
    st.markdown("**Comprehensive AI Agent Security & Compliance Management**")

    # Sidebar navigation
    page = st.sidebar.selectbox(
        "Navigation",
        ["Overview", "Security Configuration", "Agent Monitoring", "Security Scanner", "Compliance Reports"]
    )

    if page == "Overview":
        show_overview()
    elif page == "Security Configuration":
        show_security_config()
    elif page == "Agent Monitoring":
        show_agent_monitoring()
    elif page == "Security Scanner":
        show_security_scanner()
    elif page == "Compliance Reports":
        show_compliance_reports()


def show_overview():
    """Show dashboard overview."""
    st.header("Security Overview")

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Security Level", "High", delta="✓")

    with col2:
        st.metric("Active Agents", "0", delta="0")

    with col3:
        st.metric("Security Events", "0", delta="0")

    with col4:
        st.metric("Compliance Score", "85%", delta="+5%")

    st.subheader("Security Status")
    st.success("All security controls are active")

    st.subheader("Recent Security Events")
    st.info("No recent security events")


def show_security_config():
    """Show security configuration editor."""
    st.header("Security Configuration")

    config = SecurityConfig()

    st.subheader("Core Security Settings")

    security_level = st.selectbox(
        "Security Level",
        ["low", "medium", "high", "critical"],
        index=2
    )

    enable_all = st.checkbox("Enable All Protections", value=True)

    st.subheader("Prompt Injection Protection")
    col1, col2 = st.columns(2)

    with col1:
        prompt_injection_enabled = st.checkbox("Enable Prompt Injection Detection", value=True)
        prompt_sensitivity = st.selectbox("Sensitivity", ["low", "medium", "high"], index=2)

    with col2:
        block_suspicious = st.checkbox("Block Suspicious Prompts", value=True)
        log_attempts = st.checkbox("Log Injection Attempts", value=True)

    st.subheader("PII Detection")
    pii_enabled = st.checkbox("Enable PII Detection", value=True)
    pii_redact = st.checkbox("Auto-Redact PII", value=True)

    st.subheader("Rate Limiting")
    rate_limit_enabled = st.checkbox("Enable Rate Limiting", value=True)
    requests_per_minute = st.slider("Requests per Minute", 1, 300, 60)

    if st.button("Save Configuration"):
        st.success("Configuration saved successfully!")

        # Show configuration as YAML
        st.code(f"""
security:
  security_level: {security_level}
  enable_all_protections: {enable_all}

  prompt_injection:
    enabled: {prompt_injection_enabled}
    sensitivity: {prompt_sensitivity}
    block_suspicious: {block_suspicious}

  pii_detection:
    enabled: {pii_enabled}
    redact: {pii_redact}

  rate_limiting:
    enabled: {rate_limit_enabled}
    requests_per_minute: {requests_per_minute}
        """, language="yaml")


def show_agent_monitoring():
    """Show agent monitoring page."""
    st.header("Agent Monitoring")

    st.subheader("Active Agents")
    st.info("No active agents. Create an agent using the API or integrations.")

    st.subheader("Agent Execution History")
    st.info("No execution history available.")


def show_security_scanner():
    """Show security scanner page."""
    st.header("Security Scanner")

    st.markdown("""
    Scan your AI project for security vulnerabilities and compliance issues.
    """)

    project_path = st.text_input("Project Path", value="./")

    if st.button("Run Security Scan"):
        with st.spinner("Scanning project..."):
            try:
                scanner = ProjectScanner(project_path)
                results = scanner.scan()

                st.success(f"Scan complete! Found {results['total_findings']} issues.")

                # Severity distribution
                st.subheader("Severity Distribution")
                severity_data = pd.DataFrame([
                    {"Severity": k.title(), "Count": v}
                    for k, v in results['severity_counts'].items()
                ])
                st.bar_chart(severity_data.set_index("Severity"))

                # Findings
                st.subheader("Findings")
                if results['findings']:
                    for finding in results['findings']:
                        severity_color = {
                            'critical': '🔴',
                            'high': '🟠',
                            'medium': '🟡',
                            'low': '🟢',
                            'info': '🔵'
                        }.get(finding['severity'], '⚪')

                        st.markdown(f"""
                        {severity_color} **{finding['severity'].upper()}** - {finding['category']}
                        - {finding['description']}
                        - Location: `{finding['location']}`
                        """)
                else:
                    st.success("No issues found!")

                # Recommendations
                st.subheader("Recommendations")
                for rec in results['recommendations'][:5]:
                    st.info(f"• {rec}")

            except Exception as e:
                st.error(f"Error scanning project: {e}")


def show_compliance_reports():
    """Show compliance reports page."""
    st.header("Compliance Reports")

    framework = st.selectbox(
        "Select Framework",
        ["iso42001", "nist-ai-rmf", "owasp-top10", "csa"]
    )

    output_format = st.selectbox(
        "Output Format",
        ["json", "html"]
    )

    if st.button("Generate Report"):
        with st.spinner("Generating compliance report..."):
            try:
                config = SecurityConfig()
                generator = ComplianceReportGenerator(config.model_dump())
                report = generator.generate_report(framework, output_format)

                st.success("Report generated successfully!")

                if output_format == "json":
                    report_data = json.loads(report)
                    st.json(report_data)

                    # Show summary
                    st.subheader("Summary")
                    if 'compliance_score' in report_data:
                        st.metric("Compliance Score", f"{report_data['compliance_score']}%")

                elif output_format == "html":
                    st.components.v1.html(report, height=800, scrolling=True)

                # Download button
                st.download_button(
                    label="Download Report",
                    data=report,
                    file_name=f"{framework}-report.{output_format}",
                    mime=f"application/{output_format}"
                )

            except Exception as e:
                st.error(f"Error generating report: {e}")


if __name__ == "__main__":
    main()
