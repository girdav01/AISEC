# SecureAI Framework

> **Comprehensive AI Agent Security Framework** based on OWASP Top 10 for LLMs, CSA AI Controls Matrix, CoSAI Principles, NIST AI RMF, and ISO 42001 standards.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![OWASP](https://img.shields.io/badge/OWASP-Top%2010%20LLM-red)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)

## Overview

SecureAI Framework is a production-ready Python framework designed to secure AI Agents and Agentic AI systems. It provides comprehensive security controls, compliance reporting, and monitoring capabilities for AI applications.

### Key Features

- 🛡️ **Comprehensive Security Controls**
  - Prompt injection detection and prevention
  - Input/output validation and sanitization
  - Authentication and authorization (OAuth 2.1, JWT)
  - Rate limiting and DoS protection
  - Data privacy and PII detection
  - Secure session management

- 🔌 **Framework Integrations**
  - LangChain / LangGraph
  - CrewAI
  - AutoGen
  - Custom agent frameworks

- 🔐 **MCP Security**
  - Secure Model Context Protocol implementation
  - OAuth 2.1 authentication
  - Tool access control
  - Input validation for MCP servers

- 🤝 **Agent-to-Agent (A2A) Security**
  - Mutual TLS authentication
  - Agent identity verification
  - Secure inter-agent communication
  - Trust establishment protocols

- 📊 **Observability & Telemetry**
  - OpenTelemetry integration
  - Prometheus metrics
  - Security event logging
  - Real-time monitoring

- 🔍 **Security Scanner**
  - Automated vulnerability detection
  - Configuration assessment
  - Best practice validation
  - Remediation recommendations
  - **External scanner integration** (NVIDIA GARAK, Trend Micro, etc.)

- 📋 **Compliance Reporting**
  - ISO 42001 AI Management System
  - NIST AI Risk Management Framework
  - OWASP Top 10 for LLMs
  - CSA AI Controls Matrix

- 🎛️ **Streamlit Dashboard**
  - Real-time security monitoring
  - Configuration management
  - Compliance status tracking
  - Alert management

- 🚀 **REST API & MCP Server**
  - FastAPI-based REST API
  - MCP protocol support
  - Swagger/OpenAPI documentation

## Quick Start

### Installation

```bash
pip install secureai-framework
```

### Basic Usage

```python
from secureai_framework import SecureAIAgent, SecurityConfig

# Initialize security configuration
config = SecurityConfig(
    enable_prompt_injection_detection=True,
    enable_pii_detection=True,
    enable_rate_limiting=True,
    max_requests_per_minute=60
)

# Create a secure agent wrapper
agent = SecureAIAgent(
    name="my-agent",
    config=config
)

# Execute secure agent tasks
result = agent.execute(
    prompt="Analyze this data...",
    context={"user_id": "user123"}
)
```

### With LangChain

```python
from secureai_framework.integrations import SecureLangChainAdapter
from langchain.agents import AgentExecutor

# Wrap your LangChain agent
secure_agent = SecureLangChainAdapter(
    agent_executor=your_langchain_agent,
    security_config=config
)

# Use normally - security is automatic
response = secure_agent.run("Your prompt here")
```

### With CrewAI

```python
from secureai_framework.integrations import SecureCrewAIAdapter
from crewai import Crew

# Secure your crew
secure_crew = SecureCrewAIAdapter(
    crew=your_crew,
    security_config=config
)

result = secure_crew.kickoff(inputs={"topic": "AI Security"})
```

### External Scanner Integration

Integrate with NVIDIA GARAK and other external scanners:

```python
from secureai_framework.scanner.external import GarakScanner

# Create GARAK scanner
garak = GarakScanner(config={
    'probes': ['promptinject', 'jailbreak', 'toxicity'],
    'model_type': 'openai',
    'model_name': 'gpt-3.5-turbo'
})

# Scan for vulnerabilities
result = garak.scan_prompt("Your prompt here")
print(f"Risk Score: {result.risk_score}%")
```

See [EXTERNAL_SCANNERS.md](EXTERNAL_SCANNERS.md) for complete integration guide.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                   SecureAI Framework                         │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │   Security   │  │     A2A      │  │     MCP      │     │
│  │    Core      │  │   Security   │  │   Security   │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
│                                                              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │  Telemetry   │  │   Scanner    │  │  Compliance  │     │
│  │      &       │  │      &       │  │   Reports    │     │
│  │ Observability│  │  Assessment  │  │              │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
│                                                              │
│  ┌──────────────────────────────────────────────────┐     │
│  │          Framework Integrations                   │     │
│  │   LangChain | CrewAI | AutoGen | Custom          │     │
│  └──────────────────────────────────────────────────┘     │
│                                                              │
│  ┌──────────────┐              ┌──────────────┐           │
│  │   REST API   │              │  Dashboard   │           │
│  │   (FastAPI)  │              │ (Streamlit)  │           │
│  └──────────────┘              └──────────────┘           │
└─────────────────────────────────────────────────────────────┘
```

## Security Controls

### OWASP Top 10 for LLMs Coverage

1. ✅ **Prompt Injection** - Advanced detection and prevention
2. ✅ **Insecure Output Handling** - Output validation and sanitization
3. ✅ **Training Data Poisoning** - Supply chain verification
4. ✅ **Model Denial of Service** - Rate limiting and resource controls
5. ✅ **Supply Chain Vulnerabilities** - Dependency scanning
6. ✅ **Sensitive Information Disclosure** - PII detection and redaction
7. ✅ **Insecure Plugin Design** - Secure tool/plugin execution
8. ✅ **Excessive Agency** - Permission controls and human-in-the-loop
9. ✅ **Overreliance** - Confidence scoring and validation
10. ✅ **Model Theft** - Access controls and monitoring

### NIST AI RMF Functions

- **Govern**: Policy management, governance frameworks
- **Map**: Risk identification, context establishment
- **Measure**: Metrics, assessment, testing
- **Manage**: Risk response, monitoring, incident response

### ISO 42001 Controls

Implements 38+ controls across 9 objectives:
- AI Policy and Governance
- Risk Assessment and Management
- Data Governance
- AI System Lifecycle
- Transparency and Explainability
- Human Oversight
- Accountability
- Continuous Monitoring
- Incident Response

## Security Scanner

Run automated security assessments:

```bash
secureai scan --project-path ./my-ai-project --output report.json
```

Generate compliance reports:

```bash
secureai report --framework iso42001 --output iso42001-report.pdf
secureai report --framework nist-ai-rmf --output nist-report.pdf
secureai report --framework owasp-top10 --output owasp-report.pdf
```

## Dashboard

Launch the Streamlit dashboard:

```bash
secureai dashboard --port 8501
```

Features:
- Real-time security metrics
- Compliance status
- Alert management
- Configuration editor
- Audit logs

## API Server

Start the REST API:

```bash
secureai api --host 0.0.0.0 --port 8000
```

API documentation available at: `http://localhost:8000/docs`

## MCP Server

Start the MCP server:

```bash
secureai mcp-server --port 8080
```

## Configuration

### YAML Configuration

```yaml
# secureai-config.yaml
security:
  prompt_injection:
    enabled: true
    sensitivity: high

  pii_detection:
    enabled: true
    redact: true
    patterns:
      - email
      - ssn
      - credit_card

  rate_limiting:
    enabled: true
    requests_per_minute: 60
    burst: 10

  authentication:
    method: oauth2
    token_expiry: 3600

telemetry:
  enabled: true
  exporter: otlp
  endpoint: http://localhost:4317

compliance:
  frameworks:
    - iso42001
    - nist-ai-rmf
    - owasp-top10
```

### Environment Variables

```bash
SECUREAI_CONFIG_PATH=./secureai-config.yaml
SECUREAI_LOG_LEVEL=INFO
SECUREAI_API_KEY=your-api-key
SECUREAI_TELEMETRY_ENABLED=true
```

## Examples

See the `/examples` directory for:
- Basic agent security
- LangChain integration
- CrewAI integration
- AutoGen integration
- MCP server setup
- A2A communication
- **External scanner integration (GARAK, Trend Micro)**
- Security scanning and reporting
- Custom security policies
- Compliance reporting

## Documentation

Full documentation available at: [https://secureai-framework.readthedocs.io](https://secureai-framework.readthedocs.io)

## Contributing

We welcome contributions! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Compliance & Standards

This framework implements controls and best practices from:

- **OWASP Top 10 for LLMs 2025**
- **NIST AI Risk Management Framework (AI RMF)**
- **ISO/IEC 42001:2023** - AI Management Systems
- **CSA AI Controls Matrix**
- **CoSAI Principles for Secure-by-Design Agentic Systems**
- **NIST Cybersecurity Framework**
- **ISO/IEC 27001** - Information Security
- **SOC 2 Type II**

## Support

- Documentation: https://secureai-framework.readthedocs.io
- Issues: https://github.com/secureai/framework/issues
- Discussions: https://github.com/secureai/framework/discussions

## Acknowledgments

Built with inspiration from leading AI security projects and frameworks:
- OWASP AI Security & Privacy Guide
- NeMo Guardrails (NVIDIA)
- LLM Guard
- Microsoft Responsible AI
- Google's Secure AI Framework

---

**Made with ❤️ for the AI Security Community**
