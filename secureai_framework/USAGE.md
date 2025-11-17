# SecureAI Framework Usage Guide

## Installation

```bash
pip install secureai-framework
```

Or install from source:

```bash
git clone https://github.com/secureai/framework.git
cd framework
pip install -e .
```

## Quick Start

### 1. Basic Usage

```python
from secureai_framework import SecureAIAgent, SecurityConfig

# Create configuration
config = SecurityConfig(
    security_level="high",
    enable_all_protections=True
)

# Create secure agent
agent = SecureAIAgent(name="my-agent", config=config)

# Execute with security
result = agent.execute(
    prompt="Your prompt here",
    user_id="user123"
)

print(result['result'])
```

### 2. LangChain Integration

```python
from langchain.agents import AgentExecutor
from secureai_framework.integrations import SecureLangChainAdapter

# Wrap your LangChain agent
secure_agent = SecureLangChainAdapter(
    agent_executor=your_langchain_agent,
    security_config=config
)

# Use normally - security is automatic
response = secure_agent.run("Your prompt")
```

### 3. CrewAI Integration

```python
from crewai import Crew
from secureai_framework.integrations import SecureCrewAIAdapter

# Wrap your crew
secure_crew = SecureCrewAIAdapter(
    crew=your_crew,
    security_config=config
)

result = secure_crew.kickoff(inputs={"topic": "AI Security"})
```

### 4. AutoGen Integration

```python
from autogen import ConversableAgent
from secureai_framework.integrations import SecureAutoGenAdapter

# Wrap your agent
secure_agent = SecureAutoGenAdapter(
    agent=your_autogen_agent,
    security_config=config
)

# All interactions are now secured
```

## CLI Usage

### Security Scanning

```bash
# Scan current project
secureai scan --project-path ./

# Scan with output file
secureai scan --project-path ./ --output scan-results.json
```

### Compliance Reports

```bash
# Generate OWASP Top 10 report
secureai report --framework owasp-top10 --format json --output owasp-report.json

# Generate NIST AI RMF report
secureai report --framework nist-ai-rmf --format html --output nist-report.html

# Generate ISO 42001 report
secureai report --framework iso42001 --format json --output iso-report.json

# Generate CSA report
secureai report --framework csa --format json --output csa-report.json
```

### Dashboard

```bash
# Launch Streamlit dashboard
secureai dashboard --port 8501
```

### REST API

```bash
# Start API server
secureai api --host 0.0.0.0 --port 8000
```

## REST API Usage

### Authentication

```bash
# Get access token
curl -X POST http://localhost:8000/auth/token \
  -H "Content-Type: application/json" \
  -d '{"user_id": "user123"}'
```

### Create Agent

```bash
curl -X POST http://localhost:8000/agents/create \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "my-agent",
    "config": {
      "security_level": "high"
    }
  }'
```

### Execute Agent

```bash
curl -X POST http://localhost:8000/agents/AGENT_ID/execute \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "prompt": "What is AI security?",
    "user_id": "user123"
  }'
```

## Configuration

### YAML Configuration

Create `secureai-config.yaml`:

```yaml
security:
  security_level: high
  enable_all_protections: true

prompt_injection:
  enabled: true
  sensitivity: high
  block_suspicious: true

pii_detection:
  enabled: true
  redact: true

rate_limiting:
  enabled: true
  requests_per_minute: 60

authentication:
  method: jwt
  token_expiry: 3600
```

### Environment Variables

```bash
export SECUREAI_CONFIG_PATH=./secureai-config.yaml
export SECUREAI_LOG_LEVEL=INFO
export SECUREAI_TELEMETRY_ENABLED=true
```

### Python Configuration

```python
from secureai_framework import SecurityConfig

config = SecurityConfig.from_yaml("secureai-config.yaml")

# Or create programmatically
config = SecurityConfig(
    security_level="high",
    prompt_injection={
        "enabled": True,
        "sensitivity": "high"
    }
)

# Save configuration
config.to_yaml("my-config.yaml")
```

## Advanced Features

### MCP Security

```python
from secureai_framework.mcp import SecureMCPServer

server = SecureMCPServer(
    name="my-mcp-server",
    config=config,
    port=8080
)

# Register tools
server.register_tool(
    name="calculator",
    handler=my_calculator_function,
    allowed_users=["user123"]
)

# Start server
await server.start()
```

### A2A Communication

```python
from secureai_framework.a2a import SecureA2AChannel, TrustManager

# Create secure channel
channel = SecureA2AChannel(
    agent_id="agent1",
    agent_name="Agent1"
)

# Send secure message
message = channel.create_message(
    recipient_id="agent2",
    content={"data": "sensitive info"}
)

# Verify message
is_valid, error = channel.verify_message(message)
```

### Telemetry

```python
from secureai_framework.telemetry import SecurityTracer, SecurityMetrics

# Initialize tracer
tracer = SecurityTracer(
    service_name="my-service",
    otlp_endpoint="http://localhost:4317"
)

# Trace operations
with tracer.trace_execution("agent_execution"):
    result = agent.execute(prompt)

# Record security events
tracer.record_security_event(
    "prompt_injection_detected",
    {"severity": "high", "user_id": "user123"}
)

# Metrics
metrics = SecurityMetrics()
metrics.record_violation("prompt_injection")
```

## Best Practices

1. **Always use high security level in production**
   ```python
   config = SecurityConfig(security_level="high")
   ```

2. **Enable all protections**
   ```python
   config.enable_all_protections = True
   ```

3. **Use authentication**
   ```python
   result = agent.execute(prompt, user_id="user123")
   ```

4. **Monitor security events**
   ```python
   status = agent.get_security_status()
   print(status['statistics'])
   ```

5. **Regular security scans**
   ```bash
   secureai scan --project-path ./
   ```

6. **Generate compliance reports**
   ```bash
   secureai report --framework owasp-top10
   ```

7. **Use MCP for tool access**
   - Implement OAuth 2.1 authentication
   - Enable tool access control
   - Use sandboxed execution

8. **Secure A2A communication**
   - Use mutual TLS
   - Verify message signatures
   - Implement replay protection

## Troubleshooting

### Security violations

If you're getting security violations:

1. Check the violation type in logs
2. Adjust security sensitivity if needed
3. Review input/output patterns
4. Check compliance reports for guidance

### Rate limiting

If rate limited:

1. Check usage statistics: `agent.get_security_status()`
2. Adjust rate limits in configuration
3. Implement request batching

### Integration issues

For framework integrations:

1. Ensure framework is installed
2. Check compatibility versions
3. Review integration examples
4. Enable debug mode for detailed logs

## Support

- Documentation: https://secureai-framework.readthedocs.io
- Issues: https://github.com/secureai/framework/issues
- Discussions: https://github.com/secureai/framework/discussions
