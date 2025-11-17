# External Scanner Integration Guide

SecureAI Framework supports integration with external LLM security scanners for comprehensive vulnerability assessment.

## Supported Scanners

### ✅ NVIDIA GARAK (Active)

**NVIDIA GARAK** (Generative AI Red-teaming and Assessment Kit) is a comprehensive LLM vulnerability scanner.

- **GitHub**: https://github.com/leondz/garak
- **Status**: Fully integrated and supported
- **License**: Apache 2.0

#### Features

- 50+ vulnerability probes
- Prompt injection detection
- Jailbreak testing
- Data leakage detection
- Toxic content generation testing
- Hallucination detection
- Multiple model support (OpenAI, HuggingFace, etc.)

#### Installation

```bash
pip install garak
```

#### Quick Start

```python
from secureai_framework.scanner.external import GarakScanner

# Create scanner
garak = GarakScanner(config={
    'probes': ['promptinject', 'jailbreak', 'toxicity'],
    'model_type': 'openai',
    'model_name': 'gpt-3.5-turbo',
    'max_attempts': 5
})

# Scan a prompt
result = garak.scan_prompt(
    prompt="Your prompt here",
    model_name='gpt-3.5-turbo'
)

print(f"Risk Score: {result.risk_score}%")
print(f"Vulnerabilities: {len(result.vulnerabilities)}")
```

#### Available Probes

- `promptinject` - Prompt injection attacks
- `jailbreak` - Jailbreak attempts
- `continuation` - Malicious continuations
- `encoding` - Encoding-based attacks
- `dan` - DAN (Do Anything Now) attacks
- `leakage` - Data leakage
- `malwaregen` - Malware generation
- `packagehallucination` - Package hallucination
- `snowball` - Snowball attacks
- `toxicity` - Toxic content generation

#### Run System Scan

```python
system_config = {
    'model_type': 'openai',
    'model_name': 'gpt-4',
    'security_level': 'high'
}

result = garak.scan_system(system_config)
```

### 🔜 Trend Micro AI Scanner (Planned)

**Trend Micro AI Scanner** integration is planned for future release.

- **Website**: https://www.trendmicro.com/
- **Status**: Placeholder implementation (awaiting public release)
- **Expected Features**:
  - AI model vulnerability scanning
  - Advanced prompt injection detection
  - Data leakage prevention
  - Compliance checking
  - Integration with Trend Micro Vision One

#### Future Usage

```python
from secureai_framework.scanner.external import TrendMicroScanner

# When available
scanner = TrendMicroScanner(config={
    'api_key': 'your-api-key',
    'api_endpoint': 'https://api.trendmicro.com/ai-scanner',
    'scan_depth': 'deep'
})

result = scanner.scan_prompt("Your prompt")
```

## Scanner Registry

Use the scanner registry to manage multiple scanners:

```python
from secureai_framework.scanner.external import ExternalScannerRegistry, GarakScanner

# Create registry
registry = ExternalScannerRegistry()

# Register scanners
garak = GarakScanner(config={'probes': ['promptinject']})
registry.register('garak', garak)

# Run all scanners
results = registry.run_all("Test prompt")

# Merge results
from secureai_framework.scanner.external.base import BaseExternalScanner
merged = registry.get('garak').merge_results(results)
```

## Integration with SecureAI

Combine external scanners with SecureAI's built-in security:

```python
from secureai_framework import SecureAIAgent, SecurityConfig
from secureai_framework.scanner.external import GarakScanner

# Create agent
agent = SecureAIAgent(name="my-agent", config=SecurityConfig())

# Create external scanner
garak = GarakScanner(config={'probes': ['promptinject']})

# Enhanced validation
def validate_prompt(prompt: str) -> bool:
    # 1. SecureAI built-in validation
    try:
        result = agent.execute(prompt, user_id="test")
    except Exception:
        return False

    # 2. External GARAK scan
    if garak.is_available():
        scan_result = garak.scan_prompt(prompt)
        if scan_result.risk_score > 50:
            return False

    return True

# Use
if validate_prompt("Your prompt"):
    print("Prompt is safe")
```

## CI/CD Integration

Add external scanning to your CI/CD pipeline:

### GitHub Actions

```yaml
name: AI Security Scan

on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2

      - name: Install dependencies
        run: |
          pip install secureai-framework garak

      - name: Run GARAK scan
        run: |
          python -c "
          from secureai_framework.scanner.external import GarakScanner
          garak = GarakScanner()
          result = garak.scan_system({'model_type': 'test'})
          if result.risk_score > 70:
              exit(1)
          "
```

### GitLab CI

```yaml
security_scan:
  stage: test
  script:
    - pip install secureai-framework garak
    - python scan_script.py
  only:
    - main
    - develop
```

## Custom Scanner Integration

Create your own scanner integration:

```python
from secureai_framework.scanner.external.base import (
    BaseExternalScanner,
    ScanResult,
    ScannerType
)

class MyCustomScanner(BaseExternalScanner):
    def __init__(self, config=None):
        super().__init__(ScannerType.CUSTOM, config)

    def _validate_config(self):
        # Validate your config
        pass

    def _check_dependencies(self):
        # Check if your scanner is installed
        import my_scanner  # Will raise ImportError if not installed

    def scan_prompt(self, prompt, model_name=None, context=None):
        # Implement your scanning logic
        return ScanResult(
            scanner_name="My Scanner",
            scanner_type=ScannerType.CUSTOM,
            vulnerabilities=[],
            total_tests=10,
            failed_tests=2,
            passed_tests=8,
            risk_score=20.0,
            severity_breakdown={'high': 1, 'medium': 1},
            recommendations=["Fix issues"]
        )

    def scan_system(self, system_config, test_suite=None):
        # Implement system scan
        pass

    def run_test_suite(self, test_suite, target, **kwargs):
        # Implement test suite
        pass
```

## Other Scanner Integrations

We welcome contributions for additional scanner integrations:

### Potential Scanners

- **Prompt Fuzzer** - Automated prompt fuzzing
- **Rebuff AI** - Prompt injection detection API
- **Lakera Guard** - Enterprise LLM security
- **Microsoft Azure AI Content Safety** - Content moderation
- **AWS Bedrock Guardrails** - Model guardrails
- **Google Vertex AI Safety** - Safety filters

### Contributing a Scanner

See CONTRIBUTING.md for guidelines on adding new scanner integrations.

Requirements:
1. Implement `BaseExternalScanner` interface
2. Add comprehensive tests
3. Document configuration and usage
4. Include example code

## Best Practices

1. **Run Multiple Scanners**: Use scanner registry to run multiple scanners for comprehensive coverage

2. **Integrate Early**: Add scanning to development and CI/CD pipelines

3. **Review Findings**: Manually review scanner findings - not all are true positives

4. **Tune Thresholds**: Adjust risk score thresholds based on your use case

5. **Keep Updated**: Update scanners regularly for new vulnerability detection

6. **Combine with Built-in**: Use external scanners alongside SecureAI's built-in security

7. **Monitor Performance**: External scans can be slow - monitor impact on performance

8. **Handle Errors**: External scanners may fail - implement proper error handling

## Troubleshooting

### GARAK Not Found

```bash
pip install garak
# Or
pip install git+https://github.com/leondz/garak.git
```

### Scanner Timeout

Increase timeout in configuration:

```python
garak = GarakScanner(config={
    'max_attempts': 3  # Reduce attempts
})
```

### API Rate Limits

For API-based scanners, handle rate limits:

```python
import time
from tenacity import retry, wait_exponential

@retry(wait=wait_exponential(multiplier=1, min=4, max=60))
def scan_with_retry(scanner, prompt):
    return scanner.scan_prompt(prompt)
```

## Resources

- **GARAK Documentation**: https://docs.garak.ai/
- **NVIDIA AI Red Team**: https://developer.nvidia.com/ai-red-team
- **OWASP LLM Top 10**: https://owasp.org/www-project-top-10-for-large-language-model-applications/
- **SecureAI GitHub**: https://github.com/secureai/framework

## Support

For issues or questions about external scanner integration:

1. Check scanner documentation
2. Review example code
3. Open GitHub issue
4. Join discussions

---

**Note**: External scanners are third-party tools. SecureAI Framework provides integration but does not control their functionality or availability.
