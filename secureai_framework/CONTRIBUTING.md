# Contributing to SecureAI Framework

We welcome contributions! This document provides guidelines for contributing to the SecureAI Framework.

## Code of Conduct

Be respectful, inclusive, and professional in all interactions.

## How to Contribute

### Reporting Bugs

1. Check if the bug has already been reported
2. Create a detailed issue including:
   - Steps to reproduce
   - Expected vs actual behavior
   - Environment details
   - Error logs

### Suggesting Features

1. Check if the feature has been requested
2. Create an issue describing:
   - The problem it solves
   - Proposed solution
   - Alternatives considered
   - Impact on security

### Contributing Code

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Make your changes
4. Add tests
5. Run tests: `pytest`
6. Commit with clear messages
7. Push to your fork
8. Create a Pull Request

## Development Setup

```bash
# Clone repository
git clone https://github.com/secureai/framework.git
cd framework

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run linting
black .
ruff check .
mypy .
```

## Testing

All contributions must include tests:

```python
def test_my_feature():
    """Test description."""
    # Arrange
    config = SecurityConfig()

    # Act
    result = my_function(config)

    # Assert
    assert result == expected_value
```

## Documentation

Update documentation for all changes:

- Docstrings for all public functions/classes
- README.md for major features
- USAGE.md for usage examples
- Comments for complex logic

## Security Considerations

Since this is a security framework:

1. **Never commit secrets or credentials**
2. **Security changes require extra review**
3. **Document security implications**
4. **Add security tests**
5. **Follow OWASP guidelines**

## Pull Request Process

1. Update README.md with details of changes
2. Update USAGE.md if adding features
3. Add tests for all new code
4. Ensure all tests pass
5. Update version numbers
6. Get approval from maintainers

## Coding Standards

- Follow PEP 8
- Use type hints
- Write docstrings
- Keep functions focused
- Limit line length to 100 characters

## Commit Messages

Use clear, descriptive commit messages:

```
feat: Add OWASP Top 10 compliance reporting
fix: Resolve prompt injection false positives
docs: Update API documentation
test: Add tests for rate limiter
refactor: Improve PII detection performance
```

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
