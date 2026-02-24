# AGENTS.md

Instructions for AI agents working in this repository.

## Development Commands

### Running the Code
```bash
uv run python -c "from hello import greet; print(greet('World'))"
```

Or interactively:
```bash
uv run python
>>> from hello import greet
>>> greet("World")
'Hello, World!'
```

### Running Tests
```bash
uv run pytest
```

### Linting
```bash
# Check for linting errors
uv run ruff check .

# Format code
uv run ruff format .
```

### Type Checking
```bash
uv run mypy
```

### Committing Code
Standard git workflow. Pre-commit hooks run automatically on `git commit` to:
- Run mypy type checker
- Run ruff linter with auto-fix
- Format code with ruff

## Project Structure
- `src/hello/` - Main package source code
- `tests/` - Test files
