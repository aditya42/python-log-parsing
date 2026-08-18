# Contributing

1. Create a feature branch.
2. Add or update tests for all behavior changes.
3. Run `ruff check .`.
4. Run `pytest`.
5. Submit a pull request with a concise description of the change.

Parser additions should inherit from `BaseParser` and return `LogRecord` objects so
analyzers and reporters remain parser-independent.
