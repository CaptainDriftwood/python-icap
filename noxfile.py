"""Nox configuration for multi-version Python testing."""

import nox

# Use uv for fast environment creation
nox.options.default_venv_backend = "uv"

PYTHON_VERSIONS = ["3.11", "3.12", "3.13", "3.14"]


@nox.session(python=PYTHON_VERSIONS)
def tests(session: nox.Session) -> None:
    """Run the test suite across Python versions."""
    session.install("-e", ".[dev]")
    session.run("pytest", "-m", "not integration", *session.posargs)


@nox.session(python=PYTHON_VERSIONS)
def lint(session: nox.Session) -> None:
    """Run linting across Python versions."""
    session.install("ruff")
    session.run("ruff", "check", ".")


@nox.session(python="3.12")
def typecheck(session: nox.Session) -> None:
    """Run type checking."""
    session.install("-e", ".[dev]")
    session.run("ty", "check", "src/icap")


@nox.session(python=PYTHON_VERSIONS)
def coverage(session: nox.Session) -> None:
    """Run tests with coverage on specified Python version."""
    session.install("-e", ".")
    session.install(
        "pytest",
        "coverage[toml]",
        "hypothesis",
        "pytest-benchmark",
        "pytest-asyncio",
        "pytest-mock",
        "pytest-timeout",
        "testcontainers",
    )
    # pytest imports the icap entry-point plugin before pytest-cov starts.
    session.run("coverage", "erase")
    session.run("coverage", "run", "-m", "pytest", "-m", "not integration", *session.posargs)
    session.run("coverage", "combine")
    session.run("coverage", "report", "--show-missing")
    session.run("coverage", "xml")
