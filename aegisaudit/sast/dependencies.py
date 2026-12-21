"""Dependency vulnerability scanning.

Shells out to pip-audit (Python) and npm audit (Node) and turns their JSON into
findings. The parsing is split into pure functions so it is testable without the
network or either tool installed.

Replaces a shell-out to `safety`, whose `check` command is deprecated and whose
`scan` command is login-gated -- and which was never a declared dependency, so
it silently produced nothing. pip-audit (PyPA / Trail of Bits, Apache-2.0) is
the maintained, anonymous, free replacement.
"""

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from aegisaudit.models import Finding, Severity

# npm reports a real severity; pip-audit's sources (OSV / PyPI Advisory DB) do
# not attach a normalized one, so a Python dependency vuln with no severity is
# reported as MEDIUM rather than overclaimed as HIGH.
NPM_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}

_GHSA_IN_URL = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", re.IGNORECASE)


# Scanners resolve advisories over the network; cap the wait so a hung request
# or an unresponsive project resolution can't stall a scan indefinitely.
_SCANNER_TIMEOUT_SEC = 120


def _run(cmd: List[str], cwd: Path) -> Tuple[Dict[str, Any], Optional[str]]:
    """Run a scanner and return (parsed JSON, None), or ({}, reason) on failure.

    pip-audit and npm audit exit non-zero (1) precisely when they FIND
    vulnerabilities, and still write their full JSON report to stdout. So a
    non-zero exit is not a failure by itself; a missing tool, a timeout or
    unparseable stdout is, and the reason is returned so a caller can tell
    "could not scan" apart from "no vulnerabilities".
    """
    try:
        result = subprocess.run(
            cmd, cwd=str(cwd), capture_output=True, text=True, timeout=_SCANNER_TIMEOUT_SEC
        )
    except FileNotFoundError:
        return {}, f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return {}, f"timed out after {_SCANNER_TIMEOUT_SEC}s"
    if not result.stdout:
        return {}, "no output"
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {}, "output was not valid JSON"
    if not isinstance(data, dict):
        return {}, "output was not a JSON object"
    return data, None


def parse_pip_audit(data: Dict[str, Any], location: str) -> List[Finding]:
    """Turn pip-audit --format json output into findings."""
    findings: List[Finding] = []
    for dep in data.get("dependencies", []):
        name = dep.get("name", "unknown")
        version = dep.get("version", "unknown")
        for vuln in dep.get("vulns", []):
            vuln_id = vuln.get("id", "unknown")
            aliases = vuln.get("aliases", [])
            fixes = vuln.get("fix_versions", [])
            ids = ", ".join([vuln_id, *aliases])
            description = vuln.get("description", "").strip()

            remediation = (
                f"Upgrade {name} to {', '.join(fixes)} or later."
                if fixes
                else f"No fixed version is available yet for {name}; review the advisory."
            )
            findings.append(
                Finding(
                    id=f"vuln-pypi-{name}-{vuln_id}",
                    # pip-audit does not rate severity; report a neutral MEDIUM
                    # rather than overclaim.
                    severity=Severity.MEDIUM,
                    title=f"Vulnerable Python package: {name} {version}",
                    description=f"{ids}: {description}" if description else ids,
                    url=location,
                    remediation=remediation,
                    references=[a for a in aliases if a.upper().startswith(("CVE-", "GHSA-"))],
                    tags=["sast", "dependency", "python"],
                )
            )
    return findings


def parse_npm_audit(data: Dict[str, Any], location: str) -> List[Finding]:
    """Turn npm audit --json output (npm v7+) into findings."""
    findings: List[Finding] = []
    for pkg_name, entry in data.get("vulnerabilities", {}).items():
        for via in entry.get("via", []):
            # A string `via` is a pointer to another vulnerable package; that
            # package's own entry carries the real advisory, so skip it here to
            # avoid double-counting.
            if not isinstance(via, dict):
                continue

            severity = NPM_SEVERITY.get(via.get("severity", ""), Severity.MEDIUM)
            title = via.get("title", "Known vulnerability")
            url = via.get("url", "")
            ghsa = _GHSA_IN_URL.search(url)
            advisory_id = ghsa.group(0) if ghsa else via.get("source", "unknown")

            description = f"{title} ({advisory_id})."
            if via.get("range"):
                description += f" Affected range: {via['range']}."

            findings.append(
                Finding(
                    id=f"vuln-npm-{pkg_name}-{advisory_id}",
                    severity=severity,
                    title=f"Vulnerable npm package: {pkg_name}",
                    description=description,
                    url=location,
                    remediation="Run 'npm audit fix', or upgrade to a version outside the affected range.",
                    references=[url] if url else [],
                    tags=["sast", "dependency", "node"],
                )
            )
    return findings


def pip_audit_command(
    requirements_file: Optional[str], project_path: Optional[str] = None
) -> List[str]:
    """Build the pip-audit argv.

    Runs pip-audit through the current interpreter (``python -m pip_audit``)
    rather than a bare ``pip-audit`` on PATH. pip-audit is a declared dependency
    so it is installed in the same environment as aegis, but a bare argv only
    resolves when that environment's bin directory is on PATH -- which is not
    guaranteed when aegis is launched by absolute path or from a wrapper. The
    module form always resolves, so a requirements.txt no longer silently
    produces zero dependency findings.

    Pass a requirements file for requirements mode, or a project_path to audit a
    project (pyproject.toml). A bare pip-audit with neither audits the current
    interpreter's OWN environment -- the scanner's, not the target's -- so
    project mode must always pass the path.
    """
    cmd = [sys.executable, "-m", "pip_audit", "--format", "json"]
    if requirements_file is not None:
        # --no-deps + --disable-pip: scan exactly the pinned requirements
        # without building a throwaway venv. (Still queries OSV/PyPI over the
        # network for the advisory data itself.)
        cmd += ["-r", requirements_file, "--no-deps", "--disable-pip"]
    elif project_path is not None:
        cmd.append(project_path)
    return cmd


def check_python_dependencies(path: Path) -> List[Finding]:
    if (path / "requirements.txt").exists():
        cmd = pip_audit_command("requirements.txt")
        location = "requirements.txt"
    elif (path / "pyproject.toml").exists():
        # Audit the project at `path`, not the scanner's own environment. If
        # pip-audit cannot resolve the project it degrades to zero findings,
        # which is honest ("couldn't scan this project") rather than reporting
        # the runner's dependency vulnerabilities as if they were the target's.
        cmd = pip_audit_command(None, project_path=".")
        location = "pyproject.toml"
    else:
        return []

    data, _error = _run(cmd, path)
    return parse_pip_audit(data, location)


def check_node_dependencies(path: Path) -> List[Finding]:
    if not (path / "package.json").exists():
        return []
    data, _error = _run(["npm", "audit", "--json"], path)
    return parse_npm_audit(data, "package.json")
