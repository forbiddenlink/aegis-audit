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
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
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

# The audited tree is untrusted (a PR branch, a third-party repo). Scanners run
# from an empty temp directory with only these variables from the parent
# environment, so a planted .npmrc, pip config or module in the tree cannot steer
# them, and `${VAR}` expansion in a config file has no secrets to read. Proxy and
# CA settings pass through because they are chosen by whoever runs aegis, not by
# the tree.
_ENV_PASSTHROUGH = (
    "PATH",
    "SYSTEMROOT",
    "LANG",
    "LC_ALL",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
)

# npm audit sends the lockfile to this registry. It is fixed rather than read from
# the tree's .npmrc, which could point it at a host that collects auth headers or
# answers "no vulnerabilities".
NPM_REGISTRY = "https://registry.npmjs.org/"

_NPM_FILES = ("package.json", "package-lock.json", "npm-shrinkwrap.json")

# PEP 508 requirement pinned to one exact version: name, optional extras, `==`
# version, optional environment marker. Anything else (ranges, wildcards, direct
# URL references) has no single version to audit.
_PINNED_REQUIREMENT = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([^\s,;*]+)\s*(?:;.*)?$"
)
_REQUIREMENT_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_SPECIFIER = r"(?:===|==|~=|!=|<=|>=|<|>)\s*[^\s,;]+"
# Any PEP 508 requirement line: name, optional extras, then a specifier list or
# a direct `@ url` reference, then an optional environment marker.
_REQUIREMENT_LINE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\s*(?:\[[^\]]*\])?\s*"
    r"(?:@\s*\S+|" + _SPECIFIER + r"(?:\s*,\s*" + _SPECIFIER + r")*)?\s*(?:;.*)?$"
)


def _scanner_env(home: Path) -> Dict[str, str]:
    env = {key: os.environ[key] for key in _ENV_PASSTHROUGH if key in os.environ}
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    return env


def _run(cmd: List[str], workdir: Path) -> Tuple[Dict[str, Any], Optional[str]]:
    """Run a scanner and return (parsed JSON, None), or ({}, reason) on failure.

    pip-audit and npm audit exit non-zero (1) precisely when they FIND
    vulnerabilities, and still write their full JSON report to stdout. So a
    non-zero exit is not a failure by itself; a missing tool, a timeout or
    unparseable stdout is, and the reason is returned so the caller can report
    the dependency scan as not assessed instead of clean.
    """
    try:
        result = subprocess.run(
            cmd,
            cwd=str(workdir),
            env=_scanner_env(workdir),
            capture_output=True,
            text=True,
            timeout=_SCANNER_TIMEOUT_SEC,
        )
    except FileNotFoundError:
        return {}, f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return {}, f"timed out after {_SCANNER_TIMEOUT_SEC}s"
    if not result.stdout.strip():
        # stderr is deliberately not reported: pip-audit quotes the offending
        # input line there, and that input is untrusted.
        return {}, f"exited {result.returncode} with no output"
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {}, "output was not valid JSON"
    if not isinstance(data, dict):
        return {}, "output was not a JSON object"
    return data, None


def _not_audited_finding(entries: List[str], location: str, ecosystem: str) -> Finding:
    return Finding(
        id=f"deps-not-audited-{ecosystem}",
        severity=Severity.INFO,
        title=f"{len(entries)} {ecosystem} dependencies were not audited",
        description=(
            f"These dependencies in {location} have no exact pinned version, or point "
            f"at a URL or local path, so there is no known version to check: "
            f"{', '.join(entries)}."
        ),
        url=location,
        remediation=(
            "Audit a fully pinned requirements file (for example, one exported from "
            "your lockfile) to cover them."
        ),
        tags=["sast", "dependency", ecosystem],
    )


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


def pip_audit_command(requirements_file: str) -> List[str]:
    """Build the pip-audit argv for a pinned requirements file.

    Runs pip-audit through the current interpreter (``python -m pip_audit``)
    rather than a bare ``pip-audit`` on PATH: pip-audit is a declared dependency,
    but its bin directory is not guaranteed to be on PATH when aegis is launched
    by absolute path or from a wrapper. ``-I`` keeps the working directory and
    PYTHON* variables off the import path, so a ``pip_audit`` package planted in
    the audited tree can never shadow the real one.

    ``--no-deps --disable-pip`` checks exactly the listed versions without
    resolving or installing anything, so no build hook from the audited project
    or its dependencies ever runs. (pip-audit still queries OSV/PyPI over the
    network for the advisory data itself.)
    """
    return [
        sys.executable,
        "-I",
        "-m",
        "pip_audit",
        "--format",
        "json",
        "-r",
        requirements_file,
        "--no-deps",
        "--disable-pip",
    ]


def pyproject_requirements(pyproject: Path) -> Tuple[List[str], List[str]]:
    """Split [project.dependencies] into (exactly pinned, not auditable).

    Only exact `==` pins have a known version. Ranges, wildcards and direct URL
    or path references are returned by name as not auditable; they are never
    handed to a resolver, which would download and build them.
    """
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    project = data.get("project")
    deps = project.get("dependencies", []) if isinstance(project, dict) else []
    pinned: List[str] = []
    unaudited: List[str] = []
    for dep in deps if isinstance(deps, list) else []:
        if not isinstance(dep, str):
            continue
        match = _PINNED_REQUIREMENT.match(dep)
        if match and "@" not in dep:
            pinned.append(f"{match.group(1)}=={match.group(2)}")
        else:
            name = _REQUIREMENT_NAME.match(dep)
            unaudited.append(name.group(1) if name else dep.strip())
    return pinned, unaudited


_PIP_OPTIONS = {
    opt: opt
    for opt in (
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-e",
        "--editable",
        "-i",
        "--index-url",
        "--extra-index-url",
        "--no-index",
        "-f",
        "--find-links",
        "--pre",
        "--prefer-binary",
        "--only-binary",
        "--no-binary",
        "--require-hashes",
        "--trusted-host",
        "--use-feature",
    )
}
_COMMENT_LINE = re.compile(r"^\s*#")


def _join_requirement_lines(text: str) -> List[Tuple[int, str]]:
    """Join backslash continuations exactly as pip's req_file.join_lines does.

    A comment line never continues and ends any continuation in progress, so a
    "# note \\" line cannot swallow the requirement after it. A trailing
    continuation at end of file is kept, not dropped.
    """
    joined: List[Tuple[int, str]] = []
    pending: List[str] = []
    first = 0
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.endswith("\\") or _COMMENT_LINE.match(line):
            if _COMMENT_LINE.match(line):
                line = " " + line
            if pending:
                pending.append(line)
                joined.append((first, "".join(pending)))
                pending = []
            else:
                joined.append((number, line))
        else:
            if not pending:
                first = number
            pending.append(line.strip("\\"))
    if pending:
        joined.append((first, "".join(pending)))
    return joined


def requirements_txt_entries(text: str) -> Tuple[List[str], List[str], List[int]]:
    """Split a requirements file into (exactly pinned, not auditable, invalid line numbers).

    The file is parsed here rather than handed to pip-audit, so option lines
    (``-r``/``-c`` includes, ``-e``, index URLs) are never followed, and nothing
    from the file is echoed back through a tool's error output. Option lines and
    unpinned or direct-reference requirements are reported as not auditable by
    line number or package name only.
    """
    pinned: List[str] = []
    unaudited: List[str] = []
    invalid: List[int] = []
    for start, line in _join_requirement_lines(text):
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if not line:
            continue
        if line.startswith("-"):
            # Report the option by a fixed label, never by its text from the file.
            token = re.split(r"[\s=]", line, maxsplit=1)[0]
            unaudited.append(f"line {start} ({_PIP_OPTIONS.get(token, 'option')})")
            continue
        # Per-requirement options such as --hash=sha256:... follow the requirement.
        line = re.split(r"\s+--", line, maxsplit=1)[0].strip()
        if not _REQUIREMENT_LINE.match(line):
            invalid.append(start)
            continue
        match = _PINNED_REQUIREMENT.match(line)
        if match and "@" not in line:
            pinned.append(f"{match.group(1)}=={match.group(2)}")
        else:
            name = _REQUIREMENT_NAME.match(line)
            unaudited.append(name.group(1) if name else f"line {start}")
    return pinned, unaudited, invalid


def check_python_dependencies(path: Path, errors: Optional[List[str]] = None) -> List[Finding]:
    """Audit requirements.txt, or the pinned [project.dependencies] of pyproject.toml.

    A scan that could not run is appended to ``errors`` (reported as a failed
    target, which trips the gate) rather than read as "no vulnerabilities".
    """
    if (path / "requirements.txt").is_file():
        location = "requirements.txt"
    elif (path / "pyproject.toml").is_file():
        location = "pyproject.toml"
    else:
        return []

    manifest = path / location
    # A symlinked manifest could point at any file on the host; never read it.
    if manifest.is_symlink():
        if errors is not None:
            errors.append(f"{location} (symlink, not scanned)")
        return []

    findings: List[Finding] = []
    try:
        if location == "requirements.txt":
            pinned, unaudited, invalid = requirements_txt_entries(
                manifest.read_text(encoding="utf-8")
            )
        else:
            pinned, unaudited = pyproject_requirements(manifest)
            invalid = []
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        if errors is not None:
            errors.append(f"{location} (dependency scan failed: {type(exc).__name__})")
        return []
    if invalid and errors is not None:
        lines = ", ".join(str(n) for n in invalid)
        errors.append(f"{location} (not a valid requirement at line {lines})")
    if unaudited:
        findings.append(_not_audited_finding(unaudited, location, "python"))
    if not pinned:
        return findings

    with tempfile.TemporaryDirectory(prefix="aegis-pip-audit-") as tmp:
        workdir = Path(tmp)
        (workdir / "requirements.txt").write_text("\n".join(pinned) + "\n", encoding="utf-8")
        requirements = str(workdir / "requirements.txt")
        data, error = _run(pip_audit_command(requirements), workdir)

    if error is not None:
        if errors is not None:
            errors.append(f"{location} (pip-audit failed: {error})")
        return findings

    skipped = [
        str(dep.get("name", "unknown"))
        for dep in data.get("dependencies", [])
        if isinstance(dep, dict) and dep.get("skip_reason")
    ]
    if skipped:
        findings.append(_not_audited_finding(skipped, location, "python"))
    return findings + parse_pip_audit(data, location)


def npm_audit_command(userconfig: str, globalconfig: str) -> List[str]:
    """Build the npm audit argv with every config source pinned.

    The audited tree's .npmrc is never read (npm runs on copies of the manifest
    and lockfile in an empty directory), and the user and global config point at
    empty files (npm refuses one file for both), so the registry, proxy and auth
    settings are ours.
    """
    return [
        "npm",
        "audit",
        "--json",
        "--registry",
        NPM_REGISTRY,
        "--userconfig",
        userconfig,
        "--globalconfig",
        globalconfig,
        "--ignore-scripts",
    ]


def check_node_dependencies(path: Path, errors: Optional[List[str]] = None) -> List[Finding]:
    """Audit package.json via its lockfile, reporting a scan that could not run."""
    if not (path / "package.json").is_file():
        return []

    with tempfile.TemporaryDirectory(prefix="aegis-npm-audit-") as tmp:
        workdir = Path(tmp)
        for name in _NPM_FILES:
            source = path / name
            # A symlinked manifest could point anywhere on the host; only copy
            # regular files.
            if source.is_file() and not source.is_symlink():
                shutil.copyfile(source, workdir / name)
        userconfig = workdir / ".empty-user-npmrc"
        globalconfig = workdir / ".empty-global-npmrc"
        userconfig.write_text("", encoding="utf-8")
        globalconfig.write_text("", encoding="utf-8")
        data, error = _run(npm_audit_command(str(userconfig), str(globalconfig)), workdir)

    # npm reports problems it understood (no lockfile, registry error) as JSON
    # with an "error" object and no vulnerabilities.
    npm_error = data.get("error")
    if error is None and isinstance(npm_error, dict):
        error = str(npm_error.get("summary") or npm_error.get("code") or "npm audit error")
        error = error.splitlines()[0][:200] if error else "npm audit error"
    if error is not None:
        if errors is not None:
            errors.append(f"package.json (npm audit failed: {error})")
        return []
    return parse_npm_audit(data, "package.json")
