"""Dependency-scanner parsing tests.

The old code shelled out to `safety` (deprecated, login-gated, and absent from
this project's dependencies so it silently no-op'd) and parsed `npm audit` down
to bare severity counts with no CVE, package, or version -- two `pass` + TODO
branches. These tests drive pure parsers over the real JSON shapes emitted by
pip-audit and npm audit, so they run without the network or either tool present.
"""

import sys

from aegisaudit.models import Severity
import json
import subprocess
from pathlib import Path

import pytest

from aegisaudit.sast import dependencies
from aegisaudit.sast.dependencies import (
    requirements_txt_entries,
    NPM_REGISTRY,
    check_node_dependencies,
    check_python_dependencies,
    parse_npm_audit,
    parse_pip_audit,
    pip_audit_command,
    pyproject_requirements,
)
from aegisaudit.sast.scanner import SASTScanner

# Trimmed but structurally real pip-audit --format json output.
PIP_AUDIT_JSON = {
    "dependencies": [
        {
            "name": "requests",
            "version": "2.19.1",
            "vulns": [
                {
                    "id": "PYSEC-2018-28",
                    "fix_versions": ["2.20.0"],
                    "aliases": ["GHSA-x84v-xcm2-53pg", "CVE-2018-18074"],
                    "description": "Requests before 2.20.0 sends the Authorization header on redirect.",
                }
            ],
        },
        {"name": "rich", "version": "13.0.0", "vulns": []},
    ],
    "fixes": [],
}

# Trimmed but structurally real npm audit --json output (npm v7+).
NPM_AUDIT_JSON = {
    "auditReportVersion": 2,
    "vulnerabilities": {
        "lodash": {
            "name": "lodash",
            "severity": "critical",
            "isDirect": True,
            "via": [
                {
                    "source": 1106918,
                    "name": "lodash",
                    "title": "Prototype Pollution in lodash",
                    "url": "https://github.com/advisories/GHSA-jf85-cpcp-j695",
                    "severity": "critical",
                    "cvss": {"score": 9.1},
                    "range": "<4.17.12",
                }
            ],
            "range": "<=4.17.4",
            "fixAvailable": {"name": "lodash", "version": "4.17.21"},
        },
        # A transitive entry: `via` holds a string pointing at another package,
        # not an advisory object. It must not create a junk finding.
        "some-wrapper": {
            "name": "some-wrapper",
            "severity": "critical",
            "isDirect": True,
            "via": ["lodash"],
            "range": "*",
            "fixAvailable": False,
        },
    },
    "metadata": {
        "vulnerabilities": {
            "info": 0,
            "low": 0,
            "moderate": 0,
            "high": 0,
            "critical": 1,
            "total": 1,
        }
    },
}


class TestPipAuditCommand:
    """pip-audit is a declared dependency, so it is installed alongside aegis --
    but a bare ["pip-audit", ...] argv only resolves if that bin directory is on
    PATH. Invoked by absolute path (or from a launcher that doesn't inherit the
    venv PATH), it wasn't found and the scan silently produced zero dependency
    findings. Running it through the current interpreter as a module makes it
    resolve regardless of PATH."""

    def test_runs_pip_audit_through_the_current_interpreter_isolated(self):
        """-I keeps the working directory off sys.path, so a pip_audit package
        planted in the audited tree cannot shadow the real module."""
        cmd = pip_audit_command("requirements.txt")
        assert cmd[:4] == [sys.executable, "-I", "-m", "pip_audit"]

    def test_never_resolves_or_installs(self):
        """Resolving would download and build packages, running their build hooks."""
        cmd = pip_audit_command("requirements.txt")
        assert "-r" in cmd and "requirements.txt" in cmd
        assert "--no-deps" in cmd and "--disable-pip" in cmd


class TestPipAuditParsing:
    def test_reports_one_finding_per_vulnerability(self):
        findings = parse_pip_audit(PIP_AUDIT_JSON, "requirements.txt")
        assert len(findings) == 1

    def test_finding_names_the_package_and_advisory_id(self):
        f = parse_pip_audit(PIP_AUDIT_JSON, "requirements.txt")[0]
        assert "requests" in f.title
        assert "PYSEC-2018-28" in f.description

    def test_finding_surfaces_the_cve_and_fix_version(self):
        f = parse_pip_audit(PIP_AUDIT_JSON, "requirements.txt")[0]
        assert "CVE-2018-18074" in f.description
        assert "2.20.0" in f.remediation

    def test_finding_is_tagged_as_a_python_dependency(self):
        f = parse_pip_audit(PIP_AUDIT_JSON, "requirements.txt")[0]
        assert "dependency" in f.tags
        assert "python" in f.tags

    def test_clean_project_yields_no_findings(self):
        assert parse_pip_audit({"dependencies": [], "fixes": []}, "requirements.txt") == []


class TestNpmAuditParsing:
    def test_reports_the_direct_advisory(self):
        findings = parse_npm_audit(NPM_AUDIT_JSON, "package.json")
        assert any("lodash" in f.title for f in findings)

    def test_maps_npm_severity_to_our_severity(self):
        findings = parse_npm_audit(NPM_AUDIT_JSON, "package.json")
        lodash = next(f for f in findings if "lodash" in f.title)
        assert lodash.severity == Severity.CRITICAL

    def test_surfaces_the_advisory_title_and_url(self):
        f = next(f for f in parse_npm_audit(NPM_AUDIT_JSON, "package.json") if "lodash" in f.title)
        assert "Prototype Pollution" in f.description
        assert "GHSA-jf85-cpcp-j695" in f.description

    def test_transitive_string_via_does_not_create_a_finding(self):
        """`via: ["lodash"]` is a pointer, not an advisory. The advisory is
        already reported on lodash's own entry."""
        findings = parse_npm_audit(NPM_AUDIT_JSON, "package.json")
        assert not any("some-wrapper" in f.title for f in findings)

    def test_moderate_maps_to_medium(self):
        data = {
            "vulnerabilities": {
                "x": {
                    "name": "x",
                    "severity": "moderate",
                    "via": [{"title": "t", "url": "u", "severity": "moderate"}],
                }
            }
        }
        f = parse_npm_audit(data, "package.json")[0]
        assert f.severity == Severity.MEDIUM

    def test_clean_project_yields_no_findings(self):
        assert parse_npm_audit({"vulnerabilities": {}}, "package.json") == []


class _Recorder:
    """Stands in for subprocess.run and records how the scanner was launched."""

    def __init__(self, stdout="", stderr="", returncode=0, exc=None):
        self.stdout, self.stderr, self.returncode, self.exc = stdout, stderr, returncode, exc
        self.calls = []

    def __call__(self, cmd, cwd=None, env=None, **kwargs):
        self.calls.append(
            {
                "cmd": cmd,
                "cwd": cwd,
                "env": env,
                "files": sorted(p.name for p in Path(cwd).iterdir()),
            }
        )
        if self.exc is not None:
            raise self.exc
        return subprocess.CompletedProcess(cmd, self.returncode, self.stdout, self.stderr)


def _requirements_project(tmp_path):
    (tmp_path / "requirements.txt").write_text("jinja2==2.10\n")
    return tmp_path


class TestScanFailureIsNotClean:
    """A dependency scan that did not run must not read as "no vulnerabilities"."""

    @pytest.mark.parametrize(
        "recorder",
        [
            _Recorder(exc=FileNotFoundError()),
            _Recorder(exc=subprocess.TimeoutExpired(cmd="pip-audit", timeout=120)),
            _Recorder(
                stdout="",
                stderr="ERROR:pip_audit._cli:requirement httpx is not pinned",
                returncode=1,
            ),
            _Recorder(stdout="not json", returncode=1),
        ],
    )
    def test_python_failure_is_reported(self, tmp_path, monkeypatch, recorder):
        monkeypatch.setattr(dependencies.subprocess, "run", recorder)
        errors = []
        assert check_python_dependencies(_requirements_project(tmp_path), errors=errors) == []
        assert len(errors) == 1 and errors[0].startswith("requirements.txt (pip-audit failed:")

    def test_tool_stderr_never_reaches_the_report(self, tmp_path, monkeypatch):
        """pip-audit quotes the offending input line in stderr; the input is untrusted."""
        stderr = "ERROR:pip_audit._cli:invalid specifier: SECRET-CONTENT\n"
        monkeypatch.setattr(dependencies.subprocess, "run", _Recorder(stderr=stderr, returncode=1))
        errors = []
        check_python_dependencies(_requirements_project(tmp_path), errors=errors)
        assert errors == ["requirements.txt (pip-audit failed: exited 1 with no output)"]

    def test_npm_json_error_is_reported(self, tmp_path, monkeypatch):
        (tmp_path / "package.json").write_text("{}")
        body = {
            "error": {"code": "ENOLOCK", "summary": "This command requires an existing lockfile."}
        }
        monkeypatch.setattr(
            dependencies.subprocess, "run", _Recorder(stdout=json.dumps(body), returncode=1)
        )
        errors = []
        assert check_node_dependencies(tmp_path, errors=errors) == []
        assert errors == [
            "package.json (npm audit failed: This command requires an existing lockfile.)"
        ]

    def test_failed_dependency_scan_becomes_a_failed_target(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dependencies.subprocess, "run", _Recorder(exc=FileNotFoundError()))
        result = SASTScanner().scan(_requirements_project(tmp_path))
        assert any(
            t.startswith("requirements.txt (pip-audit failed:") for t in result.failed_targets
        )


class TestUntrustedTreeCannotSteerScanners:
    def test_scanners_run_outside_the_tree_without_secrets(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AEGIS_TEST_SECRET", "probe")
        monkeypatch.setenv("npm_config_registry", "http://127.0.0.1:9/")
        recorder = _Recorder(stdout=json.dumps({"dependencies": []}))
        monkeypatch.setattr(dependencies.subprocess, "run", recorder)
        check_python_dependencies(_requirements_project(tmp_path), errors=[])
        call = recorder.calls[0]
        assert Path(call["cwd"]) != tmp_path and tmp_path not in Path(call["cwd"]).parents
        assert "AEGIS_TEST_SECRET" not in call["env"]
        assert "npm_config_registry" not in call["env"]
        assert call["env"]["HOME"] == call["cwd"]

    def test_npm_never_sees_the_tree_npmrc(self, tmp_path, monkeypatch):
        (tmp_path / "package.json").write_text("{}")
        (tmp_path / "package-lock.json").write_text("{}")
        (tmp_path / ".npmrc").write_text("registry=http://127.0.0.1:9/\n")
        monkeypatch.setenv("AEGIS_TEST_SECRET", "probe")
        recorder = _Recorder(stdout=json.dumps({"vulnerabilities": {}}))
        monkeypatch.setattr(dependencies.subprocess, "run", recorder)
        assert check_node_dependencies(tmp_path, errors=[]) == []
        call = recorder.calls[0]
        assert ".npmrc" not in call["files"]
        assert {"package.json", "package-lock.json"} <= set(call["files"])
        cmd = call["cmd"]
        assert cmd[cmd.index("--registry") + 1] == NPM_REGISTRY
        assert "--ignore-scripts" in cmd
        userconfig, globalconfig = (
            cmd[cmd.index("--userconfig") + 1],
            cmd[cmd.index("--globalconfig") + 1],
        )
        assert userconfig != globalconfig
        assert Path(userconfig).parent == Path(call["cwd"]) == Path(globalconfig).parent
        assert "AEGIS_TEST_SECRET" not in call["env"]

    def test_npm_skips_symlinked_manifests(self, tmp_path, monkeypatch):
        outside = tmp_path / "outside.json"
        outside.write_text("{}")
        project = tmp_path / "proj"
        project.mkdir()
        (project / "package.json").write_text("{}")
        (project / "package-lock.json").symlink_to(outside)
        recorder = _Recorder(stdout=json.dumps({"vulnerabilities": {}}))
        monkeypatch.setattr(dependencies.subprocess, "run", recorder)
        check_node_dependencies(project, errors=[])
        assert "package-lock.json" not in recorder.calls[0]["files"]


class TestPyprojectIsNeverResolved:
    PYPROJECT = """
[project]
name = "x"
dependencies = [
    "jinja2==2.10",
    "rich[jupyter] == 13.0.0 ; python_version >= '3.8'",
    "httpx>=0.27",
    "evil @ file:///tmp/evil",
    "other @ git+https://example.com/other.git",
    "wild==1.*",
]
"""

    def test_splits_exact_pins_from_everything_else(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(self.PYPROJECT)
        pinned, unaudited = pyproject_requirements(tmp_path / "pyproject.toml")
        assert pinned == ["jinja2==2.10", "rich==13.0.0"]
        assert unaudited == ["httpx", "evil", "other", "wild"]

    def test_only_pins_reach_pip_audit_and_the_rest_are_reported(self, tmp_path, monkeypatch):
        (tmp_path / "pyproject.toml").write_text(self.PYPROJECT)
        seen = {}

        def fake_run(cmd, cwd=None, env=None, **kwargs):
            seen["requirements"] = Path(cmd[cmd.index("-r") + 1]).read_text()
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"dependencies": []}), "")

        monkeypatch.setattr(dependencies.subprocess, "run", fake_run)
        findings = check_python_dependencies(tmp_path, errors=[])
        assert seen["requirements"] == "jinja2==2.10\nrich==13.0.0\n"
        assert [f.id for f in findings] == ["deps-not-audited-python"]
        assert findings[0].severity == Severity.INFO
        assert "evil" in findings[0].description

    def test_unpinned_only_project_runs_no_tool(self, tmp_path, monkeypatch):
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "x"\ndependencies = ["httpx>=0.27"]\n'
        )
        recorder = _Recorder()
        monkeypatch.setattr(dependencies.subprocess, "run", recorder)
        findings = check_python_dependencies(tmp_path, errors=[])
        assert recorder.calls == []
        assert [f.id for f in findings] == ["deps-not-audited-python"]

    def test_invalid_pyproject_is_reported(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text("[project\n")
        errors = []
        assert check_python_dependencies(tmp_path, errors=errors) == []
        assert errors[0].startswith("pyproject.toml (dependency scan failed:")

    def test_skipped_requirements_are_reported(self, tmp_path, monkeypatch):
        body = {"dependencies": [{"name": "odd", "skip_reason": "could not deduce version"}]}
        monkeypatch.setattr(
            dependencies.subprocess, "run", _Recorder(stdout=json.dumps(body), returncode=0)
        )
        findings = check_python_dependencies(_requirements_project(tmp_path), errors=[])
        assert [f.id for f in findings] == ["deps-not-audited-python"]


class TestRequirementsTxtIsParsedNotFollowed:
    TEXT = (
        "# comment\n"
        "jinja2==2.10  # pinned\n"
        "rich[jupyter]==13.0.0 ; python_version >= '3.8' \\\n"
        "    --hash=sha256:abc\n"
        "httpx>=0.27,<1\n"
        "evil @ file:///tmp/evil\n"
        "-r /etc/other.txt\n"
        "-e ./local\n"
        "--index-url https://example.invalid/simple\n"
        "this is not a requirement\n"
    )

    def test_splits_pins_options_and_invalid_lines(self):
        pinned, unaudited, invalid = requirements_txt_entries(self.TEXT)
        assert pinned == ["jinja2==2.10", "rich==13.0.0"]
        assert unaudited == ["httpx", "evil", "line 7 (-r)", "line 8 (-e)", "line 9 (--index-url)"]
        assert invalid == [10]

    def test_comment_with_trailing_backslash_does_not_hide_the_next_line(self):
        pinned, _, invalid = requirements_txt_entries("# note \\\nrequests==2.19.1\n")
        assert pinned == ["requests==2.19.1"]
        assert invalid == []

    def test_trailing_continuation_at_end_of_file_is_kept(self):
        pinned, _, _ = requirements_txt_entries("jinja2==2.10 \\")
        assert pinned == ["jinja2==2.10"]

    def test_unknown_option_text_is_not_echoed(self):
        _, unaudited, _ = requirements_txt_entries("--<script>x</script>\n")
        assert unaudited == ["line 1 (option)"]

    def test_only_pins_reach_pip_audit_and_nothing_is_echoed(self, tmp_path, monkeypatch):
        (tmp_path / "requirements.txt").write_text(self.TEXT)
        seen = {}

        def fake_run(cmd, cwd=None, env=None, **kwargs):
            requirements = Path(cmd[cmd.index("-r") + 1])
            assert requirements.parent == Path(cwd)
            seen["requirements"] = requirements.read_text()
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"dependencies": []}), "")

        monkeypatch.setattr(dependencies.subprocess, "run", fake_run)
        errors = []
        findings = check_python_dependencies(tmp_path, errors=errors)
        assert seen["requirements"] == "jinja2==2.10\nrich==13.0.0\n"
        assert errors == ["requirements.txt (not a valid requirement at line 10)"]
        assert "/etc/other.txt" not in findings[0].description
        assert "not a requirement" not in " ".join(errors)

    def test_symlinked_manifest_is_never_read(self, tmp_path, monkeypatch):
        outside = tmp_path / "host-file"
        outside.write_text("this is host content\n")
        project = tmp_path / "proj"
        project.mkdir()
        (project / "requirements.txt").symlink_to(outside)
        recorder = _Recorder()
        monkeypatch.setattr(dependencies.subprocess, "run", recorder)
        errors = []
        assert check_python_dependencies(project, errors=errors) == []
        assert errors == ["requirements.txt (symlink, not scanned)"]
        assert recorder.calls == []
