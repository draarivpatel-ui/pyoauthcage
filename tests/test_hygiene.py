from __future__ import annotations

import ast
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def repo_files():
    try:
        raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=str(ROOT), stderr=subprocess.DEVNULL)
        return [ROOT / part for part in raw.decode("utf-8", "surrogateescape").split("\0") if part and (ROOT / part).is_file()]
    except (OSError, subprocess.CalledProcessError):
        skipped = {".git", "build", "dist", "__pycache__"}
        return [path for path in ROOT.rglob("*") if path.is_file() and not any(part in skipped or part.endswith(".egg-info") for part in path.parts)]


def text_files():
    output = []
    for path in repo_files():
        try:
            output.append((path, path.read_text(encoding="utf-8")))
        except UnicodeDecodeError:
            pass
    return output


class RepoHygieneTests(unittest.TestCase):
    def test_required_files_exist(self):
        for rel in (
            "README.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md", "LICENSE", "MANIFEST.in",
            "pyproject.toml", ".gitignore", ".gitattributes", ".github/workflows/ci.yml",
            ".github/workflows/publish.yml", "scripts/check_dist.py", "src/pyoauthcage/py.typed",
            "src/pyoauthcage/__main__.py",
        ):
            with self.subTest(path=rel):
                self.assertTrue((ROOT / rel).is_file(), rel)

    def test_no_em_or_en_dash(self):
        for path, text in text_files():
            if path == Path(__file__).resolve():
                continue
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertNotIn(chr(0x2014), text)
                self.assertNotIn(chr(0x2013), text)

    def test_no_local_user_paths(self):
        marker = "/" + "Users" + "/"
        for path, text in text_files():
            if path == Path(__file__).resolve():
                continue
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertNotIn(marker, text)

    def test_no_private_key_material(self):
        markers = ("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY", "npm_", "pypi-" + "AgEI")
        for path, text in text_files():
            if path == Path(__file__).resolve():
                continue
            with self.subTest(path=path.relative_to(ROOT)):
                for marker in markers:
                    self.assertNotIn(marker, text)

    def test_no_bytecode_or_build_artifacts(self):
        for path in repo_files():
            rel = str(path.relative_to(ROOT))
            with self.subTest(path=rel):
                self.assertNotIn("__pycache__", rel)
                self.assertFalse(rel.endswith((".pyc", ".pyo")))
                self.assertFalse(rel.startswith(("build/", "dist/")))

    def test_license_is_mit(self):
        text = (ROOT / "LICENSE").read_text()
        self.assertIn("MIT License", text)
        self.assertIn("Permission is hereby granted", text)

    def test_pyproject_zero_runtime_dependencies(self):
        text = (ROOT / "pyproject.toml").read_text()
        self.assertIn("dependencies = []", text)
        self.assertNotIn("Requires-Dist", text)

    def test_pyproject_python_floor_and_scripts(self):
        text = (ROOT / "pyproject.toml").read_text()
        self.assertIn('requires-python = ">=3.9"', text)
        self.assertIn('pyoauthcage = "pyoauthcage.cli:main"', text)
        self.assertIn('pyoauthcage = ["py.typed"]', text)

    def test_pyproject_classifiers_cover_supported_versions(self):
        text = (ROOT / "pyproject.toml").read_text()
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn("Programming Language :: Python :: " + version, text)

    def test_ci_ubuntu_and_python_matrix(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("ubuntu-24.04", text)
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn('"' + version + '"', text)
        self.assertIn("python3 -m unittest discover -s tests", text)

    def test_publish_is_release_only(self):
        text = (ROOT / ".github/workflows/publish.yml").read_text()
        self.assertIn("release:", text)
        self.assertIn("published", text)
        self.assertNotIn("workflow_dispatch", text)

    def test_publish_oidc_hardening(self):
        text = (ROOT / ".github/workflows/publish.yml").read_text()
        self.assertIn("environment: pypi", text)
        self.assertIn("id-token: write", text)
        self.assertIn("ubuntu-24.04", text)

    def test_workflows_do_not_use_credentials(self):
        for rel in (".github/workflows/ci.yml", ".github/workflows/publish.yml"):
            text = (ROOT / rel).read_text()
            with self.subTest(path=rel):
                self.assertNotIn("PYPI_TOKEN", text)
                self.assertNotIn("password:", text)

    def test_examples_exist(self):
        examples = sorted((ROOT / "examples").glob("*.py"))
        self.assertEqual(len(examples), 3)

    def test_examples_use_source_import_pattern(self):
        for path in (ROOT / "examples").glob("*.py"):
            with self.subTest(path=path.name):
                text = path.read_text()
                self.assertIn("pyoauthcage", text)
                compile(text, str(path), "exec")

    def test_python_files_parse(self):
        for path in list((ROOT / "src").rglob("*.py")) + list((ROOT / "tests").rglob("*.py")) + list((ROOT / "examples").rglob("*.py")):
            with self.subTest(path=path.relative_to(ROOT)):
                ast.parse(path.read_text(), filename=str(path))

    def test_no_tabs_or_trailing_whitespace_in_python(self):
        for path in list((ROOT / "src").rglob("*.py")) + list((ROOT / "tests").rglob("*.py")):
            with self.subTest(path=path.relative_to(ROOT)):
                for line in path.read_text().splitlines():
                    self.assertNotIn("\t", line)
                    self.assertEqual(line, line.rstrip())

    def test_no_conflict_markers(self):
        for path, text in text_files():
            if path == Path(__file__).resolve():
                continue
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertNotIn("<<<<<<<", text)
                self.assertNotIn(">>>>>>>", text)

    def test_no_todo_fixme_markers(self):
        self_path = Path(__file__).resolve()
        for path in list((ROOT / "src").rglob("*.py")) + list((ROOT / "tests").rglob("*.py")):
            if path == self_path:
                continue
            with self.subTest(path=path.relative_to(ROOT)):
                text = path.read_text()
                self.assertNotIn("TODO", text)
                self.assertNotIn("FIXME", text)

    def test_readme_documents_security_boundaries(self):
        text = (ROOT / "README.md").read_text()
        for term in ("PKCE", "S256", "RFC 9207", "RFC 9700", "SSRF", "redirect_uri", "mix-up"):
            self.assertIn(term, text)

    def test_security_doc_has_reporting_path(self):
        text = (ROOT / "SECURITY.md").read_text()
        self.assertIn("GitHub", text)
        self.assertIn("security", text.lower())

    def test_changelog_has_version(self):
        text = (ROOT / "CHANGELOG.md").read_text()
        self.assertIn("1.0.0", text)

    def test_gitignore_covers_artifacts(self):
        text = (ROOT / ".gitignore").read_text()
        for term in ("__pycache__", "*.py[cod]", "build/", "dist/", "*.egg-info"):
            self.assertIn(term, text)

    def test_check_dist_script_is_executable_logic(self):
        text = (ROOT / "scripts/check_dist.py").read_text()
        for term in ("py.typed", "Requires-Dist", "__pycache__", "PKG-INFO", "METADATA"):
            self.assertIn(term, text)

    def test_test_count_contract(self):
        import unittest as unit
        suite = unit.defaultTestLoader.discover(str(ROOT / "tests"))
        count = suite.countTestCases()
        self.assertGreaterEqual(count, 700)

if __name__ == "__main__":
    unittest.main()
