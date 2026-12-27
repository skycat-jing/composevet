import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from composevet.cli import main

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text, name="compose.yaml"):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        return path

    def test_examples_exit_one(self):
        code, out, _ = self.run_cli([EXAMPLES])
        self.assertEqual(code, 1)
        self.assertIn("privileged", out)
        self.assertIn("docker-socket-mount", out)
        self.assertIn("plaintext-secret-env", out)

    def test_clean_example_exit_zero(self):
        code, out, _ = self.run_cli([os.path.join(EXAMPLES, "compose.clean.yaml")])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([EXAMPLES, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_medium(self):
        path = self.write(
            "services:\n  web:\n    image: nginx:1.27\n    user: '1000'\n    read_only: true\n"
            "    security_opt:\n      - seccomp:unconfined\n"
            "    deploy:\n      resources:\n        limits:\n          cpus: '1'\n"
            "    healthcheck:\n      test: ['CMD', 'true']\n"
        )
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, 0)
        code, out, _ = self.run_cli([path, "--fail-on", "medium"])
        self.assertEqual(code, 1)
        self.assertIn("seccomp-unconfined", out)

    def test_json_output(self):
        code, out, _ = self.run_cli([EXAMPLES, "--format", "json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 2)
        self.assertEqual(payload["services_scanned"], 4)
        self.assertGreater(payload["summary"]["high"], 0)
        self.assertTrue(any(f["rule"] == "docker-socket-mount" for f in payload["findings"]))

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("privileged", out)
        self.assertIn("docker-socket-mount", out)

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/compose.yaml"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_directory_scans_only_compose_names(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        good = os.path.join(folder, "docker-compose.yml")
        other = os.path.join(folder, "other.yml")
        with open(good, "w", encoding="utf-8") as handle:
            handle.write("services:\n  web:\n    image: nginx:1.27\n    privileged: true\n")
        with open(other, "w", encoding="utf-8") as handle:
            handle.write("services:\n  web:\n    image: nginx:1.27\n    privileged: true\n")
        code, out, _ = self.run_cli([folder])
        self.assertEqual(code, 1)
        self.assertIn("docker-compose.yml", out)
        self.assertNotIn("other.yml", out)

    def test_broken_yaml_is_reported_and_others_continue(self):
        bad = self.write("services:\n\tweb:\n", "compose.bad.yaml")
        code, out, err = self.run_cli([bad, os.path.join(EXAMPLES, "compose.clean.yaml")])
        self.assertEqual(code, 0)
        self.assertIn("tab indentation", err)
        self.assertIn("no findings", out)

    def test_empty_file_exits_two(self):
        path = self.write("# empty\n")
        code, _, err = self.run_cli([path])
        self.assertEqual(code, 2)
        self.assertIn("no YAML document", err)


if __name__ == "__main__":
    unittest.main()
