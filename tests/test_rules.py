import unittest

from composevet.rules import RULE_SEVERITY, analyse_document, sort_findings
from composevet.yamlmini import parse_yaml


def findings_for(text):
    findings = []
    for document in parse_yaml(text):
        findings.extend(analyse_document(document))
    return findings


def rules_for(text):
    return sorted(f.rule for f in findings_for(text))


CLEAN_SERVICE = """services:
  web:
    image: nginx:1.27.3
    user: "10001:10001"
    read_only: true
    security_opt:
      - no-new-privileges:true
    environment:
      APP_MODE: production
    deploy:
      resources:
        limits:
          cpus: "0.5"
          memory: 256M
    healthcheck:
      test: ["CMD", "true"]
"""


def with_extra(extra_lines):
    return CLEAN_SERVICE + extra_lines


class ServiceRuleTests(unittest.TestCase):
    def test_clean_service(self):
        self.assertEqual(findings_for(CLEAN_SERVICE), [])

    def test_privileged(self):
        text = with_extra("    privileged: true\n")
        findings = findings_for(text)
        self.assertEqual([f.rule for f in findings], ["privileged"])
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].subject, "compose service web")

    def test_docker_socket_mount_short_and_long(self):
        text = CLEAN_SERVICE + (
            "    volumes:\n"
            "      - /var/run/docker.sock:/var/run/docker.sock\n"
        )
        findings = findings_for(text)
        self.assertEqual([f.rule for f in findings], ["docker-socket-mount"])
        self.assertIn("/var/run/docker.sock", findings[0].message)

        long_syntax = CLEAN_SERVICE + (
            "    volumes:\n"
            "      - type: bind\n"
            "        source: /var/run/docker.sock\n"
            "        target: /var/run/docker.sock\n"
        )
        self.assertEqual(rules_for(long_syntax), ["docker-socket-mount"])

    def test_sensitive_bind_mount(self):
        text = CLEAN_SERVICE + "    volumes:\n      - /etc:/host-etc:ro\n"
        self.assertEqual(rules_for(text), ["sensitive-bind-mount"])

    def test_named_volume_is_not_sensitive(self):
        text = CLEAN_SERVICE + "    volumes:\n      - data:/var/lib/data\n"
        self.assertEqual(findings_for(text), [])

    def test_dangerous_capability(self):
        text = CLEAN_SERVICE + "    cap_add:\n      - SYS_ADMIN\n      - NET_BIND_SERVICE\n"
        findings = findings_for(text)
        self.assertEqual([f.rule for f in findings], ["dangerous-capability"])
        self.assertIn("SYS_ADMIN", findings[0].message)
        self.assertNotIn("NET_BIND_SERVICE", findings[0].message)

    def test_host_namespace(self):
        self.assertEqual(rules_for(CLEAN_SERVICE + "    network_mode: host\n"), ["host-namespace"])
        self.assertEqual(rules_for(CLEAN_SERVICE + "    pid: host\n"), ["host-namespace"])
        self.assertEqual(rules_for(CLEAN_SERVICE + "    ipc: host\n"), ["host-namespace"])
        self.assertEqual(rules_for(CLEAN_SERVICE + "    network_mode: bridge\n"), [])

    def test_seccomp_unconfined(self):
        self.assertEqual(
            rules_for(CLEAN_SERVICE + "    security_opt:\n      - seccomp:unconfined\n"),
            ["seccomp-unconfined"],
        )

    def test_runs_as_root(self):
        text = (
            "services:\n  web:\n    image: nginx:1.27\n    read_only: true\n    user: root\n"
            "    deploy:\n      resources:\n        limits:\n          cpus: '1'\n"
            "    healthcheck:\n      test: ['CMD', 'true']\n"
        )
        findings = findings_for(text)
        self.assertEqual([f.rule for f in findings], ["runs-as-root"])
        self.assertIn("user: root", findings[0].message)

        text = text.replace("    user: root\n", "")
        findings = findings_for(text)
        self.assertEqual([f.rule for f in findings], ["runs-as-root"])
        self.assertIn("does not set user", findings[0].message)

    def test_device_mount(self):
        text = CLEAN_SERVICE + "    devices:\n      - /dev/sda:/dev/sda\n"
        self.assertEqual(rules_for(text), ["device-mount"])

    def test_image_tags(self):
        base = CLEAN_SERVICE
        self.assertEqual(rules_for(base.replace("nginx:1.27.3", "nginx")), ["image-tag-latest"])
        self.assertEqual(rules_for(base.replace("nginx:1.27.3", "nginx:latest")), ["image-tag-latest"])
        self.assertEqual(rules_for(base.replace("nginx:1.27.3", "nginx@sha256:abc")), [])

    def test_plaintext_secret_env_map_and_list(self):
        text = CLEAN_SERVICE + (
            "    environment:\n"
            "      APP_MODE: production\n"
            "      DB_PASSWORD: changeme\n"
            "      API_TOKEN: tok_123\n"
        )
        findings = [f for f in findings_for(text) if f.rule == "plaintext-secret-env"]
        self.assertEqual(len(findings), 2)
        messages = " ".join(f.message for f in findings)
        self.assertIn("DB_PASSWORD", messages)
        self.assertIn("API_TOKEN", messages)
        self.assertNotIn("changeme", messages)

        listed = CLEAN_SERVICE + "    environment:\n      - SECRET_KEY=plain\n"
        self.assertEqual(rules_for(listed), ["plaintext-secret-env"])

    def test_variable_reference_and_empty_value_are_not_plaintext(self):
        text = CLEAN_SERVICE + (
            "    environment:\n"
            "      DB_PASSWORD: ${DB_PASSWORD}\n"
            "      API_TOKEN: $API_TOKEN\n"
            "      SECRET_KEY:\n"
        )
        self.assertEqual(findings_for(text), [])

        listed = CLEAN_SERVICE + "    environment:\n      - DB_PASSWORD\n"
        self.assertEqual(findings_for(listed), [])

    def test_read_only_and_limits_and_healthcheck(self):
        text = (
            "services:\n  web:\n    image: nginx:1.27\n    user: '1000'\n"
            "    deploy:\n      resources:\n        limits:\n          cpus: '1'\n"
        )
        self.assertEqual(
            rules_for(text),
            ["missing-healthcheck", "read-only-root-fs"],
        )
        text = (
            "services:\n  web:\n    image: nginx:1.27\n    user: '1000'\n    read_only: true\n"
            "    healthcheck:\n      test: ['CMD', 'true']\n"
        )
        self.assertEqual(rules_for(text), ["missing-resource-limits"])
        legacy = (
            "services:\n  web:\n    image: nginx:1.27\n    user: '1000'\n    read_only: true\n"
            "    mem_limit: 256m\n    healthcheck:\n      test: ['CMD', 'true']\n"
        )
        self.assertEqual(findings_for(legacy), [])

    def test_multiple_services(self):
        text = CLEAN_SERVICE + (
            "  api:\n    image: api:1.0\n    user: '1000'\n    read_only: true\n"
            "    privileged: true\n    deploy:\n      resources:\n        limits:\n          cpus: '1'\n"
            "    healthcheck:\n      test: ['CMD', 'true']\n"
        )
        findings = findings_for(text)
        self.assertEqual([f.rule for f in findings], ["privileged"])
        self.assertEqual(findings[0].subject, "compose service api")

    def test_non_compose_document_is_ignored(self):
        self.assertEqual(findings_for("kind: ConfigMap\ndata:\n  a: b\n"), [])

    def test_sort_findings(self):
        text = CLEAN_SERVICE + "    privileged: true\n    image: nginx\n"
        ordered = sort_findings(findings_for(text))
        self.assertEqual(ordered[0].severity, "high")
        self.assertEqual(ordered[-1].severity, "low")

    def test_every_rule_has_a_severity(self):
        self.assertTrue(all(sev in ("low", "medium", "high") for sev in RULE_SEVERITY.values()))


if __name__ == "__main__":
    unittest.main()
