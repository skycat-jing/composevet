"""Rules for composevet: Docker Compose service checks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "privileged": "high",
    "docker-socket-mount": "high",
    "dangerous-capability": "high",
    "sensitive-bind-mount": "high",
    "host-namespace": "medium",
    "plaintext-secret-env": "medium",
    "seccomp-unconfined": "medium",
    "runs-as-root": "medium",
    "device-mount": "medium",
    "image-tag-latest": "low",
    "read-only-root-fs": "low",
    "missing-resource-limits": "low",
    "missing-healthcheck": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

DANGEROUS_CAPABILITIES = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "SYS_RAWIO",
    "DAC_READ_SEARCH",
    "SYS_BOOT",
    "MAC_ADMIN",
}

SENSITIVE_PATHS = (
    "/",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/var/run",
    "/run",
    "/boot",
    "/root",
    "/home",
)

SECRET_ENV_NAME = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)",
    re.IGNORECASE,
)

UNCONFINED_OPTIONS = ("seccomp:unconfined", "apparmor:unconfined")

VARIABLE_REFERENCE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*(?:(:?[-?])[^}]*)?\}?$")


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int = 0
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
            "source": self.source,
        }


def _finding(rule: str, message: str, subject: str) -> Finding:
    return Finding(rule=rule, severity=RULE_SEVERITY[rule], message=message, subject=subject)


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _volume_source(entry: Any) -> Tuple[str, str]:
    """Return (source, target) for a short or long syntax volume entry."""
    if isinstance(entry, str):
        parts = entry.split(":")
        if len(parts) == 1:
            return "", parts[0]
        return parts[0], parts[1]
    if isinstance(entry, dict):
        return _str(entry.get("source")), _str(entry.get("target"))
    return "", ""


def _is_sensitive_path(path: str) -> bool:
    if not path.startswith("/"):
        return False
    normalized = path.rstrip("/") or "/"
    for sensitive in SENSITIVE_PATHS:
        if normalized == sensitive:
            return True
        if sensitive != "/" and normalized.startswith(sensitive + "/"):
            return True
    return False


def _environment_pairs(environment: Any) -> List[Tuple[str, Any]]:
    pairs: List[Tuple[str, Any]] = []
    if isinstance(environment, dict):
        for key, value in environment.items():
            pairs.append((str(key), value))
    elif isinstance(environment, list):
        for entry in environment:
            text = str(entry)
            if "=" in text:
                key, value = text.split("=", 1)
                pairs.append((key, value))
            else:
                pairs.append((text, None))
    return pairs


def _analyse_service(name: str, service: Dict[str, Any], subject: str) -> List[Finding]:
    findings: List[Finding] = []
    where = f"{subject} service {name}"

    if service.get("privileged") is True:
        findings.append(_finding("privileged", f"service {name} runs privileged", where))

    network_mode = _str(service.get("network_mode"))
    if network_mode == "host":
        findings.append(_finding("host-namespace", f"service {name} uses network_mode: host", where))
    if _str(service.get("pid")) == "host":
        findings.append(_finding("host-namespace", f"service {name} uses pid: host", where))
    if _str(service.get("ipc")) == "host":
        findings.append(_finding("host-namespace", f"service {name} uses ipc: host", where))

    for entry in _list(service.get("volumes")):
        source, target = _volume_source(entry)
        if not source:
            continue
        if source == "/var/run/docker.sock" or source.endswith("/docker.sock"):
            findings.append(
                _finding("docker-socket-mount", f"service {name} mounts the Docker socket ({source})", where)
            )
        elif _is_sensitive_path(source):
            findings.append(
                _finding(
                    "sensitive-bind-mount",
                    f"service {name} bind-mounts sensitive path {source} to {target or '?'}",
                    where,
                )
            )

    capabilities = _list(service.get("cap_add"))
    dangerous = sorted(str(cap) for cap in capabilities if str(cap).upper() in DANGEROUS_CAPABILITIES)
    if dangerous:
        findings.append(
            _finding("dangerous-capability", f"service {name} adds capability {', '.join(dangerous)}", where)
        )

    for option in _list(service.get("security_opt")):
        text = str(option).strip().lower()
        if text in UNCONFINED_OPTIONS:
            findings.append(
                _finding("seccomp-unconfined", f"service {name} sets security_opt {option}", where)
            )

    user = service.get("user")
    if user in (None, ""):
        findings.append(_finding("runs-as-root", f"service {name} does not set user (defaults to root)", where))
    elif str(user).split(":")[0] in ("0", "root"):
        findings.append(_finding("runs-as-root", f"service {name} runs as root (user: {user})", where))

    for device in _list(service.get("devices")):
        findings.append(
            _finding("device-mount", f"service {name} maps host device {device}", where)
        )

    image = _str(service.get("image"))
    if image and "@" not in image:
        last = image.rsplit("/", 1)[-1]
        if ":" not in last:
            findings.append(_finding("image-tag-latest", f"service {name} image has no tag: {image}", where))
        elif last.rsplit(":", 1)[1] == "latest":
            findings.append(_finding("image-tag-latest", f"service {name} image uses :latest: {image}", where))

    if service.get("read_only") is not True:
        findings.append(_finding("read-only-root-fs", f"service {name} does not set read_only: true", where))

    limits = _dict(_dict(_dict(service.get("deploy")).get("resources")).get("limits"))
    has_legacy_limit = bool(service.get("mem_limit") or service.get("cpus"))
    if not limits and not has_legacy_limit:
        findings.append(
            _finding("missing-resource-limits", f"service {name} has no resource limits", where)
        )

    if not service.get("healthcheck"):
        findings.append(_finding("missing-healthcheck", f"service {name} has no healthcheck", where))

    for key, value in _environment_pairs(service.get("environment")):
        if value is None or value == "":
            continue
        if VARIABLE_REFERENCE.match(str(value).strip()):
            continue
        if SECRET_ENV_NAME.search(key):
            findings.append(
                _finding(
                    "plaintext-secret-env",
                    f"environment {key} has a literal value; use an env_file, a secret or a variable reference",
                    where,
                )
            )

    return findings


def analyse_document(doc: Any) -> List[Finding]:
    if not isinstance(doc, dict):
        return []
    project = _str(doc.get("name")) or "compose"
    findings: List[Finding] = []
    for name, service in _dict(doc.get("services")).items():
        if isinstance(service, dict):
            findings.extend(_analyse_service(str(name), service, project))
    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.subject, f.rule),
    )
