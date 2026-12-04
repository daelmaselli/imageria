"""Read-only Renovate execution for Dockerfiles."""
import subprocess

import core_analysis


def renovate_dockerfile(content, filename):
    result = subprocess.run([
            "docker", "run", "--rm", "-i", "--user", "0:0", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "128", "--memory", "1g", "-e", "LOG_LEVEL=debug", "-e", "LOG_FORMAT=json",
            "-e", "RENOVATE_ENABLED_MANAGERS=dockerfile", "--entrypoint", "sh", "renovate/renovate:44.263.6", "-c",
            "mkdir -p /tmp/imageria && cat > /tmp/imageria/Dockerfile && cd /tmp/imageria && exec renovate --platform=local --dry-run=lookup"
        ], input=content, capture_output=True, timeout=900)
    if result.returncode:
        raise ValueError("Renovate could not complete the check; verify image availability, network and registry access.")
    return core_analysis.parse_renovate_output(result.stdout.decode("utf-8", errors="replace"), content.decode("utf-8"), filename)


