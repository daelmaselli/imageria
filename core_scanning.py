"""Container image scanning, independent of HTTP and presentation."""
import json
import os
import re
import subprocess


def scan_image(image, source, cache_dir, platform=None):
        command = ["trivy", "image", "--image-src", source, "--scanners", "vuln", "--format", "json", "--quiet", "--cache-dir", str(cache_dir)]
        if platform:
            if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?", platform):
                raise ValueError("Invalid platform.")
            command.extend(["--platform", platform])
        command.append(image)
        result = subprocess.run(
            command,
            capture_output=True, text=True, timeout=900, env=dict(os.environ, HOME="/nonexistent"),
        )
        if result.returncode:
            raise ValueError("Scan failed; check image availability and network access.")
        report = json.loads(result.stdout)
        if not isinstance(report, dict) or not isinstance(report.get("Results", []), list):
            raise ValueError("Invalid Trivy report.")
        findings = []
        for target in report.get("Results", []):
            for item in target.get("Vulnerabilities") or []:
                findings.append({"id": item.get("VulnerabilityID", ""), "severity": item.get("Severity", "UNKNOWN"), "package": item.get("PkgName", ""), "installed": item.get("InstalledVersion", ""), "fixed": item.get("FixedVersion", ""), "class": target.get("Class", ""), "type": target.get("Type", "")})
        osinfo = report.get("Metadata", {}).get("OS") or {}
        family = osinfo.get("Family", "")
        return findings, family, osinfo.get("Name", ""), bool(osinfo.get("EOSL", False)) if family else None


