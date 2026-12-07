"""Container image scanning, independent of HTTP and presentation."""
import json
import os
import re
import subprocess
import time


def scan_image(image, source, cache_dir, platform=None):
        if source == "rootfs":
            command = ["trivy", "rootfs", "--scanners", "vuln", "--format", "json", "--quiet", "--cache-dir", str(cache_dir)]
        else:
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
            scanner_error = (result.stderr or "").lower()
            if source == "docker" and any(message in scanner_error for message in (
                    "no such image", "unable to find the specified image", "image not known")):
                raise ValueError("Image is no longer available in the local Docker image store.")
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




def run_image_check(project, db, scan_image, log, source="remote", scan_ref=None):
    name, image = project["name"], project["image"]
    log.info("%s: Trivy image scan %s", name, image)
    try:
        findings, family, release, eosl = scan_image(scan_ref or image, source)
        counts = {level: sum(f["severity"] == level for f in findings) for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
        with db() as con:
            con.execute("INSERT OR REPLACE INTO image_checks VALUES (?, ?, ?, ?, ?, NULL)", (name, image, time.time(), json.dumps(counts), json.dumps(findings)))
            con.execute("INSERT OR REPLACE INTO scan_metadata VALUES (?, ?, ?, ?)", (name, image, family, release))
            con.execute("INSERT OR REPLACE INTO scan_lifecycle VALUES (?, ?, ?)", (name, image, eosl))
        log.info("%s: scan complete: %s", name, counts)
        return True
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        # Do not log scanner output: registry errors can contain private information.
        log.warning("%s: Trivy scan failed: %s", name, exc)
        with db() as con:
            con.execute("INSERT INTO image_checks VALUES (?, ?, ?, NULL, NULL, ?) ON CONFLICT(name) DO UPDATE SET image=excluded.image, checked=excluded.checked, counts=CASE WHEN image_checks.image=excluded.image THEN image_checks.counts ELSE NULL END, findings=CASE WHEN image_checks.image=excluded.image THEN image_checks.findings ELSE NULL END, error=excluded.error", (name, image, time.time(), str(exc)))
        return False


