"""Build and scan candidate images without HTTP or dashboard dependencies."""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time


def build_candidate(project, *, data, projects_root, db, active, remember_success, reference_scan, save_build, directory_hash, run_image_check, verify_proposal, run_check, build_spec_hash, lock, log, release_lock=True):
    name = project["name"]
    src = project["source"]
    image = f"imageria-candidate:{name.lower()}-{secrets.token_hex(6)}"
    commit = None
    active(name, "build", True)
    try:
        remember_success(name)
        baseline_image, baseline_findings = reference_scan(project)
        with db() as con:
            con.execute("INSERT OR REPLACE INTO trials VALUES (?, ?, ?, NULL, NULL, NULL, NULL, ?)", (name, baseline_image, baseline_findings, time.time()))
        save_build(name, "running", details="Preparing source")
        BUILD_DIR = data / "builds"
        BUILD_DIR.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", HOME="/nonexistent")
        with tempfile.TemporaryDirectory(prefix="work-", dir=BUILD_DIR) as tmp:
            root = Path(tmp) / "source"
            if src["type"] == "git_remote":
                log.info("%s: cloning branch %s", name, src.get("branch", "main"))
                subprocess.run(["git", "clone", "--depth", "1", "--single-branch", "--branch", src.get("branch", "main"), "--", src["url"], str(root)], env=env, check=True, capture_output=True, timeout=300)
                commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], env=env, check=True, capture_output=True, text=True, timeout=30).stdout.strip()
            elif src["type"] == "directory":
                source_root = (projects_root / src["path"]).resolve()
                if not source_root.is_relative_to(projects_root.resolve()):
                    raise ValueError("Source directory is outside the projects root.")
                before = directory_hash(source_root)
                shutil.copytree(source_root, root, ignore=shutil.ignore_patterns(".git"), symlinks=True)
                commit = directory_hash(root)
                if commit != before or directory_hash(source_root) != before:
                    raise ValueError("Source changed during copying; retry.")
            else:
                raise ValueError("Unsupported source type.")
            settings = project.get("build", {})
            context = (root / settings.get("context", ".")).resolve()
            dockerfile = (root / settings.get("dockerfile", "Dockerfile")).resolve()
            if not context.is_relative_to(root.resolve()) or not dockerfile.is_relative_to(root.resolve()) or not context.is_dir() or not dockerfile.is_file():
                raise ValueError("Build context or Dockerfile not found within the repository.")
            dockerfile_text = dockerfile.read_text(encoding="utf-8")
            save_build(name, "running", image, commit, "Building image")
            log.info("%s: building candidate %s (source %s)", name, image, commit[:12])
            subprocess.run(["docker", "build", "--pull", "--no-cache", "-f", str(dockerfile), "-t", image, str(context)], check=True, timeout=1800)
        image_id = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], check=True, capture_output=True, text=True, timeout=30).stdout.strip()
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
            raise ValueError("Invalid image ID.")
        save_build(name, "running", image, commit, "Trivy scan in progress")
        active(name, "image", True)
        try:
            success = run_image_check({"name": name, "image": image}, source="docker")
        finally:
            active(name, "image", False)
        if success:
            current_id = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], check=True, capture_output=True, text=True, timeout=30).stdout.strip()
            if current_id != image_id:
                raise ValueError("Image changed during the scan; retry.")
        if success:
            with db() as con:
                scan = con.execute("SELECT image, findings, error FROM image_checks WHERE name=?", (name,)).fetchone()
            if scan and scan[0] == image and not scan[2] and scan[1] is not None:
                candidate_findings = json.loads(scan[1])
                save_build(name, "running", image, commit, "Verifying proposed fix")
                proposal, reason = verify_proposal(project, image, dockerfile_text, settings.get("dockerfile", "Dockerfile"), candidate_findings)
                with db() as con:
                    con.execute("UPDATE trials SET candidate_image=?, candidate_findings=?, proposal=?, reason=?, updated=? WHERE name=?", (image, scan[1], proposal, reason, time.time(), name))
        if success:
            # The branch may have moved during the build; refresh before comparing.
            run_check(project)
        save_build(name, "ready" if success else "error", image, commit, "Scan complete; image not published" if success else "Build completed, but scan failed")
        if success:
            remember_success(name)
            with db() as con:
                con.execute("INSERT OR REPLACE INTO candidate_ids VALUES (?, ?, ?, ?)", (name, image, image_id, commit))
                con.execute("INSERT OR REPLACE INTO candidate_specs VALUES (?, ?, ?)", (name, image_id, build_spec_hash(project)))
        log.info("%s: build %s", name, "and scan complete" if success else "completed, scan failed")
        return success
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        log.warning("%s: build failed: %s", name, type(exc).__name__)
        save_build(name, "error", image, commit, str(exc) if isinstance(exc, ValueError) else "Clone or build failed; check Docker logs.")
        return False
    finally:
        active(name, "build", False)
        if release_lock:
            lock.release()


