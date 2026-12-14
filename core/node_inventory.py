"""Read-only inventory of existing Compose containers and their images."""
import copy
import hashlib
import json
import logging
import os
from pathlib import Path, PurePosixPath
import re
import select
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time

DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
log = logging.getLogger("imageria")
REFERENCE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,511}$")
MAX_CONTAINER_EXPORT_BYTES = 8 * 1024 * 1024 * 1024
FLOATING_TAGS = {"latest", "stable", "rolling", "edge", "nightly", "main", "master", "develop", "testing", "canary"}
_registry_cooldowns = {}
_registry_pull_quota_until = {}
_registry_cooldowns_lock = threading.Lock()
_registry_next_request = {}
_registry_request_intervals = {}
_registry_interval_lock = threading.Lock()
DOCKER_HUB_REQUEST_INTERVAL = 1.0
OTHER_REGISTRY_REQUEST_INTERVAL = 1.0
MAX_REGISTRY_REQUEST_INTERVAL = 60.0
REGISTRY_INTERVAL_RECOVERY_SUCCESSES = 5
REGISTRY_QUERY_RETRIES = 2
DOCKER_HUB_PULL_QUOTA_WINDOW = 6 * 60 * 60


class RegistryRateLimited(subprocess.SubprocessError):
    """A registry refused requests; pause probes to that host for a while."""


class RegistryPullQuotaExceeded(RegistryRateLimited):
    """Docker Hub's longer pull quota is exhausted; skip further probes for now."""


def registry_host(ref):
    return normalized_repo(ref).split("/", 1)[0].lower()


def registry_cooldown(host):
    with _registry_cooldowns_lock:
        until, _ = _registry_cooldowns.get(host, (0.0, 0))
    return max(0.0, until - time.monotonic())


def note_registry_rate_limit(host, kind="registry 429"):
    if kind == "pull quota rate limit":
        with _registry_cooldowns_lock:
            _registry_pull_quota_until[host] = time.monotonic() + DOCKER_HUB_PULL_QUOTA_WINDOW
        log.warning("Registry %s pull quota exhausted; skipping further queries for up to 6 hours", host)
        return
    with _registry_cooldowns_lock:
        _, failures = _registry_cooldowns.get(host, (0.0, 0))
        failures += 1
        delay = min(900, 60 * (2 ** min(failures - 1, 4)))
        _registry_cooldowns[host] = (time.monotonic() + delay, failures)
    bucket = registry_bucket(host)
    with _registry_interval_lock:
        baseline = registry_base_interval(bucket)
        interval, _ = _registry_request_intervals.get(bucket, (baseline, 0))
        interval = min(MAX_REGISTRY_REQUEST_INTERVAL, interval + 1.0)
        _registry_request_intervals[bucket] = (interval, 0)
    log.warning("Registry %s %s; next request interval is %.0f seconds", host, kind, interval)


def note_registry_success(host):
    with _registry_cooldowns_lock:
        _registry_cooldowns.pop(host, None)
    bucket = registry_bucket(host)
    with _registry_interval_lock:
        baseline = registry_base_interval(bucket)
        interval, successes = _registry_request_intervals.get(bucket, (baseline, 0))
        successes += 1
        if successes >= REGISTRY_INTERVAL_RECOVERY_SUCCESSES:
            interval = max(baseline, interval - 1.0)
            successes = 0
        _registry_request_intervals[bucket] = (interval, successes)


def registry_bucket(host):
    return "dockerhub" if host in ("docker.io", "index.docker.io", "registry-1.docker.io") else host


def registry_base_interval(bucket):
    return DOCKER_HUB_REQUEST_INTERVAL if bucket == "dockerhub" else OTHER_REGISTRY_REQUEST_INTERVAL


def wait_registry_slot(host):
    """Pause this registry's queue during cooldown, then resume at its adaptive pace."""
    bucket = registry_bucket(host)
    while True:
        with _registry_cooldowns_lock:
            quota_until = _registry_pull_quota_until.get(host, 0.0)
            if quota_until and quota_until <= time.monotonic():
                _registry_pull_quota_until.pop(host, None)
                quota_until = 0.0
        if quota_until:
            raise RegistryPullQuotaExceeded("Docker Hub pull quota is exhausted.")
        remaining = registry_cooldown(host)
        if remaining > 0:
            log.warning("Registry %s rate limited; pausing requests for %.0f seconds", host, remaining)
            time.sleep(remaining)
            continue
        with _registry_interval_lock:
            interval = _registry_request_intervals.get(bucket, (registry_base_interval(bucket), 0))[0]
            now = time.monotonic()
            slot = max(now, _registry_next_request.get(bucket, now))
            _registry_next_request[bucket] = slot + interval
        delay = slot - now
        if delay > 0:
            time.sleep(delay)
        # A concurrent request may have started a cooldown while we waited
        # for our normal per-host interval. Recheck before touching the host.
        if registry_cooldown(host) <= 0:
            return


def _is_registry_rate_limit(exc):
    if isinstance(exc, RegistryRateLimited):
        return True
    raw = getattr(exc, "stderr", b"") or b""
    message = raw.decode("utf-8", "replace").lower() if isinstance(raw, bytes) else str(raw).lower()
    return any(word in message for word in ("too many requests", "toomanyrequests", "rate limit", "429"))


def _registry_rate_limit_kind(exc):
    raw = getattr(exc, "stderr", b"") or b""
    message = raw.decode("utf-8", "replace").lower() if isinstance(raw, bytes) else str(raw).lower()
    if "pull rate limit" in message:
        return "pull quota rate limit"
    if "too many requests" in message or "toomanyrequests" in message or "abuse" in message:
        return "abuse rate limit"
    return "registry 429 rate limit"


def run_skopeo_inspect(host, args):
    """Retry this exact Skopeo query after per-host cooldowns when it gets HTTP 429."""
    for attempt in range(REGISTRY_QUERY_RETRIES + 1):
        wait_registry_slot(host)
        try:
            result = subprocess.run(args, capture_output=True, timeout=90, check=True)
        except (OSError, subprocess.SubprocessError) as exc:
            if not _is_registry_rate_limit(exc):
                raise
            kind = _registry_rate_limit_kind(exc)
            note_registry_rate_limit(host, kind)
            if kind == "pull quota rate limit":
                raise RegistryPullQuotaExceeded("Docker Hub pull quota is exhausted.") from exc
            if attempt == REGISTRY_QUERY_RETRIES:
                raise RegistryRateLimited("Registry rate limit persisted after query retries.") from exc
            log.warning("Registry %s: retrying the same Skopeo query after cooldown (%d/%d)",
                        host, attempt + 1, REGISTRY_QUERY_RETRIES)
            continue
        note_registry_success(host)
        return result
    raise RegistryRateLimited("Registry rate limit persisted after query retries.")


def docker_json(args):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60, check=True)
    return json.loads(result.stdout)


def inspect_image_reference(reference):
    """Inspect an image reference already present locally; never pull it."""
    if not isinstance(reference, str) or not REFERENCE.fullmatch(reference):
        return {}
    try:
        inspected = docker_json(["image", "inspect", reference])
        return inspected[0] if inspected and isinstance(inspected[0], dict) else {}
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, IndexError, TypeError, json.JSONDecodeError):
        return {}


def image_relation(runtime_id, runtime_available, configured_image):
    configured_id = configured_image.get("Id", "")
    configured_available = bool(configured_image) and DIGEST.fullmatch(configured_id) is not None
    runtime_available = runtime_available and DIGEST.fullmatch(runtime_id) is not None
    if runtime_available and configured_available:
        relation = "same" if runtime_id == configured_id else "different"
    elif configured_available:
        relation = "runtime_missing"
    elif runtime_available:
        relation = "configured_missing"
    else:
        relation = "unavailable"
    return configured_id if configured_available else "", configured_available, relation


def _safe_rootfs_member(member, destination, budget):
    """Apply tar's data filter while mapping container-absolute symlinks inside the extraction root."""
    if not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
        return None
    budget["entries"] += 1
    budget["bytes"] += max(0, member.size)
    if budget["entries"] > 500000 or budget["bytes"] > MAX_CONTAINER_EXPORT_BYTES:
        raise tarfile.FilterError("Container filesystem exceeds the 8 GiB safe extraction limit.")
    if member.issym() and member.linkname.startswith("/"):
        root = Path(destination).resolve()
        target = root.joinpath(*PurePosixPath(member.linkname).parts[1:])
        member = copy.copy(member)
        member.linkname = "."
        member = tarfile.data_filter(member, destination)
        link_parent = root.joinpath(*PurePosixPath(member.name).parts[:-1])
        member.linkname = os.path.relpath(target, link_parent)
    return tarfile.data_filter(member, destination)


def scan_container_rootfs(item, scan_image):
    """Export and scan an existing container rootfs without starting or changing it."""
    try:
        with tempfile.TemporaryDirectory(prefix="imageria-rootfs-") as temporary:
            work = Path(temporary)
            archive_path, rootfs = work / "container.tar", work / "rootfs"
            rootfs.mkdir()
            export_limit = min(MAX_CONTAINER_EXPORT_BYTES, shutil.disk_usage(work).free // 2)
            if export_limit < 1024 * 1024:
                return {"state": "error", "detail": "Not enough temporary disk space to export the container filesystem safely."}
            process = subprocess.Popen(["docker", "export", item["id"]], stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 900
            exported = 0
            try:
                with archive_path.open("wb") as archive:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not select.select([process.stdout], [], [], min(remaining, 1))[0]:
                            if remaining <= 0:
                                raise subprocess.TimeoutExpired("docker export", 900)
                            if process.poll() is not None:
                                break
                            continue
                        chunk = os.read(process.stdout.fileno(), 1024 * 1024)
                        if not chunk:
                            break
                        exported += len(chunk)
                        if exported > export_limit:
                            raise ValueError("Container filesystem exceeds the safe export limit or available temporary disk space.")
                        archive.write(chunk)
                if process.wait(timeout=max(1, deadline - time.monotonic())) != 0:
                    raise ValueError("Docker could not export the container filesystem.")
            except BaseException:
                if process.poll() is None:
                    process.kill()
                process.wait()
                raise
            finally:
                if process.stdout:
                    process.stdout.close()
            budget = {"entries": 0, "bytes": 0}
            with tarfile.open(archive_path, "r:") as archive:
                for member in archive:
                    safe_member = _safe_rootfs_member(member, rootfs, budget)
                    if safe_member is not None:
                        archive.extract(safe_member, rootfs, filter=lambda entry, destination: entry)
            findings, family, release, eosl = scan_image(str(rootfs), "rootfs")
            counts = {level: sum(f.get("severity") == level for f in findings)
                      for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
            return {"state": "complete", "method": "container_rootfs", "counts": counts,
                    "findings": findings[:100], "family": family, "release": release, "eosl": eosl,
                    "detail": "Scanned the exported container filesystem; mounted volumes are excluded and files may change during export. The original image layers and provenance were unavailable."}
    except subprocess.TimeoutExpired:
        return {"state": "error", "detail": "Exporting the container filesystem timed out."}
    except ValueError as exc:
        if str(exc).startswith("Container filesystem exceeds"):
            return {"state": "error", "detail": str(exc)}
        return {"state": "error", "detail": "The container filesystem could not be exported and scanned safely."}
    except (OSError, tarfile.TarError, TypeError, json.JSONDecodeError, subprocess.SubprocessError):
        return {"state": "error", "detail": "The container filesystem could not be exported and scanned safely."}


def inventory():
    result = subprocess.run(["docker", "ps", "--all", "--filter", "label=com.docker.compose.project", "--quiet", "--no-trunc"], capture_output=True, text=True, timeout=60, check=True)
    ids = result.stdout.splitlines()
    if not ids:
        return []
    containers = docker_json(["inspect", *ids])
    images = {}
    configured_images = {}
    result = []
    for container in containers:
        labels = (container.get("Config") or {}).get("Labels") or {}
        project, service = labels.get("com.docker.compose.project"), labels.get("com.docker.compose.service")
        image_id = container.get("Image", "")
        reference = (container.get("Config") or {}).get("Image", "")
        if not project or not service or not DIGEST.fullmatch(image_id):
            continue
        if image_id not in images:
            try:
                inspected = docker_json(["image", "inspect", image_id])
                images[image_id] = inspected[0]
            except (subprocess.CalledProcessError, IndexError):
                # Keep the container visible when pruning removed its image.
                images[image_id] = {}
        image = images[image_id]
        image_config = image.get("Config") or {}
        image_labels = image_config.get("Labels") or {}
        image_version = image_labels.get("org.opencontainers.image.version")
        if not isinstance(image_version, str) or len(image_version) > 128:
            image_version = None
        if reference not in configured_images:
            configured_images[reference] = inspect_image_reference(reference)
        configured_image = configured_images[reference]
        image_available = bool(image) and image.get("Id") == image_id
        configured_image_id, configured_image_available, relation = image_relation(image_id, image_available, configured_image)
        state = container.get("State") or {}
        state_name = state.get("Status")
        if state_name not in ("created", "restarting", "running", "removing", "paused", "exited", "dead"):
            state_name = "unknown"
        running = state.get("Running") is True and state_name == "running"
        result.append({"id": container["Id"], "project": project, "service": service,
                       "name": container.get("Name", "").lstrip("/"),
                       "reference": reference,
                       "image_id": image_id, "os": image.get("Os", ""),
                       "arch": image.get("Architecture", ""), "variant": image.get("Variant", ""),
                       "image_version": image_version,
                       "running": running if state_name != "unknown" else None,
                       "container_state": state_name,
                       "image_available": image_available,
                       "configured_image_id": configured_image_id,
                       "configured_image_available": configured_image_available,
                       "image_relation": relation,
                       "repo_digests": image.get("RepoDigests") or [],
                       "descriptor": (image.get("Descriptor") or {}).get("digest", ""),
                       "compose_dir": labels.get("com.docker.compose.project.working_dir", ""),
                       "compose_files": labels.get("com.docker.compose.project.config_files", "")})
    return sorted(result, key=lambda x: (x["project"], x["service"], x["name"]))


def normalized_repo(ref):
    ref = ref.split("@", 1)[0]
    if ":" in ref.rsplit("/", 1)[-1]:
        ref = ref.rsplit(":", 1)[0]
    first = ref.split("/", 1)[0]
    if "." not in first and ":" not in first and first != "localhost":
        ref = "docker.io/" + ref
    if ref.startswith("index.docker.io/"):
        ref = "docker.io/" + ref[len("index.docker.io/"):]
    if ref.startswith("docker.io/") and ref.count("/") == 1:
        ref = ref.replace("docker.io/", "docker.io/library/", 1)
    return ref


def remote_ref(ref):
    repo = normalized_repo(ref)
    tail = ref.split("@", 1)[1] if "@" in ref else None
    if tail is not None:
        return repo + "@" + tail
    name = ref.rsplit("/", 1)[-1]
    return repo + (":" + name.rsplit(":", 1)[1] if ":" in name else ":latest")


def inspect_remote(ref, query_cache=None):
    key = ("manifest", ref)
    if query_cache is not None and key in query_cache:
        result = query_cache[key]
        if isinstance(result, Exception):
            raise result
        return result
    host = registry_host(ref)
    try:
        result = run_skopeo_inspect(host, ["skopeo", "inspect", "--no-creds", "--raw", "docker://" + ref])
        value = (result.stdout, json.loads(result.stdout))
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        if query_cache is not None and not isinstance(exc, RegistryRateLimited):
            query_cache[key] = exc
        raise exc
    if query_cache is not None:
        query_cache[key] = value
    return value


def platform_manifest(repo, raw, manifest, item, query_cache=None):
    top = "sha256:" + hashlib.sha256(raw).hexdigest()
    selected = top
    if "manifests" in manifest:
        candidates = []
        for entry in manifest["manifests"]:
            platform = entry.get("platform") or {}
            if platform.get("os") != item["os"] or platform.get("architecture") != item["arch"]:
                continue
            if item.get("variant") and platform.get("variant", "") != item["variant"]:
                continue
            if DIGEST.fullmatch(entry.get("digest", "")):
                candidates.append(entry["digest"])
        if len(candidates) != 1:
            raise ValueError("platform missing or ambiguous")
        selected = candidates[0]
        raw, manifest = inspect_remote(repo + "@" + selected, query_cache)
        if "sha256:" + hashlib.sha256(raw).hexdigest() != selected:
            raise ValueError("manifest digest mismatch")
    config = (manifest.get("config") or {}).get("digest", "")
    if not DIGEST.fullmatch(config):
        raise ValueError("configuration digest unavailable")
    return top, selected, config


def remote_image_version(repo, manifest_digest, query_cache=None):
    """Read an OCI version label from the selected platform's remote config."""
    if not DIGEST.fullmatch(manifest_digest):
        return None
    _, manifest = inspect_remote(repo + "@" + manifest_digest, query_cache)
    annotations = manifest.get("annotations") or {}
    annotated_version = annotations.get("org.opencontainers.image.version") if isinstance(annotations, dict) else None
    if isinstance(annotated_version, str) and len(annotated_version) <= 128:
        return annotated_version
    key = ("config", repo + "@" + manifest_digest)
    if query_cache is not None and key in query_cache:
        config = query_cache[key]
        if isinstance(config, Exception):
            raise config
    else:
        host = registry_host(repo)
        try:
            result = run_skopeo_inspect(host,
                ["skopeo", "inspect", "--config", "--no-creds", "docker://" + repo + "@" + manifest_digest])
            config = json.loads(result.stdout)
            if query_cache is not None:
                query_cache[key] = config
        except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
            if query_cache is not None and not isinstance(exc, RegistryRateLimited):
                query_cache[key] = exc
            raise exc
    labels = ((config.get("config") or {}).get("Labels") or {}) if isinstance(config, dict) else {}
    version = labels.get("org.opencontainers.image.version") if isinstance(labels, dict) else None
    return version if isinstance(version, str) and len(version) <= 128 else None


def _is_floating_reference(reference):
    name = reference.split("@", 1)[0].rsplit("/", 1)[-1]
    tag = name.rsplit(":", 1)[1] if ":" in name else "latest"
    return tag.lower() in FLOATING_TAGS


def registry_failure(exc):
    # Never surface raw registry errors, which may contain credentials or URLs.
    if isinstance(exc, RegistryPullQuotaExceeded):
        return "Docker Hub pull quota is exhausted; anonymous registry comparisons are paused until the quota window resets."
    if isinstance(exc, RegistryRateLimited):
        return "Registry rate limit reached; requests to this registry are paused temporarily."
    raw = getattr(exc, "stderr", b"") or b""
    message = raw.decode("utf-8", "replace").lower() if isinstance(raw, bytes) else str(raw).lower()
    if any(word in message for word in ("unauthorized", "authentication required", "access denied", "denied: requested access")):
        return "Access denied: the registry may require read credentials. This check is anonymous."
    if any(word in message for word in ("too many requests", "toomanyrequests", "rate limit")):
        return "Registry rate limit reached; retry later."
    if any(word in message for word in ("manifest unknown", "name unknown", "manifest not found")):
        return "Reference or manifest not found in the registry."
    if isinstance(exc, subprocess.TimeoutExpired) or any(word in message for word in ("no such host", "connection refused", "network is unreachable", "i/o timeout")):
        return "Registry unreachable or request timed out; check network and address."
    return "Comparison unavailable; check registry, platform and prior manifest availability."


def log_check_warnings(item):
    """Log incomplete per-service checks so global runs are diagnosable in container logs."""
    identity = f"{item.get('project', 'unknown')}/{item.get('service', 'unknown')}"
    checks = (
        ("registry", item.get("registry")),
        ("lifecycle", item.get("lifecycle")),
        ("Trivy", item.get("scan")),
        ("Renovate", item.get("renovate")),
        ("Compose tag lookup", item.get("compose_tag")),
        ("build input registry", item.get("from_pull_check")),
        ("base registry", item.get("base_digest")),
    )
    for label, result in checks:
        if not isinstance(result, dict):
            continue
        state = result.get("state", "")
        if state not in ("unknown", "error", "partial"):
            continue
        detail = result.get("detail") or result.get("error")
        if label == "Renovate" and result.get("warnings"):
            detail = "; ".join(str(warning) for warning in result["warnings"][:3])
        if label == "build input registry":
            incomplete = result.get("unchecked") or [
                check for check in result.get("checks", [])
                if isinstance(check, dict) and check.get("state") in ("unknown", "error", "partial")
            ]
            if incomplete:
                details = []
                for entry in incomplete[:3]:
                    if isinstance(entry, dict):
                        details.append(f"{entry.get('reference', 'image')}: {entry.get('detail') or entry.get('state', 'unknown')}")
                    else:
                        details.append(str(entry))
                detail = "; ".join(details)
        if not detail:
            detail = "check did not produce a verified result"
        log.warning("%s: %s check %s: %s", identity, label, state, str(detail)[:500])


def compare_registry(item, query_cache=None):
    ref = item["reference"]
    if not REFERENCE.fullmatch(ref) or ref.startswith("sha256:"):
        return {"state": "unknown", "detail": "Registry reference unavailable.", "version": 2}
    repo = normalized_repo(ref)
    local_digests = [d.split("@", 1)[1] for d in item["repo_digests"] if "@" in d and normalized_repo(d) == repo and DIGEST.fullmatch(d.split("@", 1)[1])]
    # Containerd may keep an untagged image alive without RepoDigests. Only
    # use its descriptor when the daemon confirms the matching pull origin.
    descriptor = item.get("descriptor", "")
    if not local_digests and DIGEST.fullmatch(descriptor) and any(normalized_repo(r) == repo for r in item.get("pull_repositories", [])):
        local_digests = [descriptor]
    if not local_digests:
        return {"state": "unknown", "detail": "Docker does not retain a comparable registry reference and digest for this image.", "version": 2}
    try:
        raw, manifest = inspect_remote(remote_ref(ref), query_cache)
        top, selected, config = platform_manifest(repo, raw, manifest, item, query_cache)
        # A matching repository manifest/index digest is not enough by itself:
        # the running image must resolve to the same platform configuration.
        # In particular, do not report the runtime as current solely because
        # Docker retained an index RepoDigest while the configured tag points
        # at another image.
        if item["image_id"] in (top, selected, config):
            changed = False
        elif item.get("descriptor") and item["descriptor"] in local_digests:
            # Docker's descriptor identifies a manifest/index, not the config.
            old_raw, old_manifest = inspect_remote(repo + "@" + item["descriptor"], query_cache)
            if "sha256:" + hashlib.sha256(old_raw).hexdigest() != item["descriptor"]:
                raise ValueError("previous digest mismatch")
            _, _, old_config = platform_manifest(repo, old_raw, old_manifest, item, query_cache)
            changed = config != old_config
        elif not item.get("descriptor"):
            # Legacy Docker reports the configuration digest as image ID.
            changed = config != item["image_id"]
        else:
            raise ValueError("local identity cannot be compared")
        image_version = None
        if not changed:
            try:
                image_version = remote_image_version(repo, selected, query_cache)
            except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError):
                # Metadata improves lifecycle checks but must not invalidate a
                # successful digest comparison.
                pass
        return {"state": "changed" if changed else "ok", "detail": "The tag points to a different image for this platform." if changed else "The tag matches the running image for this platform.", "remote_manifest": top, "platform_manifest": selected, "remote_config": config, "image_version": image_version, "version": 2}
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        return {"state": "unknown", "detail": registry_failure(exc), "version": 2}


def compose_sources(item):
    """Use Compose to resolve build paths, only within the explicitly mounted root."""
    root = Path(os.environ.get("IMAGERIA_STACKS_ROOT", "/nonexistent")).resolve()
    try:
        if not os.access(root, os.X_OK):
            raise ValueError("Imageria cannot traverse IMAGERIA_STACKS_ROOT; check directory and parent permissions.")
        raw_directory = item.get("compose_dir", "")
        raw_files = [p for p in item.get("compose_files", "").split(",") if p]
        if not raw_directory or not raw_files:
            raise ValueError("Docker did not record the Compose directory or file paths.")
        directory = Path(raw_directory).resolve()
        files = [Path(p).resolve() for p in raw_files]
        if not directory.is_relative_to(root):
            raise ValueError("The Compose directory recorded by Docker is outside IMAGERIA_STACKS_ROOT.")
        if not directory.is_dir() or not os.access(directory, os.X_OK):
            raise ValueError("The Compose directory is absent from the container or cannot be traversed.")
        if any(not p.is_relative_to(root) for p in files):
            raise ValueError("A Compose file recorded by Docker is outside IMAGERIA_STACKS_ROOT.")
        if any(not p.is_file() for p in files):
            raise ValueError("A Compose file recorded by Docker is missing from the mount.")
        if any(not os.access(p, os.R_OK) for p in files):
            raise ValueError("Imageria cannot read a Compose file; check file and parent directory permissions.")
        cmd = ["docker", "compose", "--project-directory", str(directory)]
        for path in files:
            cmd += ["-f", str(path)]
        cmd += ["config", "--format", "json", "--no-interpolate"]
        result = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
        service = json.loads(result.stdout).get("services", {}).get(item["service"])
        if not isinstance(service, dict):
            raise ValueError("The service is absent from the resolved Compose configuration.")
        build = service.get("build")
        if "image" in service:
            configured_reference = service.get("image", "")
        elif build:
            # Compose names build-only images as <project>-<service> unless
            # the configuration supplies an explicit image name.
            configured_reference = f'{item["project"]}-{item["service"]}'
        else:
            configured_reference = ""
        if not isinstance(configured_reference, str) or not REFERENCE.fullmatch(configured_reference):
            configured_reference = ""
        reference_state = "complete" if configured_reference else "unknown"
        if not build:
            return {"kind": "remote", "reference": configured_reference, "reference_state": reference_state}
        if not isinstance(build, dict):
            raise ValueError("unrecognized build configuration")
        raw_contexts = build.get("additional_contexts") or {}
        if isinstance(raw_contexts, dict):
            additional_contexts = {str(name): str(value) for name, value in raw_contexts.items()}
        elif isinstance(raw_contexts, list):
            additional_contexts = {}
            for entry in raw_contexts:
                if isinstance(entry, str) and "=" in entry:
                    name, value = entry.split("=", 1)
                    additional_contexts[name] = value
        else:
            additional_contexts = {}
        context = Path(build.get("context", ""))
        if not context.is_absolute():
            context = directory / context
        context = context.resolve()
        if not context.is_relative_to(root):
            raise ValueError("The build context is outside IMAGERIA_STACKS_ROOT.")
        if not context.is_dir() or not os.access(context, os.X_OK):
            raise ValueError("The build context is missing from the mount or cannot be traversed.")
        dockerfile = Path(build.get("dockerfile", "Dockerfile"))
        if not dockerfile.is_absolute():
            dockerfile = context / dockerfile
        dockerfile = dockerfile.resolve()
        if build.get("dockerfile_inline"):
            raise ValueError("The Dockerfile is defined inline in Compose; Renovate cannot read it as a file.")
        if not dockerfile.is_relative_to(root):
            raise ValueError("The Dockerfile is outside IMAGERIA_STACKS_ROOT.")
        if not dockerfile.is_file():
            raise ValueError("The Dockerfile specified in Compose is missing from the mount.")
        if not os.access(dockerfile, os.R_OK):
            raise ValueError("Imageria cannot read the Dockerfile; check file and parent directory permissions.")
        if dockerfile.stat().st_size > 1048576:
            raise ValueError("The Dockerfile exceeds the 1 MiB analysis limit.")
        content = dockerfile.read_text(encoding="utf-8", errors="replace")
        declared_bases, from_references, from_unchecked = [], [], []
        stage_aliases = set()
        saw_from = False
        logical = re.sub(r"\\\s*\n", " ", content)
        for line in logical.splitlines():
            try:
                tokens = shlex.split(line, comments=True)
            except ValueError:
                if re.match(r"^\s*FROM\s+", line, re.IGNORECASE):
                    from_unchecked.append('A FROM instruction could not be parsed.')
                continue
            if not tokens:
                continue
            instruction = tokens[0].upper()
            if instruction == "COPY":
                copy_reference = None
                position = 1
                while position < len(tokens) and tokens[position].startswith('--'):
                    option = tokens[position]
                    if option.startswith('--from='):
                        copy_reference = option.split('=', 1)[1]
                    elif option == '--from' and position + 1 < len(tokens):
                        position += 1
                        copy_reference = tokens[position]
                    position += 1
                if not copy_reference or copy_reference.lower() in stage_aliases:
                    continue
                if '$' in copy_reference:
                    from_unchecked.append(f'COPY --from={copy_reference} uses a build argument that is not resolved.')
                    continue
                context_value = additional_contexts.get(copy_reference)
                if context_value is not None:
                    if context_value.startswith('docker-image://'):
                        copy_reference = context_value[len('docker-image://'):]
                    else:
                        continue
                if not REFERENCE.fullmatch(copy_reference):
                    from_unchecked.append('COPY --from source cannot be resolved safely.')
                    continue
                from_references.append({'reference': copy_reference, 'platform': None, 'source': 'COPY --from'})
                continue
            if instruction != "FROM":
                continue
            saw_from = True
            position, from_platform = 1, None
            while position < len(tokens) and tokens[position].startswith('--'):
                option = tokens[position]
                if option.startswith('--platform='):
                    from_platform = option.split('=', 1)[1]
                elif option == '--platform' and position + 1 < len(tokens):
                    position += 1
                    from_platform = tokens[position]
                else:
                    from_unchecked.append('A FROM option is not recognized.')
                position += 1
            if position >= len(tokens):
                from_unchecked.append('A FROM instruction has no image reference.')
                continue
            reference = tokens[position]
            if reference not in declared_bases:
                declared_bases.append(reference)
            is_stage_reference = reference.lower() in stage_aliases
            if position + 1 < len(tokens) and tokens[position + 1].upper() == 'AS' and position + 2 < len(tokens):
                stage_aliases.add(tokens[position + 2].lower())
            if reference.lower() == 'scratch' or is_stage_reference:
                continue
            if '$' in reference:
                from_unchecked.append(f'FROM {reference} uses a build argument that is not resolved.')
                continue
            context_value = additional_contexts.get(reference)
            if context_value is not None:
                if context_value.startswith('docker-image://'):
                    reference = context_value[len('docker-image://'):]
                else:
                    from_unchecked.append(f'FROM {tokens[position]} uses a named context that is not an image reference.')
                    continue
            if not REFERENCE.fullmatch(reference):
                from_unchecked.append('FROM reference cannot be resolved safely.')
                continue
            platform = None
            if from_platform:
                parts = from_platform.split('/')
                if '$' in from_platform or len(parts) not in (2, 3) or not all(re.fullmatch(r'[A-Za-z0-9._-]+', part) for part in parts):
                    from_unchecked.append(f'FROM {reference} has an unresolved platform.')
                    continue
                platform = {'os': parts[0], 'architecture': parts[1]}
                if len(parts) == 3:
                    platform['variant'] = parts[2]
            from_references.append({'reference': reference, 'platform': platform, 'source': 'FROM'})
        if not saw_from:
            from_unchecked.append('No FROM instruction was found in the Dockerfile.')
        return {"kind": "local", "dockerfile": str(dockerfile), "declared_bases": declared_bases,
                "from_references": from_references, "from_unchecked": from_unchecked,
                "reference": configured_reference, "reference_state": reference_state}
    except subprocess.CalledProcessError:
        return {"kind": "unknown", "detail": "Docker Compose cannot resolve the configuration; check syntax, included files and required variables."}
    except subprocess.TimeoutExpired:
        return {"kind": "unknown", "detail": "Resolving the Compose configuration timed out."}
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        detail = str(exc) if isinstance(exc, ValueError) else "Compose path or Dockerfile is unreadable in the container."
        return {"kind": "unknown", "detail": detail}


def renovate_local(source, renovate):
    if source.get("kind") != "local":
        return {"state": "not_applicable" if source.get("kind") == "remote" else "unknown"}
    try:
        path = Path(source["dockerfile"])
        content = path.read_bytes()
        proposals, warnings = renovate(content, path.name)
        if path.read_bytes() != content:
            raise ValueError("Dockerfile changed during the check")
        return {"state": "partial" if warnings else "updates" if proposals else "ok", "updates": proposals, "warnings": warnings}
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        return {"state": "unknown", "detail": "Renovate did not complete the Dockerfile check."}


def scan_local(item, scan_image):
    if item.get("image_available") is False:
        result = scan_container_rootfs(item, scan_image)
    else:
        try:
            findings, family, release, eosl = scan_image(item["image_id"], "docker")
            counts = {level: sum(f.get("severity") == level for f in findings) for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
            result = {"state": "complete", "counts": counts, "findings": findings[:100], "family": family, "release": release, "eosl": eosl}
        except ValueError as exc:
            if str(exc) == "Image is no longer available in the local Docker image store.":
                result = scan_container_rootfs(item, scan_image)
            else:
                result = {"state": "error", "detail": "Trivy scan failed; result unknown."}
        except (OSError, TypeError, json.JSONDecodeError, subprocess.SubprocessError):
            result = {"state": "error", "detail": "Trivy scan failed; result unknown."}
    if result.get("state") == "complete":
        # Findings describe this immutable image identity. Rootfs fallback
        # scans are also tied to the container's image digest and identify
        # their narrower scan method separately.
        result["image_digest"] = item.get("image_id")
    return result


def verify_tag_candidate(reference, item, scan_image):
    """Scan one candidate by immutable registry digest and requested platform."""
    from core import compose_renovate
    if not compose_renovate.valid_image(reference):
        return {"state": "unknown", "reference": "", "detail": "Invalid candidate reference."}
    platform = '/'.join(filter(None, (item.get("os"), item.get("arch"), item.get("variant"))))
    if not item.get("os") or not item.get("arch"):
        return {"state": "unknown", "reference": reference, "detail": "Container platform unavailable."}
    try:
        repo = normalized_repo(reference)
        raw, manifest = inspect_remote(remote_ref(reference))
        digest, selected, _ = platform_manifest(repo, raw, manifest, item)
        immutable = repo + '@' + digest
        findings, family, release, eosl = scan_image(immutable, "remote", platform=platform)
        counts = {level: sum(f.get("severity") == level for f in findings) for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
        return {"state": "complete", "reference": reference, "digest": digest, "platform_manifest": selected, "platform": platform,
                "family": family, "release": release, "eosl": eosl, "counts": counts}
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError):
        return {"state": "unknown", "reference": reference, "detail": "Could not verify the candidate image for this platform."}


def perform(db, lifecycle_check, stack=None, renovate=None):
    """Refresh only the requested stack; preserve all other observations."""
    try:
        all_items = inventory()
        items = [item for item in all_items if stack is None or item["project"] == stack]
        if stack is not None and not items:
            raise ValueError("No existing Compose containers found for this stack; repeat the full inventory.")
        with db() as con:
            old = {row[0]: json.loads(row[1]) for row in con.execute("SELECT id, data FROM node_containers")}
            if stack is None:
                con.execute("DELETE FROM node_containers")
            else:
                for ident, record in old.items():
                    if record.get("project") == stack:
                        con.execute("DELETE FROM node_containers WHERE id=?", (ident,))
            for item in items:
                previous = old.get(item["id"])
                same_image = bool(previous and previous.get("image_id") == item["image_id"] and previous.get("reference") == item["reference"])
                if same_image:
                    snapshot = {key: previous.get(key) for key in ("registry", "scan", "lifecycle", "configured_scan", "compose_tag", "checked")}
                    item["previous"] = previous.get("previous") or snapshot
                item.update(registry={"state": "running"}, source={"kind": "checking"}, renovate={"state": "running"}, compose_tag={"state": "running"})
                item["scan"] = (previous or {}).get("scan") if same_image else None
                if (item.get("scan") or {}).get("state") == "complete":
                    # Older records predate explicit scan subjects. Their scan
                    # was stored alongside the image ID it scanned, so migrate
                    # that association when the image identity is unchanged.
                    scanned_digest = item["scan"].get("image_digest") or (previous or {}).get("image_id")
                    if scanned_digest == item.get("image_id"):
                        item["scan"]["image_digest"] = scanned_digest
                    else:
                        item["scan"] = None
                item["scan"] = item["scan"] or {"state": "not_scanned", "detail": "Run a Trivy scan manually to inspect vulnerabilities."}
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            con.execute("INSERT OR REPLACE INTO node_run VALUES (1, ?, ?, ?)", ("running", "Inventory collected; checks in progress." if not stack else "Stack " + stack + " check in progress.", time.time()))
        from core import base_inspection
        from core import compose_renovate
        cache, scans, sources, renovations, origins, groups, tag_checks = {}, {}, {}, {}, {}, {}, {}
        registry_queries = {}
        renovate_lookup_cache, renovate_lookup_errors = {}, {}

        def cached_renovate(images):
            requested = sorted(set(images))
            failed = next((renovate_lookup_errors[image] for image in requested if image in renovate_lookup_errors), None)
            if failed is not None:
                raise failed
            missing = [image for image in requested if image not in renovate_lookup_cache]
            if missing:
                try:
                    result = compose_renovate.renovate_images(missing)
                except (ValueError, OSError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
                    for image in missing:
                        renovate_lookup_errors[image] = exc
                    raise
                for image in missing:
                    renovate_lookup_cache[image] = result.get(image, {"state": "unknown", "detail": "Renovate returned no result for this image."})
            return {image: copy.deepcopy(renovate_lookup_cache[image]) for image in requested}

        from_pull_cache = {}
        runtime_tag_checks = {}
        for item in items:
            source_key = (item.get("compose_dir"), item.get("compose_files"), item["service"])
            if source_key not in sources:
                sources[source_key] = compose_sources(item)
            origins[item["id"]] = base_inspection.docker_origin(item)
            origin = origins[item["id"]]
            if origin == "remote" or (origin == "unknown" and sources[source_key].get("kind") == "remote"):
                group_key = (item["project"], item.get("compose_dir"), item.get("compose_files"))
                groups.setdefault(group_key, []).append(item)
        for item in items:
            source_key = (item.get("compose_dir"), item.get("compose_files"), item["service"])
            source = dict(sources[source_key])
            configured_reference = source.get("reference")
            if source.get("reference_state") == "complete" and isinstance(configured_reference, str) and REFERENCE.fullmatch(configured_reference):
                if configured_reference != item.get("reference"):
                    configured_image = inspect_image_reference(configured_reference)
                    configured_id, configured_available, relation = image_relation(
                        item["image_id"], item.get("image_available") is True, configured_image)
                    item.update(configured_image_id=configured_id,
                                configured_image_available=configured_available,
                                image_relation=relation)
                item["configured_reference"] = configured_reference
                item["configured_reference_state"] = "complete"
            else:
                item.update(configured_reference="", configured_reference_state="unknown",
                            configured_image_id="", configured_image_available=None,
                            image_relation="unknown")
            origin = origins[item["id"]]
            if origin == "local" and source.get("kind") != "local":
                source = {"kind": "local", "detail": source.get("detail") or "Docker identifies a local build; the Compose Dockerfile is unavailable."}
            elif origin == "remote" and source.get("kind") != "remote":
                source = {"kind": "remote", "detail": "Docker identifies the running image as pulled from a registry."}
            item["source"] = source
            item["actual_origin"] = origin
            item["compose_tag"] = {"state": "not_applicable" if origin == "local" else "running"}
            if source.get("kind") == "local":
                item["registry"] = {"state": "not_applicable", "detail": "Locally built image; no destination registry required.", "version": 2}
                if origin in ("local", "unknown"):
                    item["base_digest"] = base_inspection.inspect_local_base(item, registry_queries)
                    item["base_digest"]["declared_bases"] = source.get("declared_bases", [])
                    item["from_pull_check"] = base_inspection.check_from_references(
                        source.get("from_references", []), item,
                        source.get("from_unchecked", []) if source.get("dockerfile") else
                        ['The Compose Dockerfile is unavailable.'], cache=from_pull_cache,
                        query_cache=registry_queries)
                else:
                    item["base_digest"] = {"state": "unknown", "detail": "Compose configures a build, but Docker does not confirm the running image origin."}
                    item["from_pull_check"] = {"state": "unknown", "checks": [], "unchecked": [],
                                                "detail": "Docker does not confirm that the running image came from the configured build."}
            else:
                if origin == "remote" and (not item.get("repo_digests") or not item.get("descriptor")):
                    pull_identity = base_inspection.docker_pull_identity(item)
                    item["pull_repositories"] = pull_identity.get("repositories", [])
                    if not item.get("descriptor"):
                        item["descriptor"] = pull_identity.get("descriptor", "")
                key = (item["reference"], item["image_id"], item["os"], item["arch"], item["variant"])
                if key not in cache:
                    cache[key] = compare_registry(item, registry_queries)
                item["registry"] = cache[key]

        log.info("Local node: registry inspections complete; lifecycle checks started")
        # Complete every lifecycle check after all Skopeo inspections finish.
        for item in items:
            source = item["source"]
            origin = item["actual_origin"]
            if source.get("kind") == "local":
                if origin in ("local", "unknown"):
                    item["lifecycle"] = lifecycle_check(
                        item["reference"],
                        from_references=[{"reference": check.get("reference", ""), "source": check.get("source", "FROM"),
                                          "image_version": check.get("image_version")}
                                         for check in item["from_pull_check"].get("checks", [])],
                        origin="local")
                else:
                    item["lifecycle"] = {"state": "unknown", "detail": "The running image origin could not be verified."}
            else:
                image_version = item.get("image_version")
                if not image_version and item["registry"].get("state") == "ok":
                    image_version = item["registry"].get("image_version")
                item["lifecycle"] = lifecycle_check(item["reference"], origin="remote", image_version=image_version)

        log.info("Local node: lifecycle checks complete; Renovate checks started")
        # Renovate is advisory and runs only after registry and lifecycle checks.
        for group_key, group_items in groups.items():
            log.info("%s: checking Compose tags with Renovate for %d services", group_key[0], len(group_items))
            # The worker receives only image references, never the source files.
            tag_checks[group_key] = compose_renovate.check_stack(group_items, runner=cached_renovate)
            outcomes = tag_checks[group_key].values()
            log.info("%s: Renovate Compose check complete: %d proposals, %d incomplete checks", group_key[0], sum(len(x.get("updates") or []) for x in outcomes), sum(x.get("state") in ("unknown", "partial") for x in outcomes))

        for item in items:
            source = item["source"]
            origin = item["actual_origin"]
            group_key = (item["project"], item.get("compose_dir"), item.get("compose_files"))
            item["compose_tag"] = (tag_checks.get(group_key, {}).get(item["id"]) or
                                   {"state": "not_applicable" if origin == "local" else "unknown", "detail": "Compose files unavailable or image origin unverified."})
            if source.get("kind") == "local":
                path = source.get("dockerfile")
                if path:
                    if path not in renovations:
                        renovations[path] = renovate_local(source, renovate) if renovate else {"state": "unknown", "detail": "Renovate unavailable."}
                    item["renovate"] = renovations[path]
                else:
                    item["renovate"] = {"state": "unknown", "detail": source.get("detail") or "Dockerfile inaccessible: Renovate cannot check it."}
            else:
                item["renovate"] = {"state": "not_applicable" if source.get("kind") == "remote" else "unknown"}
            # When the current product release is out of support, try a
            # runtime tag lookup only if Compose Renovate had no result.
            if item["lifecycle"].get("state") == "unsupported" and origin == "remote" and item["compose_tag"].get("state") == "unknown":
                if item["reference"] not in runtime_tag_checks:
                    log.info("%s/%s: finding alternative tags for an unsupported system", item["project"], item["service"])
                    runtime_tag_checks[item["reference"]] = compose_renovate.check_running_image(item["reference"])
                item["compose_tag"] = runtime_tag_checks[item["reference"]]
            log_check_warnings(item)
            item["checked"] = time.time()
            tag_state = item["compose_tag"].get("state")
            if item["registry"].get("state") in ("ok", "changed", "not_applicable") and item["lifecycle"].get("state") in ("supported", "unsupported") and tag_state in ("complete", "updates", "not_applicable"):
                item.pop("previous", None)
            with db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
        log.info("Local node: Renovate checks complete")
        with db() as con:
            detail = ("All stack checks finished" if stack is None else "Stack " + stack + " check finished") + "; inventory reflects the time of detection."
            con.execute("INSERT OR REPLACE INTO node_run VALUES (1, ?, ?, ?)", ("complete", detail, time.time()))
    except Exception:
        with db() as con:
            con.execute("INSERT OR REPLACE INTO node_run VALUES (1, ?, ?, ?)", ("error", "Inventory interrupted: check Docker access and logs; previous results remain visible.", time.time()))
        raise


def scan_existing(db, scan_image, stack=None, missing_only=False):
    """Run Trivy against inventoried images, optionally only missing/stale scans."""
    with db() as con:
        rows = [(row[0], json.loads(row[1])) for row in con.execute("SELECT id, data FROM node_containers")]
    selected = [(ident, item) for ident, item in rows if stack is None or item.get("project") == stack]
    if not selected:
        raise ValueError("No inventoried Compose containers found; run an inventory check first.")
    if missing_only:
        selected = [(ident, item) for ident, item in selected
                    if not ((item.get("scan") or {}).get("state") == "complete"
                            and (item.get("scan") or {}).get("image_digest", item.get("image_id")) == item.get("image_id")
                            and item.get("image_id"))]
        if not selected:
            return True
    results = {}
    for ident, item in selected:
        identity = f"{item.get('project', 'unknown')}/{item.get('service', 'unknown')}"
        log.info("%s: Trivy vulnerability scan started", identity)
        item["scan"] = {"state": "running", "image_digest": item.get("image_id"),
                        "detail": "Trivy vulnerability scan in progress."}
        with db() as con:
            con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), ident))
        cache_key = item.get("image_id") if item.get("image_available") is not False else ident
        if cache_key in results:
            item["scan"] = results[cache_key]
        else:
            item["scan"] = scan_local(item, scan_image)
            # A rootfs export can differ between containers that were created
            # from the same image, so only cache scans of the immutable image.
            if item["scan"].get("method") != "container_rootfs":
                results[cache_key] = item["scan"]
        if item["scan"].get("state") in ("unknown", "error", "partial"):
            log.warning("%s: Trivy vulnerability scan %s: %s", identity,
                        item["scan"].get("state"),
                        item["scan"].get("detail") or "result incomplete")
        else:
            log.info("%s: Trivy vulnerability scan complete", identity)
        item["scan_checked"] = time.time()
        with db() as con:
            con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), ident))
    return True
