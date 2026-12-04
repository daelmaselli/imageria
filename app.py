import hashlib
import html
import json
import base64
import difflib
import hmac
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import yaml
import node_inventory
import api
import dashboard_node
import dashboard
import core_operations
import core_configuration
import core_storage

DATA = Path(os.environ.get("IMAGERIA_DATA", "/data")).resolve()
CONFIG = DATA / "config.yaml"
PROJECTS = DATA / "projects"
DB = DATA / "state.sqlite3"
PASSWORD_FILE = DATA / "dashboard-password"
SECRETS_DIR = DATA / "secrets"
LOCK = threading.Lock()
CHECK_LOCK = threading.Lock()
ACTIVE_LOCK = threading.Lock()
ACTIVE = set()
PUBLISH_TICKETS = {}
TICKET_LOCK = threading.Lock()
CSRF_KEY = secrets.token_bytes(32)
NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("imageria")


def db():
    return core_storage.database(DB)


def validate(raw):
    return core_configuration.validate(raw, PROJECTS)

def read_config():
    return CONFIG.read_text(encoding="utf-8")


def directory_hash(root):
    if not root.is_dir():
        raise ValueError("Directory sorgente non trovata.")
    digest = hashlib.sha256()
    def fail(exc):
        raise exc
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        relative_dir = Path(directory).relative_to(root).as_posix().encode()
        digest.update(b"d" + len(relative_dir).to_bytes(8, "big") + relative_dir + stat.S_IMODE(Path(directory).stat().st_mode).to_bytes(4, "big"))
        if any((Path(directory) / d).is_symlink() for d in dirs):
            raise ValueError("La sorgente contiene link simbolici: controllo non supportato.")
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(files):
            path = Path(directory) / name
            if path.is_symlink():
                raise ValueError("La sorgente contiene link simbolici: controllo non supportato.")
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix().encode()
            digest.update(b"f" + len(relative).to_bytes(8, "big") + relative + stat.S_IMODE(path.stat().st_mode).to_bytes(4, "big"))
            content = hashlib.sha256()
            with path.open("rb") as f:
                for block in iter(lambda: f.read(1024 * 1024), b""):
                    content.update(block)
            digest.update(content.digest())
    return digest.hexdigest()


def fingerprint(project):
    src = project["source"]
    if src["type"] == "directory":
        return directory_hash((PROJECTS / src["path"]).resolve())
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", HOME="/nonexistent")
    result = subprocess.run(["git", "ls-remote", "--exit-code", "--heads", src["url"], "refs/heads/" + src.get("branch", "main")], capture_output=True, text=True, timeout=30, env=env)
    if result.returncode:
        raise ValueError("Impossibile leggere il branch remoto (verifica URL e accesso).")
    fields = result.stdout.split()
    if not fields or not re.fullmatch(r"[a-fA-F0-9]{40,64}", fields[0]):
        raise ValueError("Risposta Git non valida.")
    return fields[0]


def run_check(project):
    name = project["name"]
    source = project["source"]
    if source["type"] == "git_remote":
        log.info("%s: controllo del branch remoto %s (%s)", name, source.get("branch", "main"), source["url"])
    else:
        log.info("%s: controllo della directory %s", name, source["path"])
    with db() as con:
        row = con.execute("SELECT fingerprint, previous FROM checks WHERE name=?", (name,)).fetchone()
        old = row[0] if row else None
        baseline = row[1] if row else None
        try:
            current, error = fingerprint(project), None
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            current, error = old, str(exc)
        con.execute("INSERT INTO checks VALUES (?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET fingerprint=excluded.fingerprint, previous=COALESCE(checks.previous, excluded.previous), checked=excluded.checked, error=excluded.error", (name, current, current if not error else None, time.time(), error))
    if error:
        log.warning("%s: controllo fallito: %s", name, error)
    elif baseline is None:
        log.info("%s: primo controllo completato; riferimento %s", name, current[:12])
    elif current != baseline:
        log.info("%s: novità rilevate; riferimento %s, valore attuale %s", name, baseline[:12], current[:12])
    else:
        log.info("%s: nessuna novità; valore %s", name, current[:12])


def set_active(name, check, active):
    with ACTIVE_LOCK:
        if active:
            ACTIVE.add((name, check))
        else:
            ACTIVE.discard((name, check))


def scan_image(image, source, platform=None):
        command = ["trivy", "image", "--image-src", source, "--scanners", "vuln", "--format", "json", "--quiet", "--cache-dir", str(DATA / "trivy-cache")]
        if platform:
            if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?", platform):
                raise ValueError("Piattaforma non valida.")
            command.extend(["--platform", platform])
        command.append(image)
        result = subprocess.run(
            command,
            capture_output=True, text=True, timeout=900, env=dict(os.environ, HOME="/nonexistent"),
        )
        if result.returncode:
            raise ValueError("Scansione non riuscita: verifica che l'immagine sia disponibile e che la rete sia raggiungibile.")
        report = json.loads(result.stdout)
        if not isinstance(report, dict) or not isinstance(report.get("Results", []), list):
            raise ValueError("Rapporto Trivy non valido.")
        findings = []
        for target in report.get("Results", []):
            for item in target.get("Vulnerabilities") or []:
                findings.append({"id": item.get("VulnerabilityID", ""), "severity": item.get("Severity", "UNKNOWN"), "package": item.get("PkgName", ""), "installed": item.get("InstalledVersion", ""), "fixed": item.get("FixedVersion", ""), "class": target.get("Class", ""), "type": target.get("Type", "")})
        osinfo = report.get("Metadata", {}).get("OS") or {}
        family = osinfo.get("Family", "")
        return findings, family, osinfo.get("Name", ""), bool(osinfo.get("EOSL", False)) if family else None


def run_image_check(project, source="remote", scan_ref=None):
    name, image = project["name"], project["image"]
    log.info("%s: scansione Trivy immagine %s", name, image)
    try:
        findings, family, release, eosl = scan_image(scan_ref or image, source)
        counts = {level: sum(f["severity"] == level for f in findings) for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
        with db() as con:
            con.execute("INSERT OR REPLACE INTO image_checks VALUES (?, ?, ?, ?, ?, NULL)", (name, image, time.time(), json.dumps(counts), json.dumps(findings)))
            con.execute("INSERT OR REPLACE INTO scan_metadata VALUES (?, ?, ?, ?)", (name, image, family, release))
            con.execute("INSERT OR REPLACE INTO scan_lifecycle VALUES (?, ?, ?)", (name, image, eosl))
        log.info("%s: scansione completata: %s", name, counts)
        return True
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        # Do not log scanner output: registry errors can contain private information.
        log.warning("%s: scansione Trivy fallita: %s", name, exc)
        with db() as con:
            con.execute("INSERT INTO image_checks VALUES (?, ?, ?, NULL, NULL, ?) ON CONFLICT(name) DO UPDATE SET image=excluded.image, checked=excluded.checked, counts=CASE WHEN image_checks.image=excluded.image THEN image_checks.counts ELSE NULL END, findings=CASE WHEN image_checks.image=excluded.image THEN image_checks.findings ELSE NULL END, error=excluded.error", (name, image, time.time(), str(exc)))
        return False


def save_build(name, state, image=None, commit=None, details=""):
    with db() as con:
        con.execute("INSERT OR REPLACE INTO builds VALUES (?, ?, ?, ?, ?, ?)", (name, state, image, commit, details, time.time()))


def remember_success(name):
    """Keep the last completed candidate and its own scan/comparison together."""
    with db() as con:
        build = con.execute("SELECT state, image, commit_id, details, updated FROM builds WHERE name=?", (name,)).fetchone()
        if not build or build[0] != "ready" or not build[1]:
            return
        scan = con.execute("SELECT image, checked, counts, findings, error FROM image_checks WHERE name=?", (name,)).fetchone()
        if not scan or scan[0] != build[1] or scan[4] or scan[3] is None:
            return
        trial = con.execute("SELECT baseline_image, baseline_findings, candidate_image, candidate_findings, proposal, reason FROM trials WHERE name=?", (name,)).fetchone()
        repair = con.execute("SELECT reference_image, reference_id, distro, packages, command, image, state, findings, details FROM repair_trials WHERE name=?", (name,)).fetchone()
        lifecycle = con.execute("SELECT image, eosl FROM scan_lifecycle WHERE name=?", (name,)).fetchone()
        snapshot = {"build": build, "scan": scan, "trial": trial if trial and trial[2] == build[1] else None, "repair": repair if repair and repair[0] == build[1] else None, "lifecycle": lifecycle if lifecycle and lifecycle[0] == build[1] else None}
        con.execute("INSERT OR REPLACE INTO last_success VALUES (?, ?)", (name, json.dumps(snapshot)))


def compare_findings(before, after):
    # Match the vulnerability and package, so version changes are not counted as new CVEs.
    def key(item):
        return (item.get("id", ""), item.get("package", ""))
    previous = {key(f): f for f in before}
    current = {key(f): f for f in after}
    return ([previous[k] for k in sorted(previous.keys() - current.keys())],
            [current[k] for k in sorted(current.keys() - previous.keys())],
            [current[k] for k in sorted(previous.keys() & current.keys())])


def propose_os_upgrade(content, filename, family, findings):
    # Only Trivy OS-package findings with a fix are eligible; never infer from FROM.
    family = (family or "").lower()
    package_types = {
        "alpine": {"alpine"}, "debian": {"debian"}, "ubuntu": {"ubuntu"},
        "redhat": {"redhat"}, "rhel": {"redhat", "rhel"},
        "rocky": {"rocky"}, "almalinux": {"almalinux"},
    }
    if family not in package_types:
        return None, "Distribuzione non riconosciuta o non supportata: nessuna proposta automatica."
    packages = sorted({f.get("package", "") for f in findings
                       if f.get("class") == "os-pkgs" and f.get("type") in package_types[family]
                       and f.get("fixed") and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9+_.:-]*", f.get("package", ""))})
    if not packages:
        return None, "Nessun pacchetto del sistema con una correzione indicata da Trivy."
    if content.rstrip().endswith("\\"):
        return None, "Dockerfile non adatto a una proposta automatica: istruzione finale incompleta."
    names = " ".join(packages)
    if family == "alpine":
        command = f"apk upgrade --no-cache {names}"
    elif family in ("debian", "ubuntu"):
        command = f"apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade {names} && rm -rf /var/lib/apt/lists/*"
    else:
        command = f"dnf upgrade -y {names} && dnf clean all"
    original = content if not content or content.endswith("\n") else content + "\n"
    updated = original + "\n# Update vulnerable OS packages (verify before applying).\nRUN " + command + "\n"
    diff = ''.join(difflib.unified_diff(content.splitlines(keepends=True), updated.splitlines(keepends=True), fromfile=filename, tofile=filename))
    return {"diff": diff, "command": command, "packages": packages, "family": family}, "Proposta da verificare su una candidata separata."


def verify_proposal(project, image, dockerfile_text, filename, findings):
    name = project["name"]
    with db() as con:
        metadata = con.execute("SELECT family, release FROM scan_metadata WHERE name=? AND image=?", (name, image)).fetchone()
    family, release = metadata if metadata else ("", "")
    proposal, reason = propose_os_upgrade(dockerfile_text, filename, family, findings)
    if not proposal:
        with db() as con:
            con.execute("INSERT OR REPLACE INTO repair_trials VALUES (?, ?, NULL, ?, NULL, NULL, NULL, 'unavailable', NULL, ?, ?)", (name, image, f"{family} {release}".strip(), reason, time.time()))
        return "", reason
    patched = f"imageria-repair:{name.lower()}-{secrets.token_hex(6)}"
    with db() as con:
        con.execute("INSERT OR REPLACE INTO repair_trials VALUES (?, ?, NULL, ?, ?, ?, ?, 'running', NULL, ?, ?)", (name, image, f"{family} {release}".strip(), json.dumps(proposal["packages"]), proposal["command"], patched, "Verifica della proposta in corso", time.time()))
    try:
        image_id = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], check=True, capture_output=True, text=True, timeout=30).stdout.strip()
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
            raise ValueError("Identificativo immagine non valido.")
        with db() as con:
            con.execute("UPDATE repair_trials SET reference_id=? WHERE name=?", (image_id, name))
        log.info("%s: verifica proposta %s su %s", name, family, image_id[:19])
        build_dir = DATA / "builds"
        build_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="repair-", dir=build_dir) as tmp:
            work = Path(tmp)
            (work / "Dockerfile").write_text(f"FROM {image_id}\nRUN {proposal['command']}\n", encoding="utf-8")
            subprocess.run(["docker", "build", "--no-cache", "-t", patched, str(work)], check=True, timeout=1800)
        result, patched_family, patched_release, patched_eosl = scan_image(patched, "docker")
        if (patched_family, patched_release) != (family, release):
            raise ValueError("La distribuzione rilevata nella verifica non corrisponde alla candidata originale.")
        fixed, new, remaining = compare_findings(findings, result)
        detail = f"Risolte {len(fixed)}, nuove {len(new)}, rimaste {len(remaining)} (CVE/pacchetto); test funzionali non eseguiti."
        if patched_eosl:
            detail += " Sistema operativo fuori supporto."
        with db() as con:
            con.execute("UPDATE repair_trials SET state='complete', findings=?, details=?, updated=? WHERE name=?", (json.dumps(result), detail, time.time(), name))
        return proposal["diff"], detail
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        log.warning("%s: verifica proposta fallita (%s)", name, type(exc).__name__)
        with db() as con:
            con.execute("UPDATE repair_trials SET state='error', details=?, updated=? WHERE name=?", ("Build o scansione della proposta fallita; verifica log e disponibilità del gestore pacchetti.", time.time(), name))
        return proposal["diff"], "Verifica fallita: la proposta non è verificata; consultare i log."


def reference_scan(project):
    with db() as con:
        build = con.execute("SELECT state, image FROM builds WHERE name=?", (project["name"],)).fetchone()
        scan = con.execute("SELECT image, findings, error FROM image_checks WHERE name=?", (project["name"],)).fetchone()
        prior = con.execute("SELECT baseline_image, baseline_findings FROM trials WHERE name=?", (project["name"],)).fetchone()
        saved = con.execute("SELECT snapshot FROM last_success WHERE name=?", (project["name"],)).fetchone()
    if build and build[0] != "ready" and saved:
        snapshot = json.loads(saved[0])
        if snapshot.get("scan"):
            return snapshot["scan"][0], snapshot["scan"][3]
    if build and build[0] != "ready" and prior and prior[0] and prior[1] is not None:
        return prior
    if not scan or scan[2] or scan[1] is None:
        return None, None
    expected = build[1] if build and build[0] == "ready" else project.get("image")
    if not expected or scan[0] != expected:
        return None, None
    return scan[0], scan[1]


def csrf_token():
    return hmac.new(CSRF_KEY, b"imageria-publish-v1", hashlib.sha256).hexdigest()


def save_credential(name, username, token):
    if not NAME.fullmatch(name) or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", username):
        raise ValueError("Nome credenziale o utente GitHub non valido.")
    if not token or len(token) > 4096 or "\n" in token or "\r" in token:
        raise ValueError("Token non valido.")
    SECRETS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(SECRETS_DIR, 0o700)
    fd, temporary = tempfile.mkstemp(prefix=".credential-", dir=SECRETS_DIR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"username": username, "token": token}, stream)
        os.chmod(temporary, 0o600)
        os.replace(temporary, SECRETS_DIR / (name + ".json"))
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def publish_candidate(project, expected_id, destination, credential):
    """Publish the already scanned immutable image, never build or scan implicitly."""
    name = project["name"]
    try:
        with db() as con:
            con.execute("INSERT OR REPLACE INTO publications VALUES (?, ?, ?, 'running', ?, ?)", (name, destination, expected_id, "Pubblicazione in corso", time.time()))
        if fingerprint(project) != candidate_for_publish(project)["revision"]:
            raise ValueError("Il sorgente è cambiato: ricostruisci e ripeti la scansione.")
        if candidate_for_publish(project)["image_id"] != expected_id:
            raise ValueError("La candidata è cambiata: ripeti la conferma.")
        credential_file = SECRETS_DIR / (credential + ".json")
        if credential_file.is_symlink():
            raise ValueError("Credenziale non valida.")
        credentials = json.loads(credential_file.read_text(encoding="utf-8"))
        username, token = credentials["username"], credentials["token"]
        with tempfile.TemporaryDirectory(prefix="docker-auth-", dir=DATA) as docker_config:
            env = dict(os.environ, DOCKER_CONFIG=docker_config)
            subprocess.run(["docker", "login", "ghcr.io", "--username", username, "--password-stdin"], input=token + "\n", text=True, capture_output=True, check=True, timeout=60, env=env)
            subprocess.run(["docker", "tag", expected_id, destination], capture_output=True, check=True, timeout=30, env=env)
            tagged_id = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", destination], capture_output=True, text=True, check=True, timeout=30, env=env).stdout.strip()
            if tagged_id != expected_id:
                raise ValueError("Il tag locale non identifica la candidata confermata.")
            subprocess.run(["docker", "push", destination], capture_output=True, check=True, timeout=1800, env=env)
        with db() as con:
            con.execute("UPDATE publications SET state='complete', details=?, updated=? WHERE name=?", ("Push completata. Verifica la visibilità privata del pacchetto su GHCR.", time.time(), name))
        log.info("%s: pubblicazione completata verso %s", name, destination)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, ValueError) and not isinstance(exc, json.JSONDecodeError) else "Pubblicazione fallita: verifica credenziali, rete e permessi GHCR."
        log.warning("%s: pubblicazione fallita (%s)", name, type(exc).__name__)
        with db() as con:
            con.execute("INSERT OR REPLACE INTO publications VALUES (?, ?, ?, 'error', ?, ?)", (name, destination, expected_id, detail, time.time()))
    finally:
        set_active(name, "publish", False)
        CHECK_LOCK.release()


def candidate_for_publish(project):
    with db() as con:
        build = con.execute("SELECT state, image, commit_id FROM builds WHERE name=?", (project["name"],)).fetchone()
        candidate = con.execute("SELECT image, image_id, source_revision FROM candidate_ids WHERE name=?", (project["name"],)).fetchone()
        scan = con.execute("SELECT image, counts, findings, error FROM image_checks WHERE name=?", (project["name"],)).fetchone()
        spec = con.execute("SELECT image_id, spec_hash FROM candidate_specs WHERE name=?", (project["name"],)).fetchone()
        life = con.execute("SELECT image, eosl FROM scan_lifecycle WHERE name=?", (project["name"],)).fetchone()
    if not build or build[0] != "ready" or not candidate or not scan or scan[3] or scan[2] is None or build[1] != candidate[0] or build[2] != candidate[2] or scan[0] != candidate[0] or not spec or spec[0] != candidate[1] or spec[1] != build_spec_hash(project):
        raise ValueError("Serve una candidata corrente con scansione riuscita; ripeti la build.")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", candidate[1]):
        raise ValueError("Identificativo candidata non valido.")
    return {"image": candidate[0], "image_id": candidate[1], "revision": candidate[2], "counts": json.loads(scan[1]), "eosl": bool(life[1]) if life and life[0] == candidate[0] and life[1] is not None else None}


def already_published(name, destination, image_id):
    with db() as con:
        result = con.execute("SELECT 1 FROM publications WHERE name=? AND image=? AND image_id=? AND state='complete'", (name, destination, image_id)).fetchone()
    return result is not None


def build_spec_hash(project):
    spec = {"source": project["source"], "build": project.get("build", {})}
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def renovate_diff(content, filename, dep, update):
    current, new = dep.get("currentValue"), update.get("newValue")
    old = dep.get("replaceString")
    names = {str(dep.get("depName", "")), str(dep.get("packageName", ""))}
    if not isinstance(current, str) or not current or not isinstance(new, str) or dep.get("currentDigest") or update.get("newDigest") or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", new) or old not in {f"{name}:{current}" for name in names if name}:
        return ""
    lines = content.splitlines(keepends=True)
    matches = []
    pattern = re.compile(r"^(\s*FROM\s+(?:--platform=\S+\s+)?)(\S+)(.*)$", re.IGNORECASE)
    for index, line in enumerate(lines):
        match = pattern.match(line.rstrip("\r\n"))
        if match and match.group(2) == old:
            matches.append((index, match))
    if len(matches) != 1:
        return ""
    index, match = matches[0]
    ending = lines[index][len(lines[index].rstrip("\r\n")):]
    replacement = old[:len(old) - len(current)] + new
    updated = list(lines)
    updated[index] = match.group(1) + replacement + match.group(3) + ending
    return ''.join(difflib.unified_diff(lines, updated, fromfile=filename, tofile=filename))


def parse_renovate_output(output, content="", filename="Dockerfile"):
    packages = None
    warnings = []
    for line in output.splitlines():
        try:
            item = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(item, dict):
            continue
        if item.get("msg") == "packageFiles with updates" and isinstance(item.get("config"), dict):
            packages = item["config"]
        if isinstance(item.get("level"), int) and item["level"] >= 40:
            if item.get("msg") == "Unknown error fetching default owner preset":
                warnings.append("Renovate non è riuscito a verificare la configurazione predefinita del proprietario.")
            else:
                warnings.append("Renovate ha segnalato un avviso; verifica rete e configurazione.")
    if packages is None or not isinstance(packages.get("dockerfile"), list):
        raise ValueError("Renovate non ha restituito risultati Dockerfile riconoscibili; il controllo non è completo.")
    proposals = []
    for file in packages["dockerfile"]:
        for dep in file.get("deps", []):
            if dep.get("skipReason"):
                dep_name = str(dep.get("depName", "dipendenza"))[:160]
                reason = str(dep["skipReason"])[:100]
                if reason == "unspecified-version":
                    warnings.append(f"{dep_name}: versione non specificata nel Dockerfile; Renovate non può confrontarla.")
                else:
                    warnings.append(f"{dep_name}: non valutata da Renovate (motivo: {reason}).")
            if dep.get("warnings"):
                warnings.append(f"{str(dep.get('depName', 'dipendenza'))[:160]}: Renovate ha segnalato avvisi durante la verifica.")
            for update in dep.get("updates", []):
                if update.get("newValue") or update.get("newDigest"):
                    proposals.append({"dependency": str(dep.get("depName", "")), "current": str(dep.get("currentValue", "")), "new": str(update.get("newValue", "")), "digest": str(update.get("newDigest", "")), "kind": str(update.get("updateType", "")), "diff": renovate_diff(content, filename, dep, update)})
    return proposals, list(dict.fromkeys(warnings))


def renovate_dockerfile(content, filename):
    result = subprocess.run([
            "docker", "run", "--rm", "-i", "--user", "0:0", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "128", "--memory", "1g", "-e", "LOG_LEVEL=debug", "-e", "LOG_FORMAT=json",
            "-e", "RENOVATE_ENABLED_MANAGERS=dockerfile", "--entrypoint", "sh", "renovate/renovate:44.263.6", "-c",
            "mkdir -p /tmp/imageria && cat > /tmp/imageria/Dockerfile && cd /tmp/imageria && exec renovate --platform=local --dry-run=lookup"
        ], input=content, capture_output=True, timeout=900)
    if result.returncode:
        raise ValueError("Renovate non è riuscito a completare il controllo; verifica disponibilità immagine, rete e registry.")
    return parse_renovate_output(result.stdout.decode("utf-8", errors="replace"), content.decode("utf-8"), filename)


def run_renovate(project):
    name = project["name"]
    set_active(name, "renovate", True)
    revision = None
    try:
        with db() as con:
            con.execute("INSERT OR REPLACE INTO renovate_checks VALUES (?, 'running', NULL, ?, NULL, ?)", (name, "Analisi in corso", time.time()))
        build_dir = DATA / "builds"
        build_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="renovate-source-", dir=build_dir) as tmp:
            src = project["source"]
            if src["type"] == "directory":
                root = (PROJECTS / src["path"]).resolve()
                if not root.is_relative_to(PROJECTS.resolve()):
                    raise ValueError("Directory fuori da data/projects.")
                revision = directory_hash(root)
            else:
                root = Path(tmp) / "source"
                env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", HOME="/nonexistent")
                subprocess.run(["git", "clone", "--depth", "1", "--single-branch", "--branch", src.get("branch", "main"), "--", src["url"], str(root)], env=env, check=True, capture_output=True, timeout=300)
                revision = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], env=env, check=True, capture_output=True, text=True, timeout=30).stdout.strip()
            dockerfile = (root / project.get("build", {}).get("dockerfile", "Dockerfile")).resolve()
            if not dockerfile.is_relative_to(root.resolve()) or not dockerfile.is_file() or dockerfile.stat().st_size > 1048576:
                raise ValueError("Dockerfile non trovato o troppo grande.")
            content = dockerfile.read_bytes()
            if src["type"] == "directory" and directory_hash(root) != revision:
                raise ValueError("Il sorgente è cambiato durante la lettura; riprova.")
        log.info("%s: controllo Renovate Dockerfile in copia isolata", name)
        proposals, warnings = renovate_dockerfile(content, project.get("build", {}).get("dockerfile", "Dockerfile"))
        partial = bool(warnings)
        details = ("Analisi parziale:\n" + "\n".join(warnings)) if partial else "Analisi Dockerfile completata; solo proposte, nessun file modificato."
        with db() as con:
            con.execute("INSERT OR REPLACE INTO renovate_checks VALUES (?, ?, ?, ?, ?, ?)", (name, "partial" if partial else "complete", json.dumps(proposals), details, revision, time.time()))
        log.info("%s: Renovate completato, %d proposte%s", name, len(proposals), " (parziale)" if partial else "")
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        log.warning("%s: controllo Renovate fallito (%s)", name, type(exc).__name__)
        with db() as con:
            con.execute("INSERT OR REPLACE INTO renovate_checks VALUES (?, 'error', NULL, ?, ?, ?)", (name, str(exc) if isinstance(exc, ValueError) else "Errore durante l'analisi Renovate; verifica rete e Docker.", revision, time.time()))
    finally:
        set_active(name, "renovate", False)
        CHECK_LOCK.release()


def build_candidate(project):
    name = project["name"]
    src = project["source"]
    image = f"imageria-candidate:{name.lower()}-{secrets.token_hex(6)}"
    commit = None
    set_active(name, "build", True)
    try:
        remember_success(name)
        baseline_image, baseline_findings = reference_scan(project)
        with db() as con:
            con.execute("INSERT OR REPLACE INTO trials VALUES (?, ?, ?, NULL, NULL, NULL, NULL, ?)", (name, baseline_image, baseline_findings, time.time()))
        save_build(name, "running", details="Preparazione del sorgente")
        BUILD_DIR = DATA / "builds"
        BUILD_DIR.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", HOME="/nonexistent")
        with tempfile.TemporaryDirectory(prefix="work-", dir=BUILD_DIR) as tmp:
            root = Path(tmp) / "source"
            if src["type"] == "git_remote":
                log.info("%s: clonazione del branch %s", name, src.get("branch", "main"))
                subprocess.run(["git", "clone", "--depth", "1", "--single-branch", "--branch", src.get("branch", "main"), "--", src["url"], str(root)], env=env, check=True, capture_output=True, timeout=300)
                commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], env=env, check=True, capture_output=True, text=True, timeout=30).stdout.strip()
            elif src["type"] == "directory":
                source_root = (PROJECTS / src["path"]).resolve()
                if not source_root.is_relative_to(PROJECTS.resolve()):
                    raise ValueError("Directory sorgente fuori da data/projects.")
                before = directory_hash(source_root)
                shutil.copytree(source_root, root, ignore=shutil.ignore_patterns(".git"), symlinks=True)
                commit = directory_hash(root)
                if commit != before or directory_hash(source_root) != before:
                    raise ValueError("Il sorgente è cambiato durante la copia; riprova.")
            else:
                raise ValueError("Tipo sorgente non supportato.")
            settings = project.get("build", {})
            context = (root / settings.get("context", ".")).resolve()
            dockerfile = (root / settings.get("dockerfile", "Dockerfile")).resolve()
            if not context.is_relative_to(root.resolve()) or not dockerfile.is_relative_to(root.resolve()) or not context.is_dir() or not dockerfile.is_file():
                raise ValueError("Contesto o Dockerfile non trovati all'interno del repository.")
            dockerfile_text = dockerfile.read_text(encoding="utf-8")
            save_build(name, "running", image, commit, "Build dell'immagine in corso")
            log.info("%s: build candidata %s (sorgente %s)", name, image, commit[:12])
            subprocess.run(["docker", "build", "--pull", "--no-cache", "-f", str(dockerfile), "-t", image, str(context)], check=True, timeout=1800)
        image_id = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], check=True, capture_output=True, text=True, timeout=30).stdout.strip()
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
            raise ValueError("Identificativo immagine non valido.")
        save_build(name, "running", image, commit, "Scansione Trivy in corso")
        set_active(name, "image", True)
        try:
            success = run_image_check({"name": name, "image": image}, source="docker")
        finally:
            set_active(name, "image", False)
        if success:
            current_id = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], check=True, capture_output=True, text=True, timeout=30).stdout.strip()
            if current_id != image_id:
                raise ValueError("L'immagine è cambiata durante la scansione; riprova.")
        if success:
            with db() as con:
                scan = con.execute("SELECT image, findings, error FROM image_checks WHERE name=?", (name,)).fetchone()
            if scan and scan[0] == image and not scan[2] and scan[1] is not None:
                candidate_findings = json.loads(scan[1])
                save_build(name, "running", image, commit, "Verifica della proposta in corso")
                proposal, reason = verify_proposal(project, image, dockerfile_text, settings.get("dockerfile", "Dockerfile"), candidate_findings)
                with db() as con:
                    con.execute("UPDATE trials SET candidate_image=?, candidate_findings=?, proposal=?, reason=?, updated=? WHERE name=?", (image, scan[1], proposal, reason, time.time(), name))
        if success:
            # The branch may have moved during the build; refresh before comparing.
            run_check(project)
        save_build(name, "ready" if success else "error", image, commit, "Scansione completata; immagine non pubblicata" if success else "Build completata, ma scansione fallita")
        if success:
            remember_success(name)
            with db() as con:
                con.execute("INSERT OR REPLACE INTO candidate_ids VALUES (?, ?, ?, ?)", (name, image, image_id, commit))
                con.execute("INSERT OR REPLACE INTO candidate_specs VALUES (?, ?, ?)", (name, image_id, build_spec_hash(project)))
        log.info("%s: build %s", name, "e scansione completate" if success else "completata, scansione fallita")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        log.warning("%s: build fallita: %s", name, type(exc).__name__)
        save_build(name, "error", image, commit, str(exc) if isinstance(exc, ValueError) else "Errore durante clone o build; consulta i log Docker.")
    finally:
        set_active(name, "build", False)
        CHECK_LOCK.release()


def check_all(force=False, already_locked=False):
    if not already_locked and not CHECK_LOCK.acquire(blocking=False):
        if force:
            log.info("Controllo manuale ignorato: un controllo è già in corso")
        return
    try:
        if force:
            log.info("Controllo manuale richiesto")
        with LOCK:
            projects = validate(read_config())["projects"]
        checked = 0
        for project in projects:
            with db() as con:
                row = con.execute("SELECT checked FROM checks WHERE name=?", (project["name"],)).fetchone()
            if force or not row or time.time() - row[0] >= project.get("interval_minutes", 60) * 60:
                set_active(project["name"], "source", True)
                try:
                    run_check(project)
                finally:
                    set_active(project["name"], "source", False)
                checked += 1
            if project.get("image"):
                with db() as con:
                    scan = con.execute("SELECT checked, image FROM image_checks WHERE name=?", (project["name"],)).fetchone()
                if force or not scan or scan[1] != project["image"] or time.time() - scan[0] >= project.get("interval_minutes", 60) * 60:
                    set_active(project["name"], "image", True)
                    try:
                        run_image_check(project)
                    finally:
                        set_active(project["name"], "image", False)
        if checked or force:
            log.info("Controllo completato: %d progetti verificati", checked)
    except Exception:
        log.exception("Impossibile completare il controllo")
    finally:
        CHECK_LOCK.release()


def run_single_check(project, kind):
    name = project["name"]
    set_active(name, kind, True)
    try:
        if kind == "source":
            run_check(project)
        elif kind == "image":
            with db() as con:
                candidate = con.execute("SELECT image, image_id FROM candidate_ids WHERE name=?", (name,)).fetchone()
                build = con.execute("SELECT state, image FROM builds WHERE name=?", (name,)).fetchone()
            if candidate and build and build[0] == "ready" and candidate[0] == build[1]:
                if run_image_check({"name": name, "image": candidate[0]}, source="docker", scan_ref=candidate[1]):
                    remember_success(name)
            elif project.get("image"):
                run_image_check({"name": name, "image": project["image"]}, source="remote")
            else:
                log.warning("%s: nessuna immagine disponibile per Trivy", name)
    except Exception:
        log.exception("%s: controllo %s fallito", name, kind)
    finally:
        set_active(name, kind, False)
        CHECK_LOCK.release()


def run_node_check(stack=None):
    set_active("__node__", "inventory", True)
    log.info("Nodo locale: rilevamento stack Compose e controllo immagini avviati")
    try:
        node_inventory.perform(db, scan_image, stack=stack, renovate=renovate_dockerfile)
        log.info("Nodo locale: controllo completato")
    except Exception:
        log.exception("Nodo locale: controllo interrotto")
    finally:
        set_active("__node__", "inventory", False)
        CHECK_LOCK.release()


def start_project_operation(name, kind):
    with LOCK:
        projects = validate(read_config())["projects"]
    core_operations.start_project_operation(projects, name, kind, db, CHECK_LOCK, {
        "source": run_single_check, "image": run_single_check,
        "renovate": run_renovate, "build": build_candidate,
    })


def prepare_publication(name):
    with LOCK:
        projects = validate(read_config())["projects"]
    project = next((p for p in projects if p["name"] == name and p.get("publish")), None)
    if not project:
        raise ValueError("Destinazione del progetto non configurata.")
    candidate = candidate_for_publish(project)
    if already_published(project["name"], project["publish"]["image"], candidate["image_id"]):
        raise ValueError("Questa candidata è già stata pubblicata su questo tag; lo stato remoto non è verificato.")
    if fingerprint(project) != candidate["revision"]:
        raise ValueError("Il sorgente è cambiato: ricostruisci e ripeti la scansione.")
    credential_file = SECRETS_DIR / (project["publish"]["credential"] + ".json")
    if not credential_file.is_file() or credential_file.is_symlink():
        raise ValueError("Credenziale GHCR non trovata: salvala prima nella dashboard.")
    ticket = secrets.token_urlsafe(32)
    with TICKET_LOCK:
        now = time.time()
        for key in list(PUBLISH_TICKETS):
            if PUBLISH_TICKETS[key]["expires"] < now:
                del PUBLISH_TICKETS[key]
        PUBLISH_TICKETS[ticket] = {"project": project, "candidate": candidate, "expires": now + 600}
    return ticket, project, candidate


def confirm_publication(ticket, visibility_confirmed):
    if not visibility_confirmed:
        raise ValueError("Conferma di aver verificato la visibilità prima della pubblicazione.")
    with TICKET_LOCK:
        saved = PUBLISH_TICKETS.pop(ticket, None)
    if not saved or saved["expires"] < time.time():
        raise ValueError("Conferma scaduta o già utilizzata; ripeti la verifica.")
    with LOCK:
        projects = validate(read_config())["projects"]
    project = next((p for p in projects if p["name"] == saved["project"]["name"]), None)
    if project != saved["project"] or candidate_for_publish(project) != saved["candidate"]:
        raise ValueError("Configurazione o candidata cambiate; ripeti la verifica.")
    if not CHECK_LOCK.acquire(blocking=False):
        raise ValueError("Un'operazione è già in corso; ripeti la conferma.")
    try:
        if already_published(project["name"], project["publish"]["image"], saved["candidate"]["image_id"]):
            raise ValueError("Questa candidata è già stata pubblicata su questo tag.")
        set_active(project["name"], "publish", True)
        threading.Thread(target=publish_candidate, args=(project, saved["candidate"]["image_id"], project["publish"]["image"], project["publish"]["credential"]), daemon=True).start()
    except Exception:
        set_active(project["name"], "publish", False)
        CHECK_LOCK.release()
        raise


def render_node(active):
    with db() as con:
        run = con.execute("SELECT state, detail, updated FROM node_run WHERE id=1").fetchone()
        items = [json.loads(row[0]) for row in con.execute("SELECT data FROM node_containers")]
    return dashboard_node.render_node(active, run, items, csrf_token)


node_next_steps = dashboard_node.node_next_steps
confirmed_from_updates = dashboard_node.confirmed_from_updates


def scheduler():
    while True:
        try:
            check_all()
        except Exception as exc:
            log.exception("Errore nello scheduler: %s", exc)
        time.sleep(30)


def escape(value):
    return html.escape(str(value), quote=True)


def render(message="", watch_check=False):
    try:
        with LOCK:
            raw = read_config()
        projects = validate(raw)["projects"]
        config_error = ""
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raw = CONFIG.read_text(encoding="utf-8") if CONFIG.exists() else ""
        projects, config_error = [], str(exc)
    with db() as con:
        states = {row[0]: row[1:] for row in con.execute("SELECT name, fingerprint, previous, checked, error FROM checks")}
        scans = {row[0]: row[1:] for row in con.execute("SELECT name, image, checked, counts, findings, error FROM image_checks")}
        builds = {row[0]: row[1:] for row in con.execute("SELECT name, state, image, commit_id, details, updated FROM builds")}
        trials = {row[0]: row[1:] for row in con.execute("SELECT name, baseline_image, baseline_findings, candidate_image, candidate_findings, proposal, reason FROM trials")}
        repairs = {row[0]: row[1:] for row in con.execute("SELECT name, reference_image, reference_id, distro, packages, command, image, state, findings, details FROM repair_trials")}
        snapshots = {row[0]: json.loads(row[1]) for row in con.execute("SELECT name, snapshot FROM last_success")}
        publications = {row[0]: row[1:] for row in con.execute("SELECT name, image, image_id, state, details, updated FROM publications")}
        candidate_specs = {row[0]: row[1:] for row in con.execute("SELECT name, image_id, spec_hash FROM candidate_specs")}
        candidate_ids = {row[0]: row[1:] for row in con.execute("SELECT name, image, image_id FROM candidate_ids")}
        lifecycles = {row[0]: row[1:] for row in con.execute("SELECT name, image, eosl FROM scan_lifecycle")}
        renovations = {row[0]: row[1:] for row in con.execute("SELECT name, state, updates, details, revision FROM renovate_checks")}
    with ACTIVE_LOCK:
        active = set(ACTIVE)
    view = (raw, projects, config_error, states, scans, builds, trials, repairs,
            snapshots, publications, candidate_specs, candidate_ids, lifecycles,
            renovations, active, csrf_token, render_node, compare_findings,
            build_spec_hash)
    return dashboard.render(view, message, watch_check)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Keep errors and ordinary navigation visible; routine polling is noisy.
        request = str(args[0]).split() if args else []
        if len(args) >= 2 and str(args[1]) == "200" and request[:2] in (
            ["GET", "/?poll=1"], ["GET", "/status"]
        ):
            return
        super().log_message(format, *args)

    def authenticate(self):
        try:
            kind, value = self.headers.get("Authorization", "").split(" ", 1)
            decoded = base64.b64decode(value, validate=True).decode("utf-8")
            username, password = decoded.split(":", 1)
            valid = kind.lower() == "basic" and hmac.compare_digest(username, "imageria") and hmac.compare_digest(password, PASSWORD_FILE.read_text(encoding="utf-8").strip())
        except (ValueError, UnicodeError, OSError):
            valid = False
        if not valid:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Imageria", charset="UTF-8"')
            self.send_header("Content-Length", "0")
            self.end_headers()
        return valid

    def page(self, message="", status=200, watch_check=False):
        body = render(message, watch_check=watch_check).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # The browser may have navigated away while an inventory page was
            # being rendered. This does not interrupt the background scan.
            log.debug("Browser disconnected before the page response completed")

    def confirmation(self, ticket, project, candidate):
        counts = candidate["counts"]
        lifecycle = "Sistema operativo fuori supporto; la scansione potrebbe essere incompleta." if candidate["eosl"] else ("Supporto del sistema operativo non determinato." if candidate["eosl"] is None else "Sistema operativo rilevato come supportato da Trivy.")
        high_risk = bool(candidate["eosl"] or counts.get("HIGH", 0) or counts.get("CRITICAL", 0))
        risk_color = "#ffe2df" if high_risk else "#fff3d4"
        body = f'''<!doctype html><html lang="it"><meta charset="utf-8"><title>Conferma pubblicazione</title><body style="font:16px system-ui;max-width:760px;margin:3rem auto;padding:0 1rem"><h1>Prima della pubblicazione</h1><p><strong>Non è stato ancora pubblicato nulla.</strong></p><p>Progetto: <b>{escape(project['name'])}</b></p><p>Destinazione: <b>{escape(project['publish']['image'])}</b></p><p>Immagine scansionata: <code>{escape(candidate['image'])}</code></p><p>Identificativo: <code>{escape(candidate['image_id'])}</code></p><p>Sorgente: <code>{escape(candidate['revision'])}</code></p><div style="background:{risk_color};border-left:6px solid {'#aa2921' if high_risk else '#a16d00'};padding:1rem"><strong>Risultato Trivy</strong><p>Critiche: {counts.get('CRITICAL', 0)} · Alte: {counts.get('HIGH', 0)} · Medie: {counts.get('MEDIUM', 0)} · Basse: {counts.get('LOW', 0)} · Sconosciute: {counts.get('UNKNOWN', 0)}</p><p><strong>{escape(lifecycle)}</strong></p></div><p><strong>Visibilità GHCR non verificata:</strong> il pacchetto potrebbe essere pubblico o privato. Verifica le impostazioni su GitHub prima di continuare. La push può aggiornare il tag remoto.</p><form method="post" action="/publish"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="ticket" value="{escape(ticket)}"><p><label><input type="checkbox" name="visibility_confirmed" value="yes" required> Ho verificato la visibilità del pacchetto e desidero continuare.</label></p><button type="submit">Pubblica ora su GHCR</button> <a href="/">Annulla</a></form></body></html>'''.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.authenticate():
            return
        if urlparse(self.path).path == "/api/v1/configuration":
            try:
                result = core_configuration.read_locked(LOCK, read_config)
                status = 200
            except OSError:
                result, status = {"error": {"code": "configuration_unavailable"}}, 503
            body = json.dumps(result).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if urlparse(self.path).path == "/api/v1/projects":
            try:
                with LOCK:
                    projects = validate(read_config())["projects"]
                result, status = api.list_projects(projects, db), 200
            except (OSError, ValueError, yaml.YAMLError):
                result, status = {"error": {"code": "configuration_unavailable"}}, 503
            body = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if urlparse(self.path).path == "/api/v1/stacks":
            body = json.dumps(api.list_stacks(db), ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if urlparse(self.path).path == "/status":
            body = json.dumps({"checking": CHECK_LOCK.locked()}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if urlparse(self.path).path != "/":
            self.send_error(404)
            return
        self.page()

    def do_POST(self):
        if not self.authenticate():
            return
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != self.headers.get("Host"):
            self.send_error(403)
            return
        if self.path in ("/api/v1/node-checks", "/api/v1/project-operations", "/api/v1/publication-previews", "/api/v1/publications", "/api/v1/configuration", "/api/v1/credentials"):
            try:
                length = int(self.headers.get("Content-Length", "0"))
                limit = 1048576 if self.path == "/api/v1/configuration" else 16384
                if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json" or not 0 < length <= limit:
                    raise ValueError("invalid_request")
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError("invalid_request")
                if self.path == "/api/v1/node-checks":
                    if set(data) - {"stack"} or ("stack" in data and (not isinstance(data["stack"], str) or not data["stack"])):
                        raise ValueError("invalid_request")
                    core_operations.start_node_check(db, CHECK_LOCK, run_node_check, data.get("stack"))
                elif self.path == "/api/v1/project-operations":
                    if set(data) != {"project", "operation"} or not all(isinstance(data[k], str) and data[k] for k in data):
                        raise ValueError("invalid_request")
                    start_project_operation(data["project"], data["operation"])
                elif self.path == "/api/v1/publication-previews":
                    if set(data) != {"project"} or not isinstance(data["project"], str) or not data["project"]:
                        raise ValueError("invalid_request")
                    ticket, project, candidate = prepare_publication(data["project"])
                    status, result = 200, {"ticket": ticket, "project": project["name"], "destination": project["publish"]["image"], "candidate": candidate, "expires_in": 600}
                elif self.path == "/api/v1/publications":
                    if set(data) != {"ticket", "visibility_confirmed"} or not isinstance(data["ticket"], str) or data["visibility_confirmed"] is not True:
                        raise ValueError("invalid_request")
                    confirm_publication(data["ticket"], True)
                elif self.path == "/api/v1/configuration":
                    if set(data) != {"content", "revision"} or not all(isinstance(data[k], str) for k in data):
                        raise ValueError("invalid_request")
                    core_configuration.save_locked(data["content"], data["revision"], validate, LOCK, read_config, CONFIG)
                    status, result = 200, {"revision": core_configuration.revision(data["content"])}
                else:
                    if set(data) != {"name", "username", "token"} or not all(isinstance(data[k], str) for k in data):
                        raise ValueError("invalid_request")
                    save_credential(data["name"], data["username"], data["token"])
                    status, result = 200, {"state": "saved"}
                if self.path not in ("/api/v1/publication-previews", "/api/v1/configuration", "/api/v1/credentials"):
                    status, result = 202, {"state": "started"}
            except core_configuration.ConfigurationConflict:
                status, result = 409, {"error": {"code": "configuration_conflict"}}
            except core_operations.OperationError as exc:
                status, result = (409 if exc.code in ("operation_in_progress", "image_not_available") else 400 if exc.code == "invalid_operation" else 404), {"error": {"code": exc.code}}
            except (ValueError, UnicodeError) as exc:
                status, result = 400, {"error": {"code": "invalid_request" if str(exc) == "invalid_request" or isinstance(exc, UnicodeError) else "operation_not_available"}}
            except (OSError, yaml.YAMLError):
                status, result = 503, {"error": {"code": "configuration_unavailable"}}
            body = json.dumps(result).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if self.path in ("/credentials", "/publish-preview", "/publish", "/renovate", "/source-check", "/trivy-check", "/node-check"):
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 16384:
                    raise ValueError("Richiesta non valida.")
                fields = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
                if not hmac.compare_digest(fields.get("csrf", [""])[0], csrf_token()):
                    raise ValueError("Sessione scaduta: ricarica la pagina.")
                if self.path == "/node-check":
                    try:
                        stack = fields.get("stack", [""])[0] or None
                        core_operations.start_node_check(db, CHECK_LOCK, run_node_check, stack)
                    except core_operations.OperationError as exc:
                        raise ValueError({"operation_in_progress": "Un'operazione è già in corso.", "stack_not_found": "Stack non presente nell'inventario; esegui il rilevamento generale."}[exc.code]) from exc
                    self.page("Controllo stack avviato: nessun container sarà aggiornato o riavviato.", watch_check=True)
                    return
                if self.path in ("/source-check", "/trivy-check", "/renovate"):
                    kind = {"/source-check": "source", "/trivy-check": "image", "/renovate": "renovate"}[self.path]
                    try:
                        start_project_operation(fields["name"][0], kind)
                    except core_operations.OperationError as exc:
                        raise ValueError({"project_not_found": "Progetto o configurazione build non trovati.", "image_not_available": "Nessuna immagine disponibile per Trivy.", "operation_in_progress": "Un'operazione è già in corso."}.get(exc.code, "Operazione non valida.")) from exc
                    self.page("Controllo avviato; nessun file sarà modificato e nessuna immagine pubblicata.", watch_check=True)
                    return
                if self.path == "/credentials":
                    save_credential(fields["credential"][0], fields["username"][0], fields["token"][0])
                    self.page("Credenziale salvata sul server.")
                    return
                if self.path == "/publish-preview":
                    ticket, project, candidate = prepare_publication(fields["name"][0])
                    self.confirmation(ticket, project, candidate)
                    return
                confirm_publication(fields["ticket"][0], fields.get("visibility_confirmed") == ["yes"])
                self.page("Pubblicazione avviata dopo la tua conferma.", watch_check=True)
                return
            except (ValueError, KeyError, UnicodeError, OSError, subprocess.SubprocessError, yaml.YAMLError) as exc:
                self.page(f"Operazione non avviata: {exc}", 400)
                return
        if self.path == "/check":
            if CHECK_LOCK.acquire(blocking=False):
                try:
                    threading.Thread(target=check_all, args=(True, True), daemon=True).start()
                except Exception:
                    CHECK_LOCK.release()
                    raise
                message = "Controllo in corso: la pagina si aggiornerà al termine."
            else:
                message = "Un controllo è già in corso: la pagina si aggiornerà al termine."
            self.page(message, watch_check=True)
            return
        if self.path == "/build":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 2048:
                    raise ValueError("Richiesta non valida.")
                fields = parse_qs(self.rfile.read(length).decode("utf-8"))
                name = fields["name"][0]
                try:
                    start_project_operation(name, "build")
                except core_operations.OperationError as exc:
                    if exc.code == "operation_in_progress":
                        self.page("Un'operazione è già in corso.", watch_check=True)
                        return
                    raise ValueError("Progetto o configurazione build non trovati.") from exc
                self.page("Build e scansione avviate; nessuna immagine sarà pubblicata.", watch_check=True)
            except (ValueError, KeyError, UnicodeError, yaml.YAMLError) as exc:
                self.page(f"Build non avviata: {exc}", 400)
            return
        if self.path != "/config":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 262144:
                raise ValueError("Dimensione configurazione non valida.")
            data = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
            raw, revision = data["config"][0], data["revision"][0]
            try:
                core_configuration.save_locked(raw, revision, validate, LOCK, read_config, CONFIG)
            except core_configuration.ConfigurationConflict:
                self.page("Il file è cambiato: ricarica la pagina prima di salvare.", 409)
                return
            self.page("Configurazione salvata.")
        except (ValueError, KeyError, UnicodeError, yaml.YAMLError) as exc:
            self.page(f"Configurazione non salvata: {exc}", 400)


if __name__ == "__main__":
    DATA.mkdir(parents=True, exist_ok=True)
    PROJECTS.mkdir(parents=True, exist_ok=True)
    if not PASSWORD_FILE.exists():
        try:
            fd = os.open(PASSWORD_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as password_file:
                password_file.write(secrets.token_urlsafe(24) + "\n")
            log.info("Password dashboard creata in %s", PASSWORD_FILE)
        except FileExistsError:
            pass
    if not CONFIG.exists():
        CONFIG.write_text("projects: []\n", encoding="utf-8")
    with db():
        pass
    threading.Thread(target=scheduler, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
