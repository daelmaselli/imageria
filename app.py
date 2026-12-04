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
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import yaml
import node_inventory
import api
import core_operations
import core_configuration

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


@contextmanager
def db():
    connection = sqlite3.connect(DB, timeout=30)
    try:
        connection.execute("CREATE TABLE IF NOT EXISTS checks (name TEXT PRIMARY KEY, fingerprint TEXT, previous TEXT, checked REAL, error TEXT)")
        connection.execute("CREATE TABLE IF NOT EXISTS image_checks (name TEXT PRIMARY KEY, image TEXT NOT NULL, checked REAL NOT NULL, counts TEXT, findings TEXT, error TEXT)")
        connection.execute("CREATE TABLE IF NOT EXISTS builds (name TEXT PRIMARY KEY, state TEXT NOT NULL, image TEXT, commit_id TEXT, details TEXT, updated REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS trials (name TEXT PRIMARY KEY, baseline_image TEXT, baseline_findings TEXT, candidate_image TEXT, candidate_findings TEXT, proposal TEXT, reason TEXT, updated REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS scan_metadata (name TEXT PRIMARY KEY, image TEXT NOT NULL, family TEXT, release TEXT)")
        connection.execute("CREATE TABLE IF NOT EXISTS repair_trials (name TEXT PRIMARY KEY, reference_image TEXT, reference_id TEXT, distro TEXT, packages TEXT, command TEXT, image TEXT, state TEXT NOT NULL, findings TEXT, details TEXT, updated REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS last_success (name TEXT PRIMARY KEY, snapshot TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS candidate_ids (name TEXT PRIMARY KEY, image TEXT NOT NULL, image_id TEXT NOT NULL, source_revision TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS candidate_specs (name TEXT PRIMARY KEY, image_id TEXT NOT NULL, spec_hash TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS scan_lifecycle (name TEXT PRIMARY KEY, image TEXT NOT NULL, eosl INTEGER)")
        connection.execute("CREATE TABLE IF NOT EXISTS publications (name TEXT PRIMARY KEY, image TEXT, image_id TEXT, state TEXT NOT NULL, details TEXT, updated REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS renovate_checks (name TEXT PRIMARY KEY, state TEXT NOT NULL, updates TEXT, details TEXT, revision TEXT, checked REAL NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS node_containers (id TEXT PRIMARY KEY, data TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS node_run (id INTEGER PRIMARY KEY, state TEXT NOT NULL, detail TEXT NOT NULL, updated REAL NOT NULL)")
        with connection:
            yield connection
    finally:
        connection.close()


def validate(raw):
    doc = yaml.safe_load(raw)
    if not isinstance(doc, dict) or not isinstance(doc.get("projects"), list):
        raise ValueError("La configurazione deve contenere una lista projects.")
    names = set()
    for p in doc["projects"]:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not NAME.fullmatch(p["name"]):
            raise ValueError("Ogni progetto deve avere un nome alfanumerico valido.")
        if p["name"] in names:
            raise ValueError("I nomi dei progetti devono essere unici.")
        names.add(p["name"])
        src = p.get("source")
        if not isinstance(src, dict) or src.get("type") not in ("directory", "git_remote"):
            raise ValueError(f'{p["name"]}: source.type deve essere directory o git_remote.')
        interval = p.get("interval_minutes", 60)
        if type(interval) is not int or not 1 <= interval <= 10080:
            raise ValueError(f'{p["name"]}: interval_minutes deve essere tra 1 e 10080.')
        image = p.get("image")
        if image is not None and (not isinstance(image, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,511}", image)):
            raise ValueError(f'{p["name"]}: riferimento immagine non valido.')
        build = p.get("build")
        if build is not None:
            if not isinstance(build, dict):
                raise ValueError(f'{p["name"]}: build deve essere una mappa.')
            for key, default in (("context", "."), ("dockerfile", "Dockerfile")):
                path = build.get(key, default)
                if not isinstance(path, str) or not path or Path(path).is_absolute() or ".." in Path(path).parts:
                    raise ValueError(f'{p["name"]}: build.{key} deve essere un percorso relativo senza ..')
        publication = p.get("publish")
        if publication is not None:
            if not isinstance(publication, dict) or not re.fullmatch(r"ghcr\.io/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", str(publication.get("image", ""))):
                raise ValueError(f'{p["name"]}: publish.image deve essere un riferimento GHCR con tag esplicito.')
            if not isinstance(publication.get("credential"), str) or not NAME.fullmatch(publication["credential"]):
                raise ValueError(f'{p["name"]}: publish.credential deve essere un nome valido.')
        if src["type"] == "directory":
            path = src.get("path")
            if not isinstance(path, str) or not path or not (PROJECTS / path).resolve().is_relative_to(PROJECTS.resolve()):
                raise ValueError(f'{p["name"]}: percorso sorgente non valido.')
        else:
            url, branch = src.get("url"), src.get("branch", "main")
            if not isinstance(url, str) or not re.fullmatch(r"https://[^\s/@:]+(?::[0-9]+)?/[^\s?#]+", url) or "@" in url:
                raise ValueError(f'{p["name"]}: URL Git HTTPS non valido; non includere credenziali.')
            if not isinstance(branch, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", branch) or ".." in branch or branch.endswith("/"):
                raise ValueError(f'{p["name"]}: branch non valido.')
    return doc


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


def confirmed_from_updates(renovation):
    """Only a recognized FROM diff establishes the proposed action."""
    return [u for u in renovation.get("updates") or []
            if isinstance(u, dict) and isinstance(u.get("diff"), str)
            and re.search(r"^\+\s*FROM\s+", u["diff"], re.IGNORECASE | re.MULTILINE)]


def node_next_steps(local, registry_state, scan, base, renovation, compose_tag, core_complete=False, origin_unknown=False, candidate=None, compose_files=""):
    """Explain actionable evidence separately from missing checks and CVEs."""
    actions, missing = [], []
    if not local and not origin_unknown and registry_state == "changed":
        actions.append("È disponibile una nuova immagine per questo tag: fai pull e ricrea il servizio, poi ripeti il controllo. Non è ancora noto se risolverà le CVE.")
    if local and base.get("state") == "changed":
        actions.append("Una base usata dalla build è cambiata: valuta una nuova build locale e ricrea il servizio, poi ripeti la scansione. La risoluzione delle CVE non è ancora verificata.")
    if local and confirmed_from_updates(renovation) and base.get("state") == "changed":
        actions.append("Renovate propone un nuovo tag per una base già cambiata nel registry: esamina la proposta, poi valuta una build locale e una nuova scansione.")
    if scan.get("state") == "complete" and scan.get("eosl") is True:
        os_name = ' '.join(filter(None, (scan.get("family"), scan.get("release")))) or "Il sistema operativo"
        actions.append(f"Trivy segnala {os_name} fuori supporto nell'immagine in esecuzione. Questo riguarda la distribuzione contenuta nell'immagine, non verifica il supporto del tag applicativo. Per rientrare nel supporto serve un'immagine con una versione supportata della distribuzione.")
        if local:
            actions.append("Per la build locale, valuta una base supportata nel Dockerfile e verifica una nuova build prima di applicarla.")
    if not local and not origin_unknown and compose_tag.get("updates"):
        updates = compose_tag["updates"]
        if compose_tag.get("scope") == "running":
            actions.append("Renovate propone un tag alternativo partendo dal riferimento in esecuzione. Il Compose non è stato letto: verifica quale file e quale riga aggiornare.")
        else:
            actions.append("Renovate propone un tag diverso nel Compose: esamina la proposta e la compatibilità; se la adotti, aggiorna il file, fai pull e ricrea il servizio.")
        for update in updates:
            actions.append(f"Candidata non applicata: {update.get('old', '')} → {update.get('new', '')}.")
        if candidate:
            if candidate.get("state") == "complete":
                system = ' '.join(filter(None, (candidate.get("family"), candidate.get("release")))) or "Sistema operativo non identificato"
                state = "supportato secondo Trivy" if candidate.get("eosl") is False else "fuori supporto secondo Trivy" if candidate.get("eosl") is True else "con supporto non determinato da Trivy"
                actions.append(f"Verifica della candidata {candidate.get('reference', '')}: {system}, {state}. La scansione riguarda il digest indicato nei dettagli e non verifica la compatibilità con il servizio.")
            else:
                actions.append(f"La candidata {candidate.get('reference', '')} non è stata verificata: {candidate.get('detail', 'ripeti il controllo.')}")
        else:
            actions.append("La candidata non è ancora stata verificata con Trivy: ripeti «Controlla stack».")
    elif scan.get("state") == "complete" and scan.get("eosl") is True and not local:
        actions.append("Non è ancora stata individuata una proposta verificata: premi «Controlla stack» per cercare un tag alternativo.")
    if registry_state == "unknown" and not local:
        missing.append("Il registry non è confrontabile: ripeti «Controlla stack» e, se serve, verifica rete e accesso al registry.")
    if scan.get("state") not in ("complete", "running"):
        missing.append("La scansione Trivy non è disponibile: ripeti «Controlla stack».")
    elif scan.get("state") == "complete" and scan.get("eosl") is None:
        missing.append("Trivy non ha determinato il supporto del sistema operativo: consulta i dettagli.")
    if local and renovation.get("state") in (None, "unknown", "error"):
        missing.append("Altre versioni della base non sono state verificate. Per cercarle, rendi accessibile il Dockerfile e ripeti il controllo.")
    elif local and renovation.get("state") == "partial":
        missing.append("Renovate ha completato solo parte dell'analisi del Dockerfile: consulta i dettagli del controllo.")
    if local and renovation.get("updates") and not confirmed_from_updates(renovation):
        missing.append("Renovate propone modifiche, ma non è stato possibile confermare un cambio nel FROM: verifica i dettagli.")
    if not local and compose_tag.get("state") not in ("complete", "updates", "running"):
        if compose_tag.get("scope") == "running":
            paths = ', '.join(p for p in compose_files.split(',') if p)
            missing.append("Il Compose non è accessibile: la proposta riguarda il riferimento in esecuzione e non identifica una modifica al file." + (" Docker indica: " + paths + "." if paths else "") + " Per individuare la riga da cambiare, rendi accessibile il file Compose e ripeti il controllo.")
        else:
            missing.append("Per cercare altri tag, verifica l'accesso al file Compose e ripeti il controllo; consulta i dettagli se Renovate segnala un'analisi parziale.")
    if local:
        missing.append("Le modifiche ai sorgenti non sono ancora confrontate con la build in esecuzione.")
    if local and base.get("state") not in ("ok", "changed"):
        missing.append("La base effettiva non è verificata: consulta i dettagli della provenienza o degli strati.")
    if local and any(m.get("pinned") for m in base.get("materials") or []):
        missing.append("Una base è fissata a un digest: la disponibilità di versioni successive non è stata verificata dal confronto del digest fissato.")
    if origin_unknown:
        missing.append("Il tipo di sorgente non è accertato: eventuali modifiche ai file di build non sono state controllate.")
    if actions:
        heading = "Puoi intervenire"
    elif registry_state == "running" or scan.get("state") == "running" or compose_tag.get("state") == "running":
        heading = "Controllo in corso"
        actions.append("Attendi il completamento prima di valutare gli interventi.")
    elif core_complete:
        heading = "Nessun aggiornamento rilevato"
        if local:
            actions.append("Le basi registrate risultano attuali. Non è stata individuata una build necessaria nei controlli eseguiti; i rilevamenti Trivy restano disponibili nel riepilogo e nei dettagli.")
        else:
            actions.append("Il tag in esecuzione coincide con il registry. Non è stato individuato un pull necessario nei controlli eseguiti; i risultati CVE sono disponibili nei dettagli.")
    elif missing:
        heading = "Verifica da completare"
        actions.append("Non ci sono abbastanza informazioni per indicare un intervento affidabile.")
    else:
        heading = "Nessun intervento individuato"
        actions.append("I controlli completati non hanno individuato aggiornamenti o vulnerabilità.")
    body = ''.join(f'<li>{escape(action)}</li>' for action in actions)
    more = ''.join(f'<li>{escape(reason)}</li>' for reason in missing)
    notice = '<p>Altre verifiche non sono state completate: il risultato riguarda soltanto i controlli eseguiti.</p>' if missing and core_complete else ''
    return f'<div class="next-steps"><strong>{heading}</strong><ul>{body}</ul>{notice}{f"<details><summary>Come completare i controlli</summary><ul>{more}</ul></details>" if more else ""}</div>'


def render_node(active):
    with db() as con:
        run = con.execute("SELECT state, detail, updated FROM node_run WHERE id=1").fetchone()
        items = [json.loads(row[0]) for row in con.execute("SELECT data FROM node_containers")]
    running = ("__node__", "inventory") in active
    status = "In corso" if running else ("Interrotto" if run and run[0] == "running" else {"complete": "Completato", "error": "Errore"}.get(run[0], "In attesa") if run else "In attesa")
    detail = (run[1] + " Ultimo stato: " + time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(run[2])) + ".") if run else "Non ancora rilevati. Il controllo è manuale."
    if run and run[0] == "running" and not running:
        detail = "Il controllo precedente è stato interrotto; i risultati potrebbero essere incompleti."
    stacks = {}
    for item in sorted(items, key=lambda x: (x["project"], x["service"], x["name"])):
        registry = item.get("registry") or {}
        scan = item.get("scan") or {}
        source = item.get("source") or {"kind": "unknown"}
        renovation = item.get("renovate") or {"state": "unknown"}
        previous = item.get("previous") or {}
        if not running:
            if registry.get("state") == "running": registry = {"state": "unknown", "detail": "Controllo interrotto."}
            if scan.get("state") == "running": scan = {"state": "error", "detail": "Scansione interrotta."}
        stale_registry = registry.get("version") != 2 and registry.get("state") in ("ok", "changed")
        if stale_registry:
            registry = {"state": "unknown", "detail": "Risultato precedente da ricontrollare: il metodo di confronto è cambiato."}
        registry_state = registry.get("state", "unknown")
        registry_label = {"running": "In corso", "unknown": "Non verificato", "changed": "Novità disponibili", "ok": "Immagine attuale", "not_applicable": "Non applicabile"}.get(registry_state, "Non verificato")
        scan_state = scan.get("state")
        counts = scan.get("counts") or {}
        total = sum(counts.values())
        if scan_state == "running": scan_label = "In corso"
        elif scan_state != "complete": scan_label = "Non verificato"
        elif scan.get("eosl"): scan_label = "Sistema fuori supporto"
        elif counts.get("CRITICAL", 0) or counts.get("HIGH", 0): scan_label = "CVE gravi"
        elif total: scan_label = "CVE rilevate"
        else: scan_label = "Nessuna CVE rilevata"
        local = item.get("actual_origin") == "local" or (source.get("kind") == "local" and item.get("actual_origin") != "remote")
        ren_state = renovation.get("state", "unknown")
        base = item.get("base_digest") or {"state": "unknown"}
        compose_tag = item.get("compose_tag") or {"state": "unknown", "detail": "Controllo non ancora eseguito."}
        if not running and compose_tag.get("state") == "running":
            compose_tag = {"state": "unknown", "detail": "Controllo Renovate interrotto; ripeti la verifica."}
        tag_state = compose_tag.get("state", "unknown")
        tag_updates = compose_tag.get("updates") or []
        # CVE findings are informational; color reflects updates, lifecycle,
        # and whether the essential checks have completed.
        # A confirmed digest comparison is sufficient evidence to report a
        # pull, even when Docker cannot classify the image's build origin.
        digest_change = registry_state == "changed"
        pull_confirmed = digest_change and not stale_registry
        third_party = not local and (item.get("actual_origin") == "remote" or source.get("kind") == "remote" or pull_confirmed)
        origin_unknown = not local and not third_party
        # A Renovate suggestion is actionable only if the running image can be
        # tied to the mounted Dockerfile. Compose describes the current source,
        # but does not prove that it produced the running image.
        from_updates = confirmed_from_updates(renovation) if base.get("state") in ("ok", "changed") else []
        display_from_updates = confirmed_from_updates(renovation)
        # A newer tag is a reviewable suggestion, not proof the current base
        # is unsupported or that an update is required.
        needs_update = ((base.get("state") == "changed") if local else
                        (pull_confirmed or bool(tag_updates)) if third_party else False)
        # An unknown lifecycle cannot be treated as supported. Vulnerability
        # counts do not influence this decision for either type of image.
        lifecycle_checked = scan_state == "complete" and scan.get("eosl") is not None
        core_complete = (lifecycle_checked and base.get("state") == "ok" if local else
                         lifecycle_checked and (third_party or registry_state == "ok"))
        # Runtime builds are not yet compared to the current source tree.
        extra_incomplete = True if local else tag_state not in ("complete", "updates")
        if origin_unknown or (local and any(m.get("pinned") for m in base.get("materials") or [])):
            extra_incomplete = True
        incomplete = not core_complete or extra_incomplete
        if needs_update:
            row_style, overall = "error", "Aggiornamento disponibile"
        elif scan_state == "complete" and scan.get("eosl") is True and (local or third_party):
            row_style, overall = "error", "Sistema fuori supporto"
        elif registry_state == "running" or scan_state == "running" or tag_state == "running" or source.get("kind") == "checking":
            row_style, overall = "running", "In corso"
        elif not core_complete:
            row_style, overall = "pending", "Controlli essenziali incompleti"
        else:
            row_style, overall = "ok", "Regolare"
        if third_party and pull_confirmed:
            row_next = "Disponibile un pull: apri per i dettagli"
        elif local and base.get("state") == "changed":
            row_next = "Base aggiornata: valuta una build locale"
        elif local and display_from_updates:
            row_next = "Tag base più recente proposto: apri per valutarlo"
        elif third_party and tag_updates:
            os_name = ' '.join(filter(None, (scan.get("family"), scan.get("release")))) or "Sistema operativo"
            row_next = f"{os_name} fuori supporto · tag proposto" if scan_state == "complete" and scan.get("eosl") else "Nuovo tag proposto: apri per valutarlo"
        elif (local or third_party) and scan_state == "complete" and scan.get("eosl"):
            os_name = ' '.join(filter(None, (scan.get("family"), scan.get("release")))) or "Sistema operativo"
            row_next = f"{os_name} nell'immagine è fuori supporto"
        elif row_style == "running":
            row_next = "Controllo in corso"
        elif row_style == "pending" and stale_registry:
            row_next = "Risultato precedente: premi Controlla stack"
        elif row_style == "pending":
            row_next = "Verifica da completare: apri per i dettagli"
        else:
            row_next = "Nessun aggiornamento rilevato" + (" · altre verifiche incomplete" if extra_incomplete else "")
        if scan_state == "complete":
            critical = counts.get("CRITICAL", 0)
            other = sum(counts.get(level, 0) for level in ("HIGH", "MEDIUM", "LOW", "UNKNOWN"))
            cve_summary = f'<span class="cve-label">CVE</span> <span class="cve-pill {"error" if critical else "ok"}">{critical} critiche</span> <span class="cve-pill {"warning" if other else "ok"}">{other} altre</span>'
        else:
            cve_summary = f'<span class="cve-pill pending">CVE: {"in corso" if scan_state == "running" else "non verificate"}</span>'
        scan_detail = (f"{total} rilevamenti · Critiche {counts.get('CRITICAL', 0)} · Alte {counts.get('HIGH', 0)} · Medie {counts.get('MEDIUM', 0)} · Basse {counts.get('LOW', 0)} · Sconosciute {counts.get('UNKNOWN', 0)}" if scan_state == "complete" else scan.get("detail", "Scansione in corso."))
        findings = scan.get("findings") or []
        findings_html = "".join(f'<li>{escape(f.get("id", ""))} · {escape(f.get("severity", ""))} · {escape(f.get("package", ""))} {escape(f.get("installed", ""))} · fix: {escape(f.get("fixed") or "non indicato")}</li>' for f in findings)
        previous_html = ''
        if previous:
            old_scan = previous.get("scan") or {}
            previous_html = f'<p>Scansione precedente per la stessa immagine: {escape(old_scan.get("state", "sconosciuto"))}, {sum((old_scan.get("counts") or {}).values())} rilevamenti.</p>'
            old_tag = previous.get("compose_tag") or {}
            if old_tag.get("state") in ("complete", "updates", "partial"):
                old_updates = ''.join(f'<li><code>{escape(u.get("old", ""))}</code> → <code>{escape(u.get("new", ""))}</code></li>' for u in old_tag.get("updates") or [])
                previous_html += f'<p>Renovate Compose precedente: {escape(old_tag.get("state"))}; risultato precedente, non confermato dal nuovo controllo.</p>' + (f'<ul>{old_updates}</ul>' if old_updates else '')
        distro = f'{escape(scan.get("family"))} {escape(scan.get("release"))}' if scan.get("family") else "Non identificato"
        eosl = "Fuori supporto" if scan.get("eosl") is True else "Supportato secondo Trivy" if scan.get("eosl") is False else "Non verificato"
        digests = f'<p>Digest manifest remoto: <code>{escape(registry["remote_manifest"])}</code><br>Digest configurazione remoto: <code>{escape(registry["remote_config"])}</code></p>' if registry.get("remote_manifest") else ''
        cves = f'<details class="vulnerabilities" data-detail="cves-{escape(item["id"])}"><summary>Dettagli CVE (prime {len(findings)})</summary><ul>{findings_html}</ul></details>' if findings else ''
        version = f'{escape(item.get("os") or "?")}/{escape(item.get("arch") or "?")}' + (f'/{escape(item["variant"])}' if item.get("variant") else '')
        origin = (("Build locale confermata da Docker" if item.get("actual_origin") == "local" else "Configurata per build locale") if local else
                  "Immagine scaricata · Docker" if item.get("actual_origin") == "remote" else
                  "Tag confrontato con il registry" if registry_state == "ok" else
                  "Configurata con image" if source.get("kind") == "remote" else "Tipo di sorgente non accertato")
        if local:
            ren_label = {"ok": "Nessun aggiornamento proposto", "updates": "Aggiornamento proposto", "partial": "Analisi parziale", "running": "In corso"}.get(ren_state, "Non verificato")
            proposals = renovation.get("updates") or []
            proposed = ''.join(f'<li>{escape(u.get("dependency", ""))}: {escape(u.get("current", ""))} → {escape(u.get("new") or u.get("digest", ""))}' + (f'<pre>{escape(u["diff"])}</pre>' if u.get("diff") else '') + '</li>' for u in proposals)
            warnings = ''.join(f'<li>{escape(w)}</li>' for w in renovation.get("warnings") or [])
            updates_html = f'<ul>{proposed}</ul>' if proposed else ''
            if warnings: updates_html += f'<p>Verifiche incomplete:</p><ul>{warnings}</ul>'
            base_label = {"ok": "Provenienza disponibile · basi attuali", "changed": "Provenienza disponibile · aggiornamento", "probable": "Base probabile", "unknown": "Non identificabile o non verificato"}.get(base.get("state"), "Non verificato")
            base_items = ''.join(f'<li><code>{escape(m.get("reference", ""))}</code> · {escape({"ok": "digest invariato", "changed": "nuovo digest disponibile", "unknown": "confronto non verificato"}.get(m.get("state"), "non verificato"))} · digest registrato <code>{escape(m.get("recorded_digest", ""))}</code>{" · riferimento fissato a digest" if m.get("pinned") else ""}{f" · {escape(m.get('detail'))}" if m.get("detail") else ""}</li>' for m in base.get("materials") or [])
            candidate_items = ''.join(f'<li>{escape(", ".join(c.get("tags", [])))} · {int(c.get("layers", 0))} strati iniziali coincidenti</li>' for c in base.get("candidates") or [])
            base_list = f'<ul>{base_items or candidate_items}</ul>' if base_items or candidate_items else ''
            if base.get("incomplete"): base_list += '<p>La provenienza contiene dati non valutati: controllo parziale.</p>'
            registry_html = f'<section><h4>Versioni dei FROM · Renovate</h4><p><b>{escape(ren_label)}</b>. {escape(renovation.get("detail", "Analisi del Dockerfile senza modifiche."))}</p>{updates_html}<h4>Basi usate nella build · Docker / Skopeo</h4><p><b>{escape(base_label)}.</b> {escape(base.get("detail", "Provenienza della build non disponibile."))}</p>{base_list}<p>Compose prevede una build locale: nessun registry di destinazione richiesto.</p></section>'

        else:
            tag_label = {"complete": "Nessun aggiornamento proposto", "updates": "Aggiornamento proposto", "partial": "Analisi parziale", "running": "In corso", "unknown": "Non verificato"}.get(tag_state, "Non verificato")
            tag_items = ''.join(f'<li><code>{escape(u.get("old", ""))}</code> → <code>{escape(u.get("new", ""))}</code> ({escape(u.get("kind") or "aggiornamento")})</li>' for u in tag_updates)
            tag_warnings = ''.join(f'<li>{escape(w)}</li>' for w in compose_tag.get("warnings") or [])
            tag_file = f'<p>File: <code>{escape(compose_tag["file"])}</code> · riferimento configurato: <code>{escape(compose_tag.get("configured", ""))}</code></p>' if compose_tag.get("file") else ''
            tag_caption = "Tag candidati dall'immagine in esecuzione — file Compose non verificato:" if compose_tag.get("scope") == "running" else "Modifiche proposte — non applicate:"
            tag_proposals = f'<p>{escape(tag_caption)}</p><ul>{tag_items}</ul>' if tag_items else ''
            tag_warnings_html = f'<p>Verifiche incomplete:</p><ul>{tag_warnings}</ul>' if tag_warnings else ''
            tag_detail = compose_tag.get("detail") or ("Renovate analizza solo i riferimenti alle immagini; nessun file viene modificato." if tag_state != "running" else "Analisi in corso.")
            registry_html = f'<section><h4>Tag nel registry · Skopeo</h4><p><b>{escape(registry_label)}</b> · {escape(registry.get("detail", "Controllo in corso."))}</p>{digests}<h4>Nuove versioni del tag · Renovate</h4><p><b>{escape(tag_label)}.</b> {escape(tag_detail)}</p>{tag_file}{tag_proposals}{tag_warnings_html}{f"<p>{escape(source.get('detail'))}</p>" if source.get("detail") else ""}</section>'
        candidate = item.get("candidate_check") or {}
        candidate_details = (f'<p>Digest della candidata verificata: <code>{escape(candidate.get("digest", ""))}</code> · piattaforma: {escape(candidate.get("platform", ""))}. Una scansione non verifica compatibilità o comportamento del servizio.</p>' if candidate.get("state") == "complete" else '')
        row = f'''<details class="service-row" data-detail="service-{escape(item["id"])}"><summary class="service-summary"><span class="status-dot {row_style}" title="{overall}" aria-label="{overall}"></span><span class="service-name"><b>{escape(item["service"])}</b><small>{escape(item["name"])}</small></span><span class="service-image"><code>{escape(item["reference"])}</code><small>{origin}</small></span><span class="service-checks">{f"<span>{cve_summary}</span>" if cve_summary else ""}<span>{escape(row_next)}</span></span></summary><div class="service-details"><p><b>Immagine in esecuzione:</b> <code>{escape(item["reference"])}</code><br><b>ID:</b> <code>{escape(item["image_id"])}</code><br><b>Piattaforma:</b> {version}<br><b>Ultimo controllo:</b> {escape(time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(item["checked"])) if item.get("checked") else "Non disponibile")}</p>{node_next_steps(local, registry_state, scan, base, renovation, compose_tag, core_complete, origin_unknown, item.get("candidate_check"), item.get("compose_files") or "")}<details class="checks-more" data-detail="checks-{escape(item["id"])}"><summary>Risultati dei controlli e dettagli tecnici</summary><div class="service-detail-columns">{registry_html}<section><h4>Immagine in esecuzione · Trivy</h4><p><b>{escape(scan_label)}</b> · {escape(scan_detail)}</p><p><b>Sistema:</b> {distro} · {eosl}</p>{cves}</section></div>{candidate_details}{previous_html}</details></div></details>'''
        stacks.setdefault(item["project"], []).append((row, row_style))
    groups = []
    priority = {"error": 4, "warning": 3, "running": 2, "pending": 1, "ok": 0}
    for name, rows in stacks.items():
        label = "servizio" if len(rows) == 1 else "servizi"
        group_style = max((style for _, style in rows), key=lambda style: priority[style])
        groups.append(f'<article class="stack" data-status="{group_style}"><form class="stack-check" method="post" action="/node-check"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="stack" value="{escape(name)}"><button>Controlla stack</button></form><details class="stack-toggle" data-detail="stack-{escape(name)}"{' open' if group_style != "ok" else ''}><summary class="stack-title"><span class="status-dot {group_style}"></span><h3>{escape(name)}</h3><span>{len(rows)} {label}</span></summary><div class="stack-columns" aria-hidden="true"><span>Servizio</span><span>Immagine e origine</span><span>Situazione</span></div>{"".join(row for row, _ in rows)}</details></article>')
    content = "".join(groups) if groups else '<div class="empty">Inventario non disponibile oppure nessun container Compose rilevato.</div>'
    return f'<div class="bar"><h2>Stack Compose sul nodo locale</h2><form method="post" action="/node-check"><input type="hidden" name="csrf" value="{csrf_token()}"><button>Controlla tutti gli stack</button></form></div><p>Stato: <strong>{escape(status)}</strong> · {escape(detail)} Il controllo non esegue pull, aggiornamenti o riavvii. I registry sono consultati senza credenziali.</p><p><small>I bollini indicano aggiornamenti e fine supporto; le etichette CVE indicano la gravità ma non cambiano il bollino. Le verifiche mancanti sono indicate separatamente. I conteggi Trivy possono includere la stessa CVE su più pacchetti.</small></p><div class="stack-list">{content}</div><section class="status-legend"><h3>Come leggere i bollini</h3><table><tbody><tr><th><span class="legend-dot error"></span> Rosso</th><td>Aggiornamento necessario: pull disponibile, base cambiata o sistema operativo fuori supporto.</td></tr><tr><th><span class="legend-dot warning"></span> Giallo</th><td>Rischio o condizione da valutare segnalata dal controllo, senza aggiornamento confermato.</td></tr><tr><th><span class="legend-dot pending"></span> Grigio</th><td>Verifiche essenziali incomplete o supporto del sistema non determinato.</td></tr><tr><th><span class="legend-dot running"></span> Blu</th><td>Controllo in corso.</td></tr><tr><th><span class="legend-dot ok"></span> Verde</th><td>Controlli essenziali completati: nessun aggiornamento necessario rilevato e sistema supportato.</td></tr></tbody></table><p><small>Il numero di CVE resta visibile nelle righe, ma non determina il bollino. Il colore dello stack segue il servizio con lo stato più urgente.</small></p></section>'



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
    cards = []
    for project in projects:
        state = states.get(project["name"])
        name = project["name"]
        latest_build = builds.get(name)
        snapshot = snapshots.get(name)
        use_saved = snapshot and latest_build and latest_build[0] != "ready"
        build = snapshot["build"] if use_saved else latest_build
        scan = snapshot["scan"] if use_saved else scans.get(name)
        lifecycle = snapshot.get("lifecycle") if use_saved else lifecycles.get(name)
        src = project["source"]
        is_remote = src["type"] == "git_remote"
        built_commit = build[2] if build and build[0] == "ready" else None
        remote_commit = state[0] if state and not state[3] else None
        stale = bool(remote_commit and built_commit and remote_commit != built_commit)
        if (project["name"], "source") in active:
            status, details, style = "In corso", "Controllo del sorgente in corso", "running"
        elif not state:
            status, details, style = "In attesa", "Non ancora controllato", "pending"
        elif state[3]:
            status, details, style = "Errore", f"{state[3]} Stato del remoto sconosciuto.", "error"
        elif not built_commit and "build" in project:
            label = "Commit remoto" if is_remote else "Impronta sorgente"
            status, details, style = "Da costruire", f"{label}: {state[0][:12]} · nessuna candidata disponibile.", "warning"
        elif stale:
            label = "Commit remoto" if is_remote else "Impronta sorgente"
            status, details, style = "Novità disponibili", f"{label}: {remote_commit[:12]} · ultima candidata: {built_commit[:12]}. Serve una nuova build.", "warning"
        elif built_commit and is_remote:
            status, details, style = "OK", f"Commit remoto e ultima candidata: {remote_commit[:12]}", "ok"
        elif built_commit:
            status, details, style = "OK", f"Sorgente e ultima candidata: {remote_commit[:12]}", "ok"
        elif state[1] and state[0] != state[1]:
            status, details, style = "Attenzione", f"Novità rilevate: {state[0][:12]} · riferimento iniziale: {state[1][:12]}", "warning"
        else:
            status, details, style = "OK", f"Nessuna novità · riferimento: {(state[0] or '')[:12]}", "ok"
        image = build[1] if build and build[1] and scan and scan[0] == build[1] else project.get("image")
        if not image:
            image_status, image_details, image_style = "Non configurato", "Aggiungi image nel file YAML.", "pending"
        elif (project["name"], "image") in active:
            image_status, image_details, image_style = "In corso", "Scansione Trivy in corso.", "running"
        elif not scan or scan[0] != image:
            image_status, image_details, image_style = "In attesa", "Immagine non ancora controllata.", "pending"
        elif scan[4]:
            image_status, image_details, image_style = "Errore", scan[4], "error"
        else:
            counts = json.loads(scan[2])
            total = sum(counts.values())
            # This badge reports scan completion and lifecycle, not CVE count.
            image_status, image_style = "Scansione completata", "ok"
            image_details = f"{total} rilevamenti · Critiche {counts['CRITICAL']} · Alte {counts['HIGH']} · Medie {counts['MEDIUM']} · Basse {counts['LOW']} · Sconosciute {counts['UNKNOWN']}"
            if lifecycle and lifecycle[0] == image and lifecycle[1]:
                image_status, image_style = "Fuori supporto", "warning"
                image_details += " · Sistema operativo fuori supporto: la scansione potrebbe essere incompleta."
            elif not lifecycle or lifecycle[0] != image or lifecycle[1] is None:
                image_status, image_style = "Attenzione", "warning"
                image_details += " · Supporto del sistema operativo non determinato."
        findings_html = ""
        if scan and scan[0] == image and scan[3] and not scan[4]:
            findings = json.loads(scan[3])
            rows = ''.join(f'<li><b>{escape(f["id"])}</b> · {escape(f["severity"])} · {escape(f["package"])} {escape(f["installed"])} · fix: {escape(f["fixed"] or "non indicato")}</li>' for f in findings[:100])
            if rows:
                findings_html = f'<details><summary>Dettagli vulnerabilità (prime {min(100, len(findings))})</summary><ul>{rows}</ul></details>'
        if (project["name"], "build") in active:
            build_status, build_style = "In corso", "running"
        elif latest_build and latest_build[0] == "error":
            build_status, build_style = "Errore", "error"
        elif latest_build and latest_build[0] == "running":
            build_status, build_style = "Interrotta", "error"
        elif not build:
            build_status, build_style = "In attesa", "pending"
        elif stale:
            build_status, build_style = "Da aggiornare", "warning"
        elif candidate_specs.get(name) and candidate_specs[name][1] != build_spec_hash(project):
            build_status, build_style = "Configurazione modificata", "warning"
        elif not remote_commit:
            build_status, build_style = ("Stato remoto sconosciuto" if is_remote else "Stato sorgente sconosciuto"), "pending"
        elif build[0] == "ready":
            build_status, build_style = "OK", "ok"
        elif build[0] == "running":
            build_status, build_style = "Interrotta", "error"
        else:
            build_status, build_style = "Errore", "error"
        build_details = latest_build[3] if latest_build and latest_build[0] != "ready" else (build[3] if build else "Nessuna build eseguita.")
        if built_commit:
            build_details += f" Ultima candidata riuscita: {'commit' if is_remote else 'impronta sorgente'} {built_commit[:12]}."
        if use_saved:
            build_details += " Risultati dell'ultima candidata riuscita conservati."
        if stale:
            build_details += " La candidata precedente non include il sorgente rilevato."
        if stale and scan and image == scan[0]:
            image_details += f" · Risultato della candidata precedente (commit {built_commit[:12]})."
        elif is_remote and built_commit and not remote_commit and scan and image == scan[0]:
            image_details += f" · Risultato del commit {built_commit[:12]}; stato del remoto sconosciuto."
        build_button = f'<form method="post" action="/build"><input type="hidden" name="name" value="{escape(project["name"])}"><button>Costruisci la nuova versione</button></form>' if "build" in project else "<small>Configura build nel file YAML.</small>"
        trial = snapshot.get("trial") if use_saved else trials.get(project["name"])
        comparison = ""
        if trial and trial[3] is not None:
            if trial[1] is None:
                comparison = "<p>Confronto non disponibile: manca una scansione di riferimento riuscita.</p>"
            else:
                fixed, added, remaining = compare_findings(json.loads(trial[1]), json.loads(trial[3]))
                comparison = f'<p>Confronto con <code>{escape(trial[0])}</code>: risolte {len(fixed)}, nuove {len(added)}, ancora presenti {len(remaining)} (coppie CVE/pacchetto).</p>'
            if trial[5]:
                comparison += f'<p>{escape(trial[5])}</p>'
            repair = snapshot.get("repair") if use_saved else repairs.get(project["name"])
            if repair and repair[0] == trial[2]:
                comparison += f'<p>Distribuzione: {escape(repair[2] or "non rilevata")} · verifica proposta: {escape(repair[6])}</p>'
                if repair[3]:
                    comparison += f'<p>Pacchetti: {escape(", ".join(json.loads(repair[3])))}</p>'
                if repair[5]:
                    comparison += f'<p>Candidata di verifica: <code>{escape(repair[5])}</code></p>'
            if trial[4]:
                comparison += f'<details><summary>Mostra modifica proposta — non applicata</summary><pre>{escape(trial[4])}</pre></details><p>Applicazione della modifica non ancora disponibile.</p>'
        publishing = ""
        if project.get("publish"):
            target = project["publish"]["image"]
            pub = publications.get(name)
            pub_result = f'<p>Ultimo tentativo ({escape(pub[2])}) per <code>{escape(pub[0])}</code>: {escape(pub[3])}</p>' if pub else "<p>Nessun tentativo di pubblicazione registrato.</p>"
            cid = candidate_ids.get(name)
            published = bool(pub and pub[2] == "complete" and pub[0] == target and cid and build and cid[0] == build[1] and pub[1] == cid[1])
            if published:
                push_action = '<p><strong class="ok">Già pubblicata</strong> Questa candidata è stata pubblicata su questo tag; lo stato attuale del registry non è verificato.</p>'
            else:
                push_action = f'<form method="post" action="/publish-preview"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="name" value="{escape(name)}"><button>Rivedi prima della push</button> <small>Non pubblica: apre soltanto l’anteprima.</small></form>'
            publishing = f'<section><div><b>5 · Push al registry</b></div><p>Destinazione: <code>{escape(target)}</code></p><p>Visibilità GHCR: non verificata; può essere pubblica o privata.</p>{pub_result}{push_action}</section>'
        renovation = renovations.get(name)
        renovation_state = "In corso" if (name, "renovate") in active else ("Interrotto" if renovation and renovation[0] == "running" else {"complete": "Completato", "partial": "Parziale", "error": "Errore"}.get(renovation[0], "In attesa") if renovation else "In attesa")
        renovation_details = renovation[2] if renovation else "Analizza il Dockerfile con Renovate senza modificarlo."
        if renovation and renovation_details == "Analisi parziale: Renovate ha segnalato avvisi o dipendenze non valutate.":
            renovation_details += " Esegui nuovamente il controllo per vedere le cause e le anteprime disponibili."
        updates_html = ""
        if renovation and renovation[1]:
            updates = json.loads(renovation[1])
            items = ''.join(f'<li>{escape(u["dependency"])}: {escape(u["current"])} → {escape(u["new"] or u["digest"])} ({escape(u["kind"])})' + (f'<details><summary>Mostra modifica proposta — non applicata</summary><pre>{escape(u["diff"])}</pre></details>' if u.get("diff") else '<p>Anteprima non disponibile per questa proposta: verifica il Dockerfile manualmente.</p>') + '</li>' for u in updates)
            empty = "Nessun aggiornamento proposto tra le dipendenze valutate; alcune verifiche sono incomplete." if renovation[0] == "partial" else "Nessun aggiornamento proposto per le dipendenze valutate."
            updates_html = f'<ul>{items}</ul>' if items else f"<p>{empty}</p>"
        if renovation and renovation[3] and state and not state[3] and renovation[3] != state[0]:
            renovation_details += " Risultato riferito a un sorgente precedente."
        renovate_html = f'<section><div><b>2 · Controlla dipendenze con Renovate</b><strong>{escape(renovation_state)}</strong></div><p style="white-space:pre-line">{escape(renovation_details)}</p>{updates_html}<form method="post" action="/renovate"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="name" value="{escape(name)}"><button>Controlla con Renovate</button> <small>Analizza; non modifica file.</small></form></section>' if "build" in project else ""
        source_explanation = "Controlla il branch remoto senza scaricarlo. Git pull non è ancora disponibile: la build clona il branch in una copia temporanea." if is_remote else "Controlla i file locali senza modificarli."
        source_button = f'<form method="post" action="/source-check"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="name" value="{escape(name)}"><button>Controlla sorgente</button></form>'
        has_scannable = bool((candidate_ids.get(name) and latest_build and latest_build[0] == "ready" and candidate_ids[name][0] == latest_build[1]) or project.get("image"))
        scan_button = f'<form method="post" action="/trivy-check"><input type="hidden" name="csrf" value="{csrf_token()}"><input type="hidden" name="name" value="{escape(name)}"><button>Scansiona con Trivy</button> <small>Controlla l’immagine; non pubblica.</small></form>' if has_scannable else "<p>Per scansionare, costruisci prima una candidata oppure configura un’immagine pubblica.</p>"
        cards.append(f'<article><div><h3>{escape(project["name"])}</h3><span>{escape(src["type"])}</span></div><section><div><b>1 · Controlla sorgente</b><strong class="{style}">{escape(status)}</strong></div><p>{escape(details)}</p><p>{escape(source_explanation)}</p>{source_button}</section>{renovate_html}<section><div><b>3 · Costruisci candidata</b><strong class="{build_style}">{escape(build_status)}</strong></div><p>{escape(build_details)}</p><p>La build scarica o copia il sorgente, costruisce l’immagine e avvia Trivy; non pubblica.</p>{build_button}{comparison}</section><section><div><b>4 · Scansione Trivy</b><strong class="{image_style}">{escape(image_status)}</strong></div>{f"<p><code>{escape(image)}</code></p>" if image else ""}<p>{escape(image_details)}</p>{findings_html}{scan_button}</section>{publishing}</article>')
    if not cards:
        cards.append('<div class="empty">Nessun progetto configurato. Aggiungine uno nel file YAML qui sotto.</div>')
    node_html = render_node(active)
    digest = hashlib.sha256(raw.encode()).hexdigest()
    return f'''<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Imageria</title><style>
    *{{box-sizing:border-box}}body{{margin:0;background:#f7f5f0;color:#242b28;font:15px system-ui,sans-serif}}main{{max-width:1080px;margin:auto;padding:42px 24px}}header{{display:flex;align-items:center;justify-content:space-between;gap:12px}}h1{{font-size:30px;margin:0}}h2{{margin:36px 0 15px}}h3{{margin:0}}.sub,p{{color:#5d6b62}}.badge{{background:#e5eee7;color:#285d3b;border-radius:20px;padding:7px 12px;font-size:12px;font-weight:bold}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px}}article,.empty,.box{{background:white;border:1px solid #e1e6df;border-radius:12px;padding:20px}}article div{{display:flex;justify-content:space-between;gap:10px}}article span{{color:#77837a;font-size:12px}}article section{{margin-top:20px;border-top:1px solid #e1e6df;padding-top:14px}}article strong{{font-size:12px;border-radius:20px;padding:4px 9px}}.ok{{background:#e5eee7;color:#285d3b}}.warning{{background:#fff0c8;color:#805600}}.error{{background:#fbe2df;color:#9c3129}}.running{{background:#dcecff;color:#20558c}}.pending{{background:#eee;color:#555}}article p{{font-size:13px;overflow-wrap:anywhere}}details{{font-size:12px}}details ul{{padding-left:20px;max-height:250px;overflow:auto}}button{{border:0;background:#285c3e;color:white;border-radius:8px;padding:10px 16px;cursor:pointer}}textarea{{width:100%;min-height:260px;resize:vertical;font:13px monospace;border:1px solid #d6ddd6;border-radius:8px;padding:14px}}.bar{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}}.notice{{padding:14px;background:#fff2d6;border-radius:8px;margin:18px 0}}small{{color:#68756b}}a{{color:#285c3e}}
    .tabs{{display:flex;gap:4px;border-bottom:1px solid #d6ddd6;margin-top:25px}}.tab{{color:#6b786f;background:transparent;border-radius:0;padding:13px 22px;border-bottom:3px solid transparent;font-size:16px;font-weight:600}}.tab[aria-selected="true"]{{color:#285c3e;border-bottom-color:#285c3e}}.tab-panel[hidden]{{display:none}}.stack-list{{display:grid;gap:16px}}.stack{{padding:20px}}.stack .stack-title{{display:flex;align-items:center;margin-bottom:16px}}.stack-title span{{font-size:13px}}.stack .stack-columns{{display:grid;grid-template-columns:26% 32% 42%;padding:0 16px 8px 36px;color:#77837a;font-size:11px;text-transform:uppercase;font-weight:bold}}.service-row{{margin:6px 0;border-radius:8px;font-size:14px;overflow:hidden}}.service-row.ok{{background:#edf5ef}}.service-row.warning{{background:#fff5df}}.service-row.error{{background:#fce9e7}}.service-row.pending{{background:#eff1ef}}.service-row.running{{background:#e8f1fc}}.service-summary{{cursor:pointer;display:grid;grid-template-columns:20px 26% 32% 1fr;gap:0;align-items:center;padding:12px 16px;list-style:none;color:#242b28}}.service-summary::-webkit-details-marker{{display:none}}.service-summary::before{{content:"▸";color:currentColor;font-size:18px}}.service-row[open]>.service-summary::before{{content:"▾"}}.service-name{{font-size:15px;display:flex;flex-direction:column;gap:3px}}.service-name small{{overflow-wrap:anywhere}}.service-image{{overflow-wrap:anywhere;padding-right:10px}}.service-checks{{display:flex;flex-direction:column;gap:4px;color:#405046;font-size:12px}}.stack .service-details{{display:block;border-top:1px solid #dce5dc;background:#fff;padding:14px 20px 20px 36px;overflow-wrap:anywhere}}.stack .service-details p{{font-size:13px}}.stack .service-detail-columns{{display:grid;grid-template-columns:1fr 1fr;gap:24px}}.stack .service-details section{{margin:0;padding:0;border:0}}.service-details h4{{margin:8px 0}}.vulnerabilities{{font-size:13px}}@media(max-width:700px){{.stack .stack-columns{{display:none}}.service-summary{{grid-template-columns:20px 1fr;gap:5px}}.service-image,.service-checks{{grid-column:2}}.stack .service-detail-columns{{grid-template-columns:1fr;gap:8px}}}}
    .stack .next-steps{{display:block;background:#f4f8f3;border:1px solid #dfe9dc;border-radius:8px;padding:12px 16px;margin:12px 0;color:#263c2d}}.next-steps ul{{margin:8px 0;padding-left:20px}}.next-steps li{{margin:4px 0}}.next-steps details,.checks-more{{font-size:13px}}.checks-more>summary{{cursor:pointer;color:#285c3e;font-weight:600;padding:8px 0}}
    .stack{{position:relative}}.stack .stack-title{{display:flex;align-items:center;gap:10px;margin-bottom:16px;cursor:pointer;padding-right:160px;list-style:none}}.stack-title::-webkit-details-marker{{display:none}}.stack-title::before{{content:"▸"}}.stack-toggle[open]>.stack-title::before{{content:"▾"}}.stack-check{{position:absolute;right:20px;top:15px;z-index:1}}.stack-check button{{background:#fff;color:#285c3e;border:1px solid #adc4b3;padding:8px 12px}}.status-dot{{display:inline-block;width:12px;height:12px;min-width:12px;border-radius:50%}}.status-dot.ok{{background:#398b59}}.status-dot.warning{{background:#dca329}}.status-dot.error{{background:#c73c34}}.status-dot.pending{{background:#98a39c}}.status-dot.running{{background:#4286c5}}.service-row{{background:#fff;border:1px solid #e1e6df}}.service-summary{{grid-template-columns:20px 20px 25% 31% 1fr}}.service-image{{display:flex;flex-direction:column;gap:4px}}.cve-pill{{display:inline-block;border-radius:20px;padding:4px 8px;font-size:12px;font-weight:bold}}.cve-label{{font-weight:bold}}.service-details pre{{white-space:pre-wrap;overflow-wrap:anywhere}}@media(max-width:700px){{.service-summary{{grid-template-columns:20px 20px 1fr}}.service-image,.service-checks{{grid-column:3}}.stack .stack-title{{padding-right:130px}}.stack-check button{{font-size:12px}}}}
    .status-legend{{margin-top:24px;padding:16px;background:#fff;border:1px solid #e1e6df;border-radius:10px}}.status-legend h3{{margin:0 0 10px}}.status-legend table{{width:100%;border-collapse:collapse;font-size:13px}}.status-legend th,.status-legend td{{text-align:left;padding:7px;border-top:1px solid #e8ece8;vertical-align:top}}.status-legend th{{white-space:nowrap}}.legend-dot{{display:inline-block;width:11px;height:11px;border-radius:50%;margin-right:6px;vertical-align:middle}}.legend-dot.error{{background:#c73c34}}.legend-dot.warning{{background:#dca329}}.legend-dot.pending{{background:#98a39c}}.legend-dot.running{{background:#4286c5}}.legend-dot.ok{{background:#398b59}}.stack[data-status="ok"]{{background:#f3faf4;border-color:#dbeadd}}.stack[data-status="warning"]{{background:#fffaf0;border-color:#f0e5c7}}.stack[data-status="error"]{{background:#fff5f3;border-color:#f0dfda}}.stack[data-status="running"]{{background:#f1f7fd;border-color:#dce9f5}}.stack[data-status="pending"]{{background:#f7f8f6;border-color:#e1e6df}}
    </style></head><body><main><header><div><h1>Imageria</h1><p class="sub">La tua officina per immagini container</p></div><span class="badge">PROTOTIPO</span></header>
    {f'<div class="notice">{escape(message)}</div>' if message else ''}{f'<div class="notice">Configurazione non valida: {escape(config_error)}</div>' if config_error else ''}
    <nav class="tabs" aria-label="Sezioni dashboard"><button type="button" class="tab" id="tab-local" aria-controls="panel-local" aria-selected="true">Local</button><button type="button" class="tab" id="tab-remote" aria-controls="panel-remote" aria-selected="false">Remote</button></nav>
    <div class="tab-panel" id="panel-local"><div id="node-grid">{node_html}</div></div>
    <div class="tab-panel" id="panel-remote" hidden>
    <div class="bar"><h2>Progetti</h2><form method="post" action="/check"><button>Controlla tutti i sorgenti e le immagini pubbliche</button></form></div><p>Questo controllo non esegue pull, Renovate, build o push. Usa i pulsanti dei singoli passaggi per quelle operazioni.</p><div class="grid" id="project-grid">{''.join(cards)}</div>
    <h2>Configurazione</h2><div class="box"><p>Il file YAML è condiviso con il server. Le directory sorgenti sono sotto <code>data/projects</code>.</p><form method="post" action="/config"><input type="hidden" name="revision" value="{digest}"><textarea name="config" spellcheck="false">{escape(raw)}</textarea><div class="bar"><small>Non inserire password o token nel file.</small><button>Salva configurazione</button></div></form></div>
    <h2>Credenziali GHCR</h2><div class="box"><p>Il token viene salvato in un file privato sul server. Usa HTTPS o un tunnel SSH: con HTTP può essere intercettato.</p><form method="post" action="/credentials"><input type="hidden" name="csrf" value="{csrf_token()}"><p><label>Nome credenziale <input required name="credential" autocomplete="off" placeholder="ghcr-personale"></label></p><p><label>Utente GitHub <input required name="username" autocomplete="off"></label></p><p><label>Token <input required type="password" name="token" autocomplete="new-password"></label></p><button>Salva credenziale</button></form></div>
    <p><small>Pubblicazione GHCR solo su conferma. Non ancora disponibili: repository privati e notifiche.</small></p></div></main>
    {'''<script>
    history.replaceState(null, "", "/");
    async function waitForCheck() {
      try {
        const response = await fetch('/status', {cache: 'no-store'});
        if (!response.ok) throw new Error('status');
        const status = await response.json();
        if (!status.checking) { location.reload(); return; }
      } catch (_) {}
      setTimeout(waitForCheck, 1000);
    }
    setTimeout(waitForCheck, 500);
    </script>''' if watch_check else ''}<script>
    function showTab(name) {{
      for (const tab of ['local', 'remote']) {{
        const selected = tab === name;
        document.getElementById('tab-' + tab).setAttribute('aria-selected', String(selected));
        document.getElementById('panel-' + tab).hidden = !selected;
      }}
      try {{ sessionStorage.setItem('imageria-tab', name); }} catch (_) {{}}
    }}
    let selectedTab = 'local';
    try {{ if (sessionStorage.getItem('imageria-tab') === 'remote') selectedTab = 'remote'; }} catch (_) {{}}
    showTab(selectedTab);
    document.getElementById('tab-local').addEventListener('click', () => showTab('local'));
    document.getElementById('tab-remote').addEventListener('click', () => showTab('remote'));
    let nodeRefreshInFlight = false;
    async function refreshNodeInventory() {{
      if (nodeRefreshInFlight || document.hidden) return;
      nodeRefreshInFlight = true;
      try {{
        const response = await fetch('/?poll=1', {{cache: 'no-store'}});
        if (!response.ok) return;
        const page = new DOMParser().parseFromString(await response.text(), 'text/html');
        const next = page.getElementById('project-grid');
        const current = document.getElementById('project-grid');
        if (next && current && !current.querySelector('details[open]')) current.innerHTML = next.innerHTML;
        const nodeNext = page.getElementById('node-grid');
        const nodeCurrent = document.getElementById('node-grid');
        if (nodeNext && nodeCurrent && !nodeNext.isEqualNode(nodeCurrent)) {{
          const scrollX = window.scrollX, scrollY = window.scrollY;
          const active = document.activeElement;
          const focused = active?.closest('details[data-detail]')?.dataset.detail;
          const focusWasInside = Boolean(focused && active?.matches('summary'));
          const open = new Map(Array.from(nodeCurrent.querySelectorAll('details[data-detail]'), d => [d.dataset.detail, d.open]));
          const replacement = nodeNext.cloneNode(true);
          for (const detail of replacement.querySelectorAll('details[data-detail]')) {{
            if (open.has(detail.dataset.detail)) detail.open = open.get(detail.dataset.detail);
          }}
          nodeCurrent.replaceWith(replacement);
          if (focusWasInside) replacement.querySelector(`[data-detail="${{CSS.escape(focused)}}"] > summary`)?.focus({{preventScroll: true}});
          window.scrollTo(scrollX, scrollY);
        }}
      }} catch (_) {{}} finally {{ nodeRefreshInFlight = false; }}
    }}
    setInterval(refreshNodeInventory, 5000);
    </script></body></html>'''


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
        if self.path in ("/api/v1/node-checks", "/api/v1/project-operations", "/api/v1/publication-previews", "/api/v1/publications", "/api/v1/configuration"):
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
                else:
                    if set(data) != {"content", "revision"} or not all(isinstance(data[k], str) for k in data):
                        raise ValueError("invalid_request")
                    core_configuration.save_locked(data["content"], data["revision"], validate, LOCK, read_config, CONFIG)
                    status, result = 200, {"revision": core_configuration.revision(data["content"])}
                if self.path not in ("/api/v1/publication-previews", "/api/v1/configuration"):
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
