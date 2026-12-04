"""Read-only inventory of running Compose containers and their images."""
import hashlib
import json
import re
import subprocess
import time

DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
REFERENCE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,511}$")


def docker_json(args):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60, check=True)
    return json.loads(result.stdout)


def inventory():
    result = subprocess.run(["docker", "ps", "--filter", "label=com.docker.compose.project", "--quiet", "--no-trunc"], capture_output=True, text=True, timeout=60, check=True)
    ids = result.stdout.splitlines()
    if not ids:
        return []
    containers = docker_json(["inspect", *ids])
    images = {}
    result = []
    for container in containers:
        labels = (container.get("Config") or {}).get("Labels") or {}
        project, service = labels.get("com.docker.compose.project"), labels.get("com.docker.compose.service")
        image_id = container.get("Image", "")
        if not project or not service or not DIGEST.fullmatch(image_id):
            continue
        if image_id not in images:
            try:
                inspected = docker_json(["image", "inspect", image_id])
                images[image_id] = inspected[0]
            except (subprocess.CalledProcessError, IndexError):
                # A running container may reference an image no longer in the image store.
                images[image_id] = {}
        image = images[image_id]
        result.append({"id": container["Id"], "project": project, "service": service,
                       "name": container.get("Name", "").lstrip("/"),
                       "reference": (container.get("Config") or {}).get("Image", ""),
                       "image_id": image_id, "os": image.get("Os", ""),
                       "arch": image.get("Architecture", ""), "variant": image.get("Variant", ""),
                       "repo_digests": image.get("RepoDigests") or []})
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


def inspect_remote(ref):
    result = subprocess.run(["skopeo", "inspect", "--no-creds", "--raw", "docker://" + ref], capture_output=True, timeout=90, check=True)
    return result.stdout, json.loads(result.stdout)


def compare_registry(item):
    ref = item["reference"]
    if not REFERENCE.fullmatch(ref) or ref.startswith("sha256:"):
        return {"state": "unknown", "detail": "Riferimento registry non disponibile."}
    repo = normalized_repo(ref)
    if not any(normalized_repo(d) == repo for d in item["repo_digests"]):
        return {"state": "unknown", "detail": "Origine registry non confermata: potrebbe essere un'immagine costruita localmente."}
    try:
        ref = remote_ref(ref)
        raw, manifest = inspect_remote(ref)
        top_digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        selected_digest = top_digest
        if "manifests" in manifest:
            candidates = []
            for entry in manifest["manifests"]:
                platform = entry.get("platform") or {}
                if platform.get("os") != item["os"] or platform.get("architecture") != item["arch"]:
                    continue
                if item["variant"] and platform.get("variant", "") != item["variant"]:
                    continue
                if DIGEST.fullmatch(entry.get("digest", "")):
                    candidates.append(entry["digest"])
            if len(candidates) != 1:
                return {"state": "unknown", "detail": "Piattaforma assente o ambigua nel registry."}
            selected_digest = candidates[0]
            raw, manifest = inspect_remote(repo + "@" + selected_digest)
            if "sha256:" + hashlib.sha256(raw).hexdigest() != selected_digest:
                raise ValueError("digest manifest non corrispondente")
        config = (manifest.get("config") or {}).get("digest", "")
        if not DIGEST.fullmatch(config):
            raise ValueError("digest configurazione non disponibile")
        changed = config != item["image_id"]
        return {"state": "changed" if changed else "ok", "detail": "Il tag punta a un'immagine diversa per questa piattaforma." if changed else "La configurazione dell'immagine coincide con quella del tag per questa piattaforma.", "remote_manifest": top_digest, "platform_manifest": selected_digest, "remote_config": config}
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError):
        return {"state": "unknown", "detail": "Registry non verificabile: controlla rete, riferimento, limiti o credenziali di lettura. Il prototipo consulta solo registry anonimi."}


def scan_local(item, scan_image):
    try:
        findings, family, release, eosl = scan_image(item["image_id"], "docker")
        counts = {level: sum(f.get("severity") == level for f in findings) for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
        return {"state": "complete", "counts": counts, "findings": findings[:100], "family": family, "release": release, "eosl": eosl}
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError):
        return {"state": "error", "detail": "Scansione Trivy non riuscita; risultato sconosciuto."}


def perform(db, scan_image):
    """Store snapshots; errors leave the last inventory visible."""
    try:
        items = inventory()
        with db() as con:
            old = {row[0]: json.loads(row[1]) for row in con.execute("SELECT id, data FROM node_containers")}
            con.execute("DELETE FROM node_containers")
            for item in items:
                previous = old.get(item["id"])
                if previous and previous.get("image_id") == item["image_id"] and previous.get("reference") == item["reference"]:
                    snapshot = {key: previous.get(key) for key in ("registry", "scan", "checked")}
                    item["previous"] = previous.get("previous") or snapshot
                item.update(registry={"state": "running"}, scan={"state": "running"})
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            con.execute("INSERT OR REPLACE INTO node_run VALUES (1, ?, ?, ?)", ("running", "Inventario acquisito; controlli in corso.", time.time()))
        cache = {}
        scans = {}
        for item in items:
            key = (item["reference"], item["image_id"], item["os"], item["arch"], item["variant"])
            if key not in cache:
                cache[key] = compare_registry(item)
            item["registry"] = cache[key]
            if item["image_id"] not in scans:
                scans[item["image_id"]] = scan_local(item, scan_image)
            item["scan"] = scans[item["image_id"]]
            item["checked"] = time.time()
            if item["registry"].get("state") in ("ok", "changed") and item["scan"].get("state") == "complete":
                item.pop("previous", None)
            with db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
        with db() as con:
            con.execute("INSERT OR REPLACE INTO node_run VALUES (1, ?, ?, ?)", ("complete", "Controllo terminato; inventario riferito al momento del rilevamento.", time.time()))
    except Exception:
        with db() as con:
            con.execute("INSERT OR REPLACE INTO node_run VALUES (1, ?, ?, ?)", ("error", "Inventario interrotto: verifica accesso Docker e log; gli ultimi risultati restano visibili.", time.time()))
        raise
