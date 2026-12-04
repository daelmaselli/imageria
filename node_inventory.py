"""Read-only inventory of running Compose containers and their images."""
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import subprocess
import time

DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
log = logging.getLogger("imageria")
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


def inspect_remote(ref):
    result = subprocess.run(["skopeo", "inspect", "--no-creds", "--raw", "docker://" + ref], capture_output=True, timeout=90, check=True)
    return result.stdout, json.loads(result.stdout)


def platform_manifest(repo, raw, manifest, item):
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
            raise ValueError("piattaforma assente o ambigua")
        selected = candidates[0]
        raw, manifest = inspect_remote(repo + "@" + selected)
        if "sha256:" + hashlib.sha256(raw).hexdigest() != selected:
            raise ValueError("digest manifest non corrispondente")
    config = (manifest.get("config") or {}).get("digest", "")
    if not DIGEST.fullmatch(config):
        raise ValueError("digest configurazione non disponibile")
    return top, selected, config


def registry_failure(exc):
    # Never surface raw registry errors, which may contain credentials or URLs.
    raw = getattr(exc, "stderr", b"") or b""
    message = raw.decode("utf-8", "replace").lower() if isinstance(raw, bytes) else str(raw).lower()
    if any(word in message for word in ("unauthorized", "authentication required", "access denied", "denied: requested access")):
        return "Accesso negato: il registry può richiedere credenziali di lettura. Il controllo è anonimo."
    if any(word in message for word in ("too many requests", "toomanyrequests", "rate limit")):
        return "Limite di richieste del registry raggiunto; riprova più tardi."
    if any(word in message for word in ("manifest unknown", "name unknown", "manifest not found")):
        return "Riferimento o manifest non trovato nel registry."
    if isinstance(exc, subprocess.TimeoutExpired) or any(word in message for word in ("no such host", "connection refused", "network is unreachable", "i/o timeout")):
        return "Registry non raggiungibile o tempo scaduto; verifica rete e indirizzo."
    return "Confronto non verificabile: verifica registry, piattaforma e disponibilità del manifest precedente."


def compare_registry(item):
    ref = item["reference"]
    if not REFERENCE.fullmatch(ref) or ref.startswith("sha256:"):
        return {"state": "unknown", "detail": "Riferimento registry non disponibile.", "version": 2}
    repo = normalized_repo(ref)
    local_digests = [d.split("@", 1)[1] for d in item["repo_digests"] if "@" in d and normalized_repo(d) == repo and DIGEST.fullmatch(d.split("@", 1)[1])]
    # Containerd may keep an untagged image alive without RepoDigests. Only
    # use its descriptor when the daemon confirms the matching pull origin.
    descriptor = item.get("descriptor", "")
    if not local_digests and DIGEST.fullmatch(descriptor) and any(normalized_repo(r) == repo for r in item.get("pull_repositories", [])):
        local_digests = [descriptor]
    if not local_digests:
        return {"state": "unknown", "detail": "Docker non conserva un riferimento al registry e un digest confrontabili per questa immagine.", "version": 2}
    try:
        raw, manifest = inspect_remote(remote_ref(ref))
        top, selected, config = platform_manifest(repo, raw, manifest, item)
        if top in local_digests or item["image_id"] in (top, selected, config):
            changed = False
        elif item.get("descriptor") and item["descriptor"] in local_digests:
            # Docker's descriptor identifies a manifest/index, not the config.
            old_raw, old_manifest = inspect_remote(repo + "@" + item["descriptor"])
            if "sha256:" + hashlib.sha256(old_raw).hexdigest() != item["descriptor"]:
                raise ValueError("digest precedente non corrispondente")
            _, _, old_config = platform_manifest(repo, old_raw, old_manifest, item)
            changed = config != old_config
        elif not item.get("descriptor"):
            # Legacy Docker reports the configuration digest as image ID.
            changed = config != item["image_id"]
        else:
            raise ValueError("identità locale non confrontabile")
        return {"state": "changed" if changed else "ok", "detail": "Il tag punta a un'immagine diversa per questa piattaforma." if changed else "Il tag corrisponde all'immagine in esecuzione per questa piattaforma.", "remote_manifest": top, "platform_manifest": selected, "remote_config": config, "version": 2}
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        return {"state": "unknown", "detail": registry_failure(exc), "version": 2}


def compose_sources(item):
    """Use Compose to resolve build paths, only within the explicitly mounted root."""
    root = Path(os.environ.get("IMAGERIA_STACKS_ROOT", "/nonexistent")).resolve()
    try:
        if not os.access(root, os.X_OK):
            raise ValueError("Imageria non può attraversare IMAGERIA_STACKS_ROOT; verifica i permessi della directory e delle sue directory superiori.")
        raw_directory = item.get("compose_dir", "")
        raw_files = [p for p in item.get("compose_files", "").split(",") if p]
        if not raw_directory or not raw_files:
            raise ValueError("Docker non ha registrato il percorso della directory o dei file Compose.")
        directory = Path(raw_directory).resolve()
        files = [Path(p).resolve() for p in raw_files]
        if not directory.is_relative_to(root):
            raise ValueError("La directory Compose registrata da Docker è fuori da IMAGERIA_STACKS_ROOT.")
        if not directory.is_dir() or not os.access(directory, os.X_OK):
            raise ValueError("La directory Compose non esiste nel container o Imageria non può attraversarla.")
        if any(not p.is_relative_to(root) for p in files):
            raise ValueError("Uno dei file Compose registrati da Docker è fuori da IMAGERIA_STACKS_ROOT.")
        if any(not p.is_file() for p in files):
            raise ValueError("Uno dei file Compose registrati da Docker non è presente nel mount.")
        if any(not os.access(p, os.R_OK) for p in files):
            raise ValueError("Imageria non può leggere uno dei file Compose; verifica i permessi del file e delle directory superiori.")
        cmd = ["docker", "compose", "--project-directory", str(directory)]
        for path in files:
            cmd += ["-f", str(path)]
        cmd += ["config", "--format", "json", "--no-interpolate"]
        result = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
        service = json.loads(result.stdout).get("services", {}).get(item["service"])
        if not isinstance(service, dict):
            raise ValueError("Il servizio non è presente nella configurazione Compose risolta.")
        build = service.get("build")
        if not build:
            return {"kind": "remote"}
        if not isinstance(build, dict):
            raise ValueError("build non riconosciuta")
        context = Path(build.get("context", ""))
        if not context.is_absolute():
            context = directory / context
        context = context.resolve()
        if not context.is_relative_to(root):
            raise ValueError("Il contesto di build è fuori da IMAGERIA_STACKS_ROOT.")
        if not context.is_dir() or not os.access(context, os.X_OK):
            raise ValueError("Il contesto di build non è presente nel mount o Imageria non può attraversarlo.")
        dockerfile = Path(build.get("dockerfile", "Dockerfile"))
        if not dockerfile.is_absolute():
            dockerfile = context / dockerfile
        dockerfile = dockerfile.resolve()
        if build.get("dockerfile_inline"):
            raise ValueError("Il Dockerfile è definito inline nel Compose; Renovate non può leggerlo come file.")
        if not dockerfile.is_relative_to(root):
            raise ValueError("Il Dockerfile è fuori da IMAGERIA_STACKS_ROOT.")
        if not dockerfile.is_file():
            raise ValueError("Il Dockerfile indicato dal Compose non è presente nel mount.")
        if not os.access(dockerfile, os.R_OK):
            raise ValueError("Imageria non può leggere il Dockerfile; verifica i permessi del file e delle directory superiori.")
        if dockerfile.stat().st_size > 1048576:
            raise ValueError("Il Dockerfile supera il limite di 1 MiB previsto per l'analisi.")
        return {"kind": "local", "dockerfile": str(dockerfile)}
    except subprocess.CalledProcessError:
        return {"kind": "unknown", "detail": "Docker Compose non riesce a risolvere la configurazione; controlla sintassi, file inclusi e variabili richieste."}
    except subprocess.TimeoutExpired:
        return {"kind": "unknown", "detail": "La risoluzione della configurazione Compose ha superato il tempo limite."}
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        detail = str(exc) if isinstance(exc, ValueError) else "Percorso Compose o Dockerfile non leggibile nel container."
        return {"kind": "unknown", "detail": detail}


def renovate_local(source, renovate):
    if source.get("kind") != "local":
        return {"state": "not_applicable" if source.get("kind") == "remote" else "unknown"}
    try:
        path = Path(source["dockerfile"])
        content = path.read_bytes()
        proposals, warnings = renovate(content, path.name)
        if path.read_bytes() != content:
            raise ValueError("Dockerfile cambiato durante il controllo")
        return {"state": "partial" if warnings else "updates" if proposals else "ok", "updates": proposals, "warnings": warnings}
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        return {"state": "unknown", "detail": "Renovate non ha completato il controllo del Dockerfile."}


def scan_local(item, scan_image):
    try:
        findings, family, release, eosl = scan_image(item["image_id"], "docker")
        counts = {level: sum(f.get("severity") == level for f in findings) for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
        return {"state": "complete", "counts": counts, "findings": findings[:100], "family": family, "release": release, "eosl": eosl}
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError):
        return {"state": "error", "detail": "Scansione Trivy non riuscita; risultato sconosciuto."}


def verify_tag_candidate(reference, item, scan_image):
    """Scan one candidate by immutable registry digest and requested platform."""
    import compose_renovate
    if not compose_renovate.valid_image(reference):
        return {"state": "unknown", "reference": "", "detail": "Riferimento candidato non valido."}
    platform = '/'.join(filter(None, (item.get("os"), item.get("arch"), item.get("variant"))))
    if not item.get("os") or not item.get("arch"):
        return {"state": "unknown", "reference": reference, "detail": "Piattaforma del container non disponibile."}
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
        return {"state": "unknown", "reference": reference, "detail": "Non è stato possibile verificare l'immagine candidata per questa piattaforma."}


def perform(db, scan_image, stack=None, renovate=None):
    """Refresh only the requested stack; preserve all other observations."""
    try:
        all_items = inventory()
        items = [item for item in all_items if stack is None or item["project"] == stack]
        if stack is not None and not items:
            raise ValueError("Stack non più in esecuzione; ripeti il rilevamento generale.")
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
                if previous and previous.get("image_id") == item["image_id"] and previous.get("reference") == item["reference"]:
                    snapshot = {key: previous.get(key) for key in ("registry", "scan", "compose_tag", "checked")}
                    item["previous"] = previous.get("previous") or snapshot
                item.update(registry={"state": "running"}, scan={"state": "running"}, source={"kind": "checking"}, renovate={"state": "running"}, compose_tag={"state": "running"})
                con.execute("INSERT INTO node_containers VALUES (?, ?)", (item["id"], json.dumps(item)))
            con.execute("INSERT OR REPLACE INTO node_run VALUES (1, ?, ?, ?)", ("running", "Inventario acquisito; controlli in corso." if not stack else "Controllo dello stack " + stack + " in corso.", time.time()))
        import base_inspection
        import compose_renovate
        cache, scans, sources, renovations, origins, groups, tag_checks = {}, {}, {}, {}, {}, {}, {}
        runtime_tag_checks, candidate_checks = {}, {}
        for item in items:
            source_key = (item.get("compose_dir"), item.get("compose_files"), item["service"])
            if source_key not in sources:
                sources[source_key] = compose_sources(item)
            origins[item["id"]] = base_inspection.docker_origin(item)
            origin = origins[item["id"]]
            if origin == "remote" or (origin == "unknown" and sources[source_key].get("kind") == "remote"):
                group_key = (item["project"], item.get("compose_dir"), item.get("compose_files"))
                groups.setdefault(group_key, []).append(item)
        for group_key, group_items in groups.items():
            log.info("%s: controllo Renovate dei tag Compose per %d servizi", group_key[0], len(group_items))
            # The worker receives only image references, never the source files.
            tag_checks[group_key] = compose_renovate.check_stack(group_items)
            outcomes = tag_checks[group_key].values()
            log.info("%s: controllo Renovate Compose completato: %d proposte, %d controlli incompleti", group_key[0], sum(len(x.get("updates") or []) for x in outcomes), sum(x.get("state") in ("unknown", "partial") for x in outcomes))
        for item in items:
            source_key = (item.get("compose_dir"), item.get("compose_files"), item["service"])
            source = dict(sources[source_key])
            origin = origins[item["id"]]
            if origin == "local" and source.get("kind") != "local":
                source = {"kind": "local", "detail": source.get("detail") or "Docker identifica una build locale; Dockerfile Compose non disponibile."}
            elif origin == "remote" and source.get("kind") != "remote":
                source = {"kind": "remote", "detail": "Docker identifica l'immagine in esecuzione come scaricata dal registry."}
            item["source"] = source
            item["actual_origin"] = origin
            group_key = (item["project"], item.get("compose_dir"), item.get("compose_files"))
            item["compose_tag"] = (tag_checks.get(group_key, {}).get(item["id"]) or
                                   {"state": "not_applicable" if origin == "local" else "unknown", "detail": "File Compose non disponibili o origine immagine non verificata."})
            if source.get("kind") == "local":
                item["registry"] = {"state": "not_applicable", "detail": "Immagine costruita localmente; nessun registry di destinazione richiesto.", "version": 2}
                path = source.get("dockerfile")
                if path:
                    if path not in renovations:
                        renovations[path] = renovate_local(source, renovate) if renovate else {"state": "unknown", "detail": "Renovate non disponibile."}
                    item["renovate"] = renovations[path]
                else:
                    item["renovate"] = {"state": "unknown", "detail": source.get("detail") or "Dockerfile non accessibile: Renovate non può verificarlo."}
                if origin == "local":
                    item["base_digest"] = base_inspection.inspect_local_base(item)
                else:
                    item["base_digest"] = {"state": "unknown", "detail": "Compose configura una build, ma Docker non conferma l'origine dell'immagine in esecuzione."}
            else:
                if origin == "remote" and (not item.get("repo_digests") or not item.get("descriptor")):
                    pull_identity = base_inspection.docker_pull_identity(item)
                    item["pull_repositories"] = pull_identity.get("repositories", [])
                    if not item.get("descriptor"):
                        item["descriptor"] = pull_identity.get("descriptor", "")
                key = (item["reference"], item["image_id"], item["os"], item["arch"], item["variant"])
                if key not in cache:
                    cache[key] = compare_registry(item)
                item["registry"] = cache[key]
                item["renovate"] = {"state": "not_applicable" if source.get("kind") == "remote" else "unknown"}
            if item["image_id"] not in scans:
                scans[item["image_id"]] = scan_local(item, scan_image)
            item["scan"] = scans[item["image_id"]]
            # When the OS is EOL, find an alternative even if the Compose file
            # is unavailable; this is advice about the observed reference only.
            if origin == "remote" and item["scan"].get("state") == "complete" and item["scan"].get("eosl") is True:
                tag = item["compose_tag"]
                if tag.get("state") == "unknown":
                    if item["reference"] not in runtime_tag_checks:
                        log.info("%s/%s: ricerca di tag alternativi per sistema fuori supporto", item["project"], item["service"])
                        runtime_tag_checks[item["reference"]] = compose_renovate.check_running_image(item["reference"])
                    tag = item["compose_tag"] = runtime_tag_checks[item["reference"]]
                updates = tag.get("updates") or []
                if updates:
                    candidate = updates[0].get("new", "")
                    candidate_key = (candidate, item.get("os"), item.get("arch"), item.get("variant"))
                    if candidate_key not in candidate_checks:
                        log.info("%s/%s: verifica Trivy della prima candidata Renovate", item["project"], item["service"])
                        candidate_checks[candidate_key] = verify_tag_candidate(candidate, item, scan_image)
                    item["candidate_check"] = candidate_checks[candidate_key]
            item["checked"] = time.time()
            tag_state = item["compose_tag"].get("state")
            if item["registry"].get("state") in ("ok", "changed", "not_applicable") and item["scan"].get("state") == "complete" and tag_state in ("complete", "updates", "not_applicable"):
                item.pop("previous", None)
            with db() as con:
                con.execute("UPDATE node_containers SET data=? WHERE id=?", (json.dumps(item), item["id"]))
        with db() as con:
            detail = ("Controllo di tutti gli stack terminato" if stack is None else "Controllo dello stack " + stack + " terminato") + "; inventario riferito al momento del rilevamento."
            con.execute("INSERT OR REPLACE INTO node_run VALUES (1, ?, ?, ?)", ("complete", detail, time.time()))
    except Exception:
        with db() as con:
            con.execute("INSERT OR REPLACE INTO node_run VALUES (1, ?, ?, ?)", ("error", "Inventario interrotto: verifica accesso Docker e log; gli ultimi risultati restano visibili.", time.time()))
        raise
