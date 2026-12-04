"""Candidate snapshots and repair trials, independent of HTTP."""
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time


def save_build(name, state, image, commit, details, db):
    with db() as con:
        con.execute("INSERT OR REPLACE INTO builds VALUES (?, ?, ?, ?, ?, ?)", (name, state, image, commit, details, time.time()))


def remember_success(name, db):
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



def verify_proposal(project, image, dockerfile_text, filename, findings, *, db, propose_os_upgrade, scan_image, compare_findings, data, log):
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
        build_dir = data / "builds"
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


def reference_scan(project, db):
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


