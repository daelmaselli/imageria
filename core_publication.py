"""Candidate identity and publication eligibility checks."""
import hashlib
import json
import re


def candidate_for_publish(project, db):
    with db() as con:
        build = con.execute("SELECT state, image, commit_id FROM builds WHERE name=?", (project["name"],)).fetchone()
        candidate = con.execute("SELECT image, image_id, source_revision FROM candidate_ids WHERE name=?", (project["name"],)).fetchone()
        scan = con.execute("SELECT image, counts, findings, error FROM image_checks WHERE name=?", (project["name"],)).fetchone()
        spec = con.execute("SELECT image_id, spec_hash FROM candidate_specs WHERE name=?", (project["name"],)).fetchone()
        life = con.execute("SELECT image, eosl FROM scan_lifecycle WHERE name=?", (project["name"],)).fetchone()
    if not build or build[0] != "ready" or not candidate or not scan or scan[3] or scan[2] is None or build[1] != candidate[0] or build[2] != candidate[2] or scan[0] != candidate[0] or not spec or spec[0] != candidate[1] or spec[1] != build_spec_hash(project):
        raise ValueError("A current candidate with a successful scan is required; rebuild first.")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", candidate[1]):
        raise ValueError("Invalid candidate image ID.")
    return {"image": candidate[0], "image_id": candidate[1], "revision": candidate[2], "counts": json.loads(scan[1]), "eosl": bool(life[1]) if life and life[0] == candidate[0] and life[1] is not None else None}


def already_published(name, destination, image_id, db):
    with db() as con:
        result = con.execute("SELECT 1 FROM publications WHERE name=? AND image=? AND image_id=? AND state='complete'", (name, destination, image_id)).fetchone()
    return result is not None


def build_spec_hash(project):
    spec = {"source": project["source"], "build": project.get("build", {})}
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


