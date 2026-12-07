"""Read models used by the dashboard and API."""
import json



def support_value(value):
    """Decode SQLite or snapshot lifecycle flags without inventing certainty."""
    if type(value) is bool:
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    return None


def node_results(db):
    with db() as con:
        con.execute("BEGIN")
        run = con.execute("SELECT state, detail, updated FROM node_run WHERE id=1").fetchone()
        items = [json.loads(row[0]) for row in con.execute("SELECT data FROM node_containers")]
    return run, items


def project_results(db):
    queries = {
        "source_check": ("SELECT name, fingerprint, previous, checked, error FROM checks", ("fingerprint", "previous", "checked_at", "error")),
        "image_check": ("SELECT name, image, checked, counts, findings, error FROM image_checks", ("image", "checked_at", "counts", "findings", "error")),
        "build": ("SELECT name, state, image, commit_id, details, updated FROM builds", ("state", "image", "source_revision", "details", "updated_at")),
        "renovate": ("SELECT name, state, updates, details, revision, checked FROM renovate_checks", ("state", "updates", "details", "revision", "checked_at")),
        "publication": ("SELECT name, image, image_id, state, details, updated FROM publications", ("image", "image_id", "state", "details", "updated_at")),
        "comparison": ("SELECT name, baseline_image, baseline_findings, candidate_image, candidate_findings, proposal, reason, updated FROM trials", ("baseline_image", "baseline_findings", "candidate_image", "candidate_findings", "proposal", "reason", "updated_at")),
        "repair": ("SELECT name, reference_image, reference_id, distro, packages, command, image, state, findings, details, updated FROM repair_trials", ("reference_image", "reference_id", "distribution", "packages", "command", "image", "state", "findings", "details", "updated_at")),
        "last_success": ("SELECT name, snapshot FROM last_success", ("snapshot",)),
        "candidate": ("SELECT name, image, image_id, source_revision FROM candidate_ids", ("image", "image_id", "source_revision")),
        "candidate_spec": ("SELECT name, image_id, spec_hash FROM candidate_specs", ("image_id", "spec_hash")),
        "scan_metadata": ("SELECT name, image, family, release FROM scan_metadata", ("image", "family", "release")),
        "lifecycle": ("SELECT name, image, eosl FROM scan_lifecycle", ("image", "end_of_support")),
    }
    records = {}
    with db() as con:
        con.execute("BEGIN")
        for kind, (query, fields) in queries.items():
            records[kind] = {}
            for row in con.execute(query):
                result = dict(zip(fields, row[1:]))
                for field in ("counts", "findings", "updates", "baseline_findings", "candidate_findings", "packages", "snapshot"):
                    if field in result and result[field] is not None:
                        try:
                            result[field] = json.loads(result[field])
                        except (TypeError, ValueError):
                            result[field] = None
                if kind == "lifecycle":
                    result["end_of_support"] = support_value(result["end_of_support"])
                records[kind][row[0]] = result
    return records
