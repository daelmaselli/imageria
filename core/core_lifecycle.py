"""Product release lifecycle lookups via endoflife.date, independent of Trivy."""
from datetime import date, datetime, timezone
from concurrent.futures import ThreadPoolExecutor
import csv
import io
import json
import os
import re
import threading
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


API = "https://endoflife.date/api/v1"
TIMEOUT = 8
CACHE_SECONDS = 24 * 60 * 60
UPCOMING_CACHE_SECONDS = 36 * 60 * 60
UPCOMING_MAX_STALE_SECONDS = 7 * 24 * 60 * 60
FLOATING_TAGS = {"latest", "stable", "rolling", "edge", "nightly", "main", "master", "develop", "testing", "canary"}
_lock = threading.Lock()
_cycles = {}
_failures = {}

PROVIDERS = {
    "endoflife.date": "https://endoflife.date/",
    "end-of-life.org": "https://end-of-life.org/",
    "Upcoming EoL": "https://www.upcomingeol.com/more-data",
}
UPCOMING_CSV = "https://docs.google.com/spreadsheets/d/1sufF_TnsBvdVRQq8j77SsFr_0q_6yDtCkMAJWcM2kQ4/export?format=csv"

# Explicit aliases cover common namespaced/renamed images. Single-component
# official image names may also use an exact endoflife.date product slug.
# Unknown products or release cycles remain unknown.
IMAGE_PRODUCTS = {
    "alpine": "alpine",
    "debian": "debian",
    "ubuntu": "ubuntu",
    "php": "php",
    "httpd": "apache-http-server",
    "apache/httpd": "apache-http-server",
    "python": "python",
    "node": "nodejs",
    "postgres": "postgresql",
    "mysql": "mysql",
    "redis": "redis",
    "nginx": "nginx",
    "homeassistant/home-assistant": "home-assistant",
}


def _request_url(url):
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "Imageria lifecycle checker (https://github.com/daelmaselli/imageria)"})
    with urlopen(request, timeout=TIMEOUT) as response:
        if response.status != 200:
            raise ValueError("Lifecycle service returned an unexpected response.")
        payload = json.loads(response.read(4 * 1024 * 1024 + 1))
    if not isinstance(payload, dict):
        raise ValueError("Lifecycle service returned an invalid response.")
    return payload


def _request(path):
    payload = _request_url(API + path)
    if not isinstance(payload.get("result"), dict):
        raise ValueError("Lifecycle service returned an invalid response.")
    return payload["result"]


def _reference_parts(reference):
    if not isinstance(reference, str) or not reference.strip():
        return None, None
    name = reference.split("@", 1)[0]
    digest_only = "@" in reference and ":" not in name.rsplit("/", 1)[-1]
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        tag = last.rsplit(":", 1)[1]
        repository = name[:-(len(tag) + 1)]
    else:
        repository, tag = name, None if digest_only else "latest"
    repository = repository.lower()
    if repository.startswith("docker.io/"):
        repository = repository[10:]
    if repository.startswith("index.docker.io/"):
        repository = repository[len("index.docker.io/"):]
    if repository.startswith("library/"):
        repository = repository[8:]
    return repository, tag


def _product_for(repository):
    if not isinstance(repository, str) or not repository:
        return None
    if repository in IMAGE_PRODUCTS:
        return IMAGE_PRODUCTS[repository]
    # For single-component official image names, the exact product slug is a
    # valid fallback: the lifecycle API must contain that product and cycle.
    # Namespaced repositories require an explicit alias above.
    if "/" not in repository and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", repository):
        return repository
    return None


def _load_cycles(provider, product, now):
    cache_key = (provider, product)
    with _lock:
        cached = _cycles.get(cache_key)
        if cached and cached[0] > now:
            return cached[1]
        failed = _failures.get(cache_key)
        if failed and failed > now:
            raise ValueError("Lifecycle product data is temporarily unavailable.")
    try:
        if provider == "endoflife.date":
            result = _request("/products/" + quote(product, safe=""))
        elif provider == "end-of-life.org":
            payload = _request_url("https://end-of-life.org/api/v1/products/" + quote(product, safe="") + ".json")
            result = payload.get("result") if isinstance(payload.get("result"), dict) else payload
        else:
            raise ValueError("Unsupported lifecycle provider.")
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, json.JSONDecodeError):
        with _lock:
            _failures[cache_key] = now + 60
        raise
    releases = result.get("releases") or result.get("cycles") or result.get("branches")
    if not isinstance(releases, list):
        raise ValueError("Lifecycle release data is unavailable.")
    with _lock:
        _failures.pop(cache_key, None)
        _cycles[cache_key] = (now + CACHE_SECONDS, result)
    return result


def _upcoming_cache_path():
    return Path(os.environ.get("IMAGERIA_DATA", "/data")) / "cache" / "upcomingeol.csv"


def _parse_upcoming_csv(content):
    text = content.decode("utf-8-sig") if isinstance(content, bytes) else content
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("Upcoming EoL CSV has no header row.")
    rows = [{re.sub(r"[^a-z0-9]", "", str(key or "").lower()): (value or "").strip()
             for key, value in row.items() if key is not None}
            for row in reader]
    if not rows:
        raise ValueError("Upcoming EoL CSV contains no data rows.")
    if not any(set(row) & {"software", "product", "productname", "application", "name", "title"} for row in rows):
        raise ValueError("Upcoming EoL CSV has no recognized product column.")
    return rows


def _load_upcoming_rows():
    path = _upcoming_cache_path()
    now = time.time()
    cached_rows, cached_age = None, None
    try:
        cached_age = max(0, now - path.stat().st_mtime)
        if cached_age <= UPCOMING_CACHE_SECONDS:
            return _parse_upcoming_csv(path.read_bytes()), False
        if cached_age <= UPCOMING_MAX_STALE_SECONDS:
            cached_rows = _parse_upcoming_csv(path.read_bytes())
    except FileNotFoundError:
        pass
    except (OSError, UnicodeDecodeError, csv.Error, ValueError):
        cached_rows = None
        cached_age = None
    try:
        request = Request(UPCOMING_CSV, headers={"Accept": "text/csv", "User-Agent": "Imageria lifecycle checker (https://github.com/daelmaselli/imageria)"})
        with urlopen(request, timeout=TIMEOUT) as response:
            if response.status != 200:
                raise ValueError("Upcoming EoL CSV returned an unexpected response.")
            content = response.read(8 * 1024 * 1024 + 1)
        if len(content) > 8 * 1024 * 1024:
            raise ValueError("Upcoming EoL CSV is larger than the allowed cache size.")
        rows = _parse_upcoming_csv(content)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".csv.tmp")
        temporary.write_bytes(content)
        os.replace(temporary, path)
        return rows, False
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, UnicodeDecodeError, csv.Error) as exc:
        if cached_rows is not None:
            return cached_rows, f"The CSV refresh failed; using the last cached copy ({int(cached_age // 3600)} hours old): {exc}"
        raise ValueError("Upcoming EoL CSV is unavailable and no recent cached copy can be used.") from exc


def _cycle_for(tag, releases):
    normalized = tag.removeprefix("v")
    debian_codenames = {"bookworm": "12", "bullseye": "11", "buster": "10", "trixie": "13", "stretch": "9", "jessie": "8"}
    for codename, version in debian_codenames.items():
        if normalized.lower() == codename or normalized.lower().startswith(codename + "-"):
            normalized = version
            break
    for release in releases:
        cycle = release.get("name")
        if isinstance(cycle, str) and normalized == cycle:
            return release
    # Tags often append a packaging variant, e.g. 8.4-fpm or 3.14-slim.
    # Match only at an explicit separator, never a numeric prefix (8.1 != 8.10).
    candidates = []
    for release in releases:
        cycle = release.get("name")
        if isinstance(cycle, str) and normalized.startswith(cycle) and len(normalized) > len(cycle) and normalized[len(cycle)] in "-_.":
            candidates.append(release)
    return max(candidates, key=lambda item: len(item.get("name", "")), default=None)


def _newer_maintained_cycle(current, releases, today):
    current_date = current.get("releaseDate")
    if not isinstance(current_date, str):
        return None
    try:
        current_date = date.fromisoformat(current_date)
    except ValueError:
        return None
    candidates = []
    for release in releases:
        if release.get("name") == current.get("name") or release.get("isEol") is not False or release.get("isMaintained") is not True:
            continue
        release_date = release.get("releaseDate")
        try:
            release_date = date.fromisoformat(release_date) if isinstance(release_date, str) else None
        except ValueError:
            continue
        if not release_date or release_date <= current_date:
            continue
        eol_date = release.get("eolFrom")
        if isinstance(eol_date, str):
            try:
                if date.fromisoformat(eol_date) < today:
                    continue
            except ValueError:
                continue
        latest = release.get("latest") if isinstance(release.get("latest"), dict) else {}
        candidates.append((release_date, {"name": release.get("name"), "latest": latest.get("name")}))
    return max(candidates, key=lambda item: item[0], default=(None, None))[1]


def _as_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        if value.strip().lower() in ("true", "yes", "1", "eol", "ended"):
            return True
        if value.strip().lower() in ("false", "no", "0", "supported", "active"):
            return False
    return None


def _normalize_release(release):
    if not isinstance(release, dict):
        return {}
    normalized = dict(release)
    aliases = {
        "name": ("name", "cycle", "version", "release"),
        "releaseDate": ("releaseDate", "release_date", "released"),
        "eolFrom": ("eolFrom", "eol_from", "eol", "eol_date", "end_of_life"),
        "eoasFrom": ("eoasFrom", "eoas_from", "eos", "eos_date", "end_of_support"),
        "eoesFrom": ("eoesFrom", "eoes_from", "extended_support_end", "end_of_extended_support"),
        "isEol": ("isEol", "is_eol"),
        "isMaintained": ("isMaintained", "is_maintained", "maintained"),
    }
    for target, keys in aliases.items():
        for key in keys:
            if key in release:
                normalized[target] = release[key]
                break
    normalized["isEol"] = _as_bool(normalized.get("isEol"))
    normalized["isMaintained"] = _as_bool(normalized.get("isMaintained"))
    return normalized


def _date_status(value, today):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}(-\d{2})?", value):
        return None
    try:
        parsed = date.fromisoformat(value if len(value) == 10 else value + "-01")
    except ValueError:
        return None
    if len(value) == 7:
        return "unsupported" if (parsed.year, parsed.month) < (today.year, today.month) else "supported"
    return "unsupported" if parsed < today else "supported"


def _lifecycle_result(provider, product, product_data, cycle, reference, today):
    cycle = _normalize_release(cycle)
    labels = product_data.get("labels") if isinstance(product_data.get("labels"), dict) else {}
    eol_date = cycle.get("eolFrom")
    eol_label = str(labels.get("eol") or "").lower()
    if provider == "end-of-life.org":
        # eolFrom ends active support; standard or extended support can remain.
        # Only the latter phase dates establish end of support (EOS).
        support_end = cycle.get("eoesFrom") or cycle.get("eoasFrom")
    else:
        support_end = cycle.get("eoesFrom")
        # endoflife.date labels the meaning of its EOL date per product. Some
        # products explicitly use EOL for security support (e.g. Apache).
        if not support_end and "support" in eol_label:
            support_end = eol_date
    support_state = _date_status(support_end, today) if support_end else None
    if support_state:
        state = support_state
        detail = "End of support has passed." if state == "unsupported" else "End of support is in the future."
    elif provider == "end-of-life.org" and cycle.get("eolFrom"):
        active_support_state = _date_status(cycle.get("eolFrom"), today)
        if active_support_state == "supported":
            state = "supported"
            detail = "Active support has not ended; no standard or extended support end date is published."
        else:
            state = "unknown"
            detail = "Active support has ended, but no standard or extended support end date is published."
    elif cycle.get("isMaintained") is False:
        state = "unsupported"
        detail = "The release is no longer maintained."
    elif cycle.get("isMaintained") is True:
        state = "supported"
        detail = "The release is maintained; no end-of-support date is published."
    elif cycle.get("isEol") is True:
        # EOL alone is an informational lifecycle milestone. It does not
        # prove that security/extended support has ended.
        state = "supported"
        detail = "The release is marked EOL, but no end-of-support signal is published."
    else:
        state = "unknown"
        detail = "No explicit end-of-support or maintenance status is published."
    result = {
        "provider": provider, "state": state, "reference": reference,
        "product": product, "cycle": cycle.get("name"), "eol_date": eol_date,
        "support_end": support_end, "is_eol": cycle.get("isEol"),
        "is_maintained": cycle.get("isMaintained"),
        "support_type": ("Extended support" if cycle.get("eoesFrom") else
                         "Standard support" if cycle.get("eoasFrom") else
                         labels.get("eol") or ("End of support" if support_end else "Support")),
        "source": PROVIDERS[provider] + quote(product, safe="-"), "detail": detail,
    }
    candidate = _newer_maintained_cycle(cycle, product_data.get("releases", []), today)
    if candidate and (cycle.get("isEol") is True or state == "unsupported"):
        result["suggested_cycle"] = candidate
    return result


def _upcoming_product_names(product):
    names = {product.replace("-", " ").replace("_", " ").lower()}
    names.update(repository.replace("/", " ").replace("-", " ").replace("_", " ").lower()
                 for repository, mapped in IMAGE_PRODUCTS.items() if mapped == product)
    return names


def _check_upcoming(reference, product, repository, tag, today):
    try:
        rows, cache_notice = _load_upcoming_rows()
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        return {"provider": "Upcoming EoL", "state": "unavailable", "detail": str(exc), "source": PROVIDERS["Upcoming EoL"]}
    names = _upcoming_product_names(product)
    if repository:
        names.add(repository.replace("/", " ").replace("-", " ").replace("_", " ").lower())
    name_fields = ("software", "product", "productname", "application", "name", "title")
    version_fields = ("version", "release", "cycle", "branch", "softwareversion")
    date_fields = ("eos", "eosdate", "endofsupport", "endofsupportdate", "securitysupportend",
                   "securitysupportenddate", "eol", "eoldate", "endoflife", "endoflifedate")
    for row in rows:
        text = " ".join(str(row.get(key) or "").lower() for key in name_fields)
        if not any(name and re.search(r"(?<![a-z0-9])" + re.escape(name) + r"(?![a-z0-9])", text) for name in names):
            continue
        version = next((str(row.get(key)).strip() for key in version_fields if row.get(key)), "")
        if not version or _cycle_for(tag, [{"name": version}]) is None:
            continue
        end_date = next((str(row.get(key)).strip() for key in date_fields if row.get(key)), None)
        state = _date_status(end_date, today) if end_date else None
        if state:
            return {"provider": "Upcoming EoL", "state": state, "reference": reference,
                    "product": product, "cycle": version, "support_end": end_date,
                    "source": PROVIDERS["Upcoming EoL"],
                    "detail": "Upcoming EoL reports whether free security updates have ended." + (" " + cache_notice if cache_notice else "")}
    return {"provider": "Upcoming EoL", "state": "unmatched", "source": PROVIDERS["Upcoming EoL"],
            "detail": ("No exact product and release match was found in the published Upcoming EoL data." + (" " + cache_notice if cache_notice else ""))}


def _check_provider(provider, product, reference, tag, today):
    if provider == "Upcoming EoL":
        repository, _ = _reference_parts(reference)
        return _check_upcoming(reference, product, repository, tag, today)
    try:
        product_data = _load_cycles(provider, product, time.time())
        releases = [_normalize_release(item) for item in product_data["releases"]]
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        return {"provider": provider, "state": "unavailable", "source": PROVIDERS[provider], "detail": str(exc)}
    cycle = _cycle_for(tag, releases)
    if not cycle:
        return {"provider": provider, "state": "unmatched", "source": PROVIDERS[provider],
                "detail": "The product was found, but the image tag did not match a release cycle."}
    return _lifecycle_result(provider, product, product_data, cycle, reference, today)


def _valid_image_version(value):
    return isinstance(value, str) and len(value) <= 128 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", value) is not None


def check_reference(reference, *, today=None, image_version=None):
    """Aggregate public lifecycle sources; a single exact match is sufficient."""
    checked_date = today or datetime.now(timezone.utc).date()
    repository, tag = _reference_parts(reference)
    product = _product_for(repository)
    if not product:
        return {"state": "unknown", "reference": reference, "detail": "No reliable product and release-cycle mapping is available."}
    original_tag = tag
    metadata_version = image_version if _valid_image_version(image_version) else None
    version_source = None
    if not tag or tag.lower() in FLOATING_TAGS:
        if metadata_version:
            tag = metadata_version
            version_source = "org.opencontainers.image.version"
        else:
            mutable = "This mutable tag" if tag else "This digest-pinned reference"
            return {"state": "unknown", "reference": reference, "product": product, "tag": tag,
                    "detail": f"{mutable} does not identify a release cycle. The registry digest check can still detect image updates; lifecycle support needs an exact version from the image's org.opencontainers.image.version label."}
    def lookup(version):
        with ThreadPoolExecutor(max_workers=len(PROVIDERS)) as workers:
            return list(workers.map(lambda provider: _check_provider(provider, product, reference, version, checked_date), PROVIDERS))

    results = lookup(tag)
    matches = [item for item in results if item.get("state") in ("supported", "unsupported")]
    # Packaging suffixes such as "8-alpine" can obscure the software
    # release. If catalogs do not recognize the tag, retry with the publisher's
    # version label from the exact platform image. Exact tag matches win.
    if not matches and version_source is None and metadata_version and metadata_version != tag:
        results = lookup(metadata_version)
        matches = [item for item in results if item.get("state") in ("supported", "unsupported")]
        if matches:
            tag = metadata_version
            version_source = "org.opencontainers.image.version"
    if not matches:
        return {"state": "unknown", "reference": reference, "product": product,
                "tag": original_tag, "resolved_version": tag,
                "version_source": version_source,
                "sources": results, "discrepancy": False,
                "detail": "No lifecycle source found an exact product and release match."}
    # Only exact matches with an actual, conflicting support conclusion count
    # as a disagreement. An unmatched/unavailable source has no opinion, and
    # different milestone dates do not conflict when both sources agree on
    # whether support has ended; the source-by-source details retain those dates.
    states = {item["state"] for item in matches}
    discrepancy = len(states) > 1
    # A reported end of support is actionable even when another catalog says
    # otherwise; retain the conservative status and surface the disagreement.
    state = "unsupported" if "unsupported" in states else "supported"
    primary = next((item for item in matches if item["provider"] == "endoflife.date"), matches[0])
    suggestions = []
    for item in matches:
        suggestion = item.get("suggested_cycle")
        if suggestion and not any(existing.get("name") == suggestion.get("name") for existing in suggestions):
            suggestions.append({"reference": reference, **suggestion})
    detail = ("Lifecycle sources disagree; an end-of-support result is treated conservatively as requiring action."
              if discrepancy else primary.get("detail", "Lifecycle status matched."))
    return {**primary, "state": state, "tag": original_tag, "resolved_version": tag,
            "version_source": version_source, "sources": results, "discrepancy": discrepancy,
            "suggested_cycles": suggestions, "detail": detail}


def check_image(reference, *, from_references=None, origin="remote", image_version=None):
    """Check a published image tag or all external FROM sources of a local build."""
    if origin != "local":
        return check_reference(reference, image_version=image_version)
    entries, seen = [], set()
    for entry in from_references or []:
        image_version = None
        if isinstance(entry, dict):
            ref, source = entry.get("reference"), entry.get("source", "FROM")
            image_version = entry.get("image_version")
        else:
            ref, source = entry, "FROM"
        if not isinstance(ref, str) or not ref.strip():
            continue
        ref = ref.strip()
        key = (ref, source)
        if key not in seen:
            seen.add(key)
            entries.append({"reference": ref, "source": source, "image_version": image_version})
    if not entries:
        return {"state": "unknown", "reference": reference,
                "detail": "No external Dockerfile image sources are available for lifecycle verification."}
    checks = [{"source_type": entry["source"], **check_reference(entry["reference"], image_version=entry["image_version"])} for entry in entries]
    # COPY --from sources are included in build freshness checks, but they do
    # not define the operating-system base of the resulting image. Keep their
    # lifecycle results visible without letting utility/tool images decide
    # whether the runtime base is supported.
    base_checks = [item for item in checks if item.get("source_type") == "FROM"]
    states = {item.get("state") for item in base_checks}
    if "unsupported" in states:
        state = "unsupported"
    elif states == {"supported"}:
        state = "supported"
    else:
        state = "unknown"
    return {"state": state, "reference": reference, "checks": checks,
            "discrepancy": any(item.get("discrepancy") for item in checks),
            "sources": [{"reference": item.get("reference"), "source_type": item.get("source_type"), **source}
                       for item in checks for source in item.get("sources", [])],
            "suggested_cycles": [{"reference": check.get("reference"), **suggestion}
                                 for check in checks for suggestion in check.get("suggested_cycles", [])],
            "detail": ("At least one Dockerfile FROM base is out of security support." if state == "unsupported"
                       else "All matched Dockerfile FROM bases remain in support." if state == "supported"
                       else "One or more Dockerfile FROM bases could not be matched to lifecycle data.")}
