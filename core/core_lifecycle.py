"""Product release lifecycle lookups via endoflife.date, independent of Trivy."""
from datetime import date, datetime, timezone
import json
import re
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


API = "https://endoflife.date/api/v1"
TIMEOUT = 8
CACHE_SECONDS = 24 * 60 * 60
_lock = threading.Lock()
_cycles = {}
_failures = {}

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


def _request(path):
    request = Request(API + path, headers={"Accept": "application/json", "User-Agent": "Imageria lifecycle checker"})
    with urlopen(request, timeout=TIMEOUT) as response:
        if response.status != 200:
            raise ValueError("Lifecycle service returned an unexpected response.")
        payload = json.loads(response.read(4 * 1024 * 1024 + 1))
    if not isinstance(payload, dict) or not isinstance(payload.get("result"), dict):
        raise ValueError("Lifecycle service returned an invalid response.")
    return payload["result"]


def _reference_parts(reference):
    if not isinstance(reference, str) or "@" in reference:
        return None, None
    last = reference.rsplit("/", 1)[-1]
    if ":" in last:
        tag = last.rsplit(":", 1)[1]
        repository = reference[:-(len(tag) + 1)]
    else:
        repository, tag = reference, "latest"
    repository = repository.lower()
    if repository.startswith("docker.io/"):
        repository = repository[10:]
    if repository.startswith("index.docker.io/"):
        repository = repository[len("index.docker.io/"):]
    if repository.startswith("library/"):
        repository = repository[8:]
    return repository, tag


def _product_for(repository):
    if repository in IMAGE_PRODUCTS:
        return IMAGE_PRODUCTS[repository]
    # For single-component official image names, the exact product slug is a
    # valid fallback: the lifecycle API must contain that product and cycle.
    # Namespaced repositories require an explicit alias above.
    if "/" not in repository and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", repository):
        return repository
    return None


def _load_cycles(product, now):
    with _lock:
        cached = _cycles.get(product)
        if cached and cached[0] > now:
            return cached[1]
        failed = _failures.get(product)
        if failed and failed > now:
            raise ValueError("Lifecycle product data is temporarily unavailable.")
    try:
        result = _request("/products/" + quote(product, safe=""))
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, json.JSONDecodeError):
        with _lock:
            _failures[product] = now + 60
        raise
    releases = result.get("releases")
    if not isinstance(releases, list):
        raise ValueError("Lifecycle release data is unavailable.")
    with _lock:
        _failures.pop(product, None)
        _cycles[product] = (now + CACHE_SECONDS, result)
    return result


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


def check_reference(reference, *, today=None):
    """Return supported/unsupported only for a known image-to-product cycle."""
    checked_date = today or datetime.now(timezone.utc).date()
    repository, tag = _reference_parts(reference)
    product = _product_for(repository)
    if not product or not tag or tag == "latest":
        return {"state": "unknown", "reference": reference, "detail": "No reliable product and release-cycle mapping is available."}
    try:
        product_data = _load_cycles(product, time.time())
        releases = product_data["releases"]
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, json.JSONDecodeError):
        return {"state": "unknown", "reference": reference, "product": product,
                "detail": "Lifecycle data could not be retrieved; support is unverified."}
    cycle = _cycle_for(tag, releases)
    if not cycle:
        return {"state": "unknown", "reference": reference, "product": product,
                "detail": "The image tag does not match a known product release cycle."}
    eol_date = cycle.get("eolFrom")
    if not isinstance(eol_date, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", eol_date):
        return {"state": "unknown", "reference": reference, "product": product,
                "cycle": cycle.get("name"), "detail": "No end-of-support date is published for this release cycle."}
    try:
        parsed_eol = date.fromisoformat(eol_date)
    except ValueError:
        return {"state": "unknown", "reference": reference, "product": product,
                "cycle": cycle.get("name"), "detail": "The published end-of-support date is invalid."}
    state = "unsupported" if parsed_eol < checked_date else "supported"
    labels = product_data.get("labels") if isinstance(product_data.get("labels"), dict) else {}
    return {"state": state, "reference": reference, "product": product,
            "cycle": cycle.get("name"), "eol_date": eol_date,
            "support_type": labels.get("eol") or "Support",
            "source": "https://endoflife.date/" + quote(product, safe=""),
            "detail": "Release cycle is out of security support." if state == "unsupported" else "Release cycle remains in support."}


def check_image(reference, *, from_references=None, origin="remote", incomplete=False):
    """Check a published image tag or all external FROM sources of a local build."""
    if origin != "local":
        return check_reference(reference)
    refs = list(dict.fromkeys(ref for ref in (from_references or []) if isinstance(ref, str)))
    if not refs:
        return {"state": "unknown", "reference": reference,
                "detail": "No external Dockerfile image sources are available for lifecycle verification."}
    checks = [check_reference(ref) for ref in refs]
    states = {item.get("state") for item in checks}
    if "unsupported" in states:
        state = "unsupported"
    elif states == {"supported"} and not incomplete:
        state = "supported"
    else:
        state = "unknown"
    return {"state": state, "reference": reference, "checks": checks,
            "detail": ("At least one external build image source is out of security support." if state == "unsupported"
                       else "All external build image sources remain in support." if state == "supported"
                       else "One or more external build image sources could not be matched to lifecycle data.")}
