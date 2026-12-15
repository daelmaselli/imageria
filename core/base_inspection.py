"""Read-only evidence for bases used by locally configured Compose builds."""
import http.client
import json
import re
import socket
import subprocess
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

from core import node_inventory as node

MAX_DOCKER_API_VERSION = (1, 55)


def _docker_api_version(connection):
    """Negotiate the newest Docker API version this client understands."""
    connection.request('GET', '/_ping', headers={'Accept': 'text/plain'})
    response = connection.getresponse()
    response.read(4096)
    if response.status != 200:
        raise ValueError('Docker API version negotiation failed')
    advertised = response.getheader('API-Version')
    if not advertised:
        # Older daemons may omit the ping header but still expose /version.
        connection.request('GET', '/version', headers={'Accept': 'application/json'})
        response = connection.getresponse()
        body = response.read(4096)
        if response.status != 200:
            raise ValueError('Docker API version negotiation failed')
        version_info = json.loads(body)
        advertised = version_info.get('ApiVersion') if isinstance(version_info, dict) else None
    match = re.fullmatch(r'(\d+)\.(\d+)', str(advertised or ''))
    if not match:
        raise ValueError('Docker API version unavailable')
    server_version = tuple(map(int, match.groups()))
    return '.'.join(map(str, min(server_version, MAX_DOCKER_API_VERSION)))


class DockerConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(20)
        self.sock.connect('/var/run/docker.sock')


def docker_api(path):
    connection = DockerConnection('localhost', timeout=20)
    try:
        version = _docker_api_version(connection)
        connection.request('GET', '/v' + version + path, headers={'Accept': 'application/json'})
        response = connection.getresponse()
        body = response.read(4 * 1024 * 1024 + 1)
        if response.status != 200 or len(body) > 4 * 1024 * 1024:
            raise ValueError('Docker API or attestations unavailable')
        return json.loads(body)
    finally:
        connection.close()


def docker_origin(item):
    """Use daemon-verified image identity when present; never infer from a tag."""
    try:
        image = docker_api('/images/' + quote(item['image_id'], safe='') + '/json?identity=true')
        identity = image.get('Identity') or {}
        built = bool(identity.get('Build'))
        pulled = bool(identity.get('Pull'))
        return 'local' if built and not pulled else 'remote' if pulled and not built else 'unknown'
    except (OSError, ValueError, TypeError, json.JSONDecodeError, http.client.HTTPException):
        return 'unknown'


def docker_pull_identity(item):
    """Return daemon-verified pull origins and descriptor for the immutable image."""
    try:
        image = docker_api('/images/' + quote(item['image_id'], safe='') + '/json?identity=true')
        identity = image.get('Identity') or {}
        if image.get('Id') != item['image_id'] or identity.get('Build') or not isinstance(identity.get('Pull'), list):
            return {}
        repositories = [entry['Repository'] for entry in identity['Pull'] if isinstance(entry, dict) and isinstance(entry.get('Repository'), str) and node.REFERENCE.fullmatch(entry['Repository'])]
        descriptor = (image.get('Descriptor') or {}).get('digest', '')
        return {'repositories': repositories, 'descriptor': descriptor if node.DIGEST.fullmatch(descriptor) else ''}
    except (OSError, ValueError, TypeError, json.JSONDecodeError, http.client.HTTPException):
        return {}


def provenance(item, query_cache=None):
    """Return Docker image materials bound to the exact container manifest.

    This checks the attestation subject, not a cryptographic signature.
    Raw statements may contain secrets; never return or log them.
    """
    container = docker_api('/containers/' + quote(item['id'], safe='') + '/json')
    if container.get('Image') != item['image_id']:
        raise ValueError('Container changed during the check')
    running = (container.get('ImageManifestDescriptor') or {}).get('digest', '')
    if not node.DIGEST.fullmatch(running):
        raise ValueError('Running manifest unavailable')
    platform = {'os': item['os'], 'architecture': item['arch']}
    if item.get('variant'):
        platform['variant'] = item['variant']
    query = urlencode({'statement': 'true', 'platform': json.dumps(platform, separators=(',', ':'))})
    statements = docker_api('/images/' + quote(item['image_id'], safe='') + '/attestations?' + query)
    if not isinstance(statements, list):
        raise ValueError('Unrecognized attestations')
    found = []
    incomplete = False
    for entry in statements:
        if not isinstance(entry, dict):
            incomplete = True
            continue
        statement = entry.get('Statement') or {}
        if not isinstance(statement, dict):
            incomplete = True
            continue
        ptype = statement.get('predicateType')
        if ptype not in ('https://slsa.dev/provenance/v0.2', 'https://slsa.dev/provenance/v1'):
            continue
        subject = statement.get('subject') or []
        if not isinstance(subject, list) or not any(isinstance(s.get('digest'), dict) and 'sha256:' + str(s['digest'].get('sha256', '')) == running for s in subject if isinstance(s, dict)):
            incomplete = True
            continue
        predicate = statement.get('predicate') or {}
        if not isinstance(predicate, dict):
            incomplete = True
            continue
        if ptype.endswith('/v1'):
            definition = predicate.get('buildDefinition') or {}
            deps = definition.get('resolvedDependencies') if isinstance(definition, dict) else None
        else:
            deps = predicate.get('materials')
        if not isinstance(deps, list):
            incomplete = True
            continue
        for dep in deps:
            if not isinstance(dep, dict):
                incomplete = True
                continue
            uri = dep.get('uri', '')
            if not isinstance(uri, str):
                incomplete = True
                continue
            if not uri.startswith('pkg:docker/'):
                if uri.startswith(('docker-image:', 'oci:', 'pkg:oci/')):
                    incomplete = True
                continue
            try:
                reference, platform_info = parse_image_material(uri, dep.get('digest'), platform)
                candidate = {'reference': reference, 'platform': platform_info}
                digest = dep['digest']['sha256']
                candidate['recorded_digest'] = 'sha256:' + digest
                if candidate not in found:
                    found.append(candidate)
            except (TypeError, ValueError, KeyError):
                incomplete = True
    if not found:
        raise ValueError('No image base recognized in provenance')
    return found, incomplete


def parse_image_material(uri, digest, default_platform):
    parsed = urlsplit(uri)
    # pkg:docker/name@version?platform=linux/amd64
    path = unquote(parsed.path)
    if not path.startswith('docker/') or '@' not in path:
        raise ValueError('Unrecognized image reference')
    name, version = path[len('docker/'):].rsplit('@', 1)
    reference = name + ('@' if version.startswith('sha256:') else ':') + version
    if not node.REFERENCE.fullmatch(reference) or not isinstance(digest, dict) or not node.DIGEST.fullmatch('sha256:' + str(digest.get('sha256', ''))):
        raise ValueError('Unrecognized reference or digest')
    qualifiers = parse_qs(parsed.query)
    if any(key not in ('platform',) for key in qualifiers) or any(len(values) != 1 for values in qualifiers.values()):
        raise ValueError('Unrecognized image qualifiers')
    platform = dict(default_platform)
    if qualifiers.get('platform'):
        parts = qualifiers['platform'][0].split('/')
        if len(parts) not in (2, 3) or not all(re.fullmatch(r'[A-Za-z0-9._-]+', part) for part in parts):
            raise ValueError('Unrecognized platform')
        platform = {'os': parts[0], 'architecture': parts[1]}
        if len(parts) == 3:
            platform['variant'] = parts[2]
    return node.remote_ref(reference), platform


def compare_material(material, query_cache=None):
    ref = material['reference']
    repo = node.normalized_repo(ref)
    platform = material['platform']
    item = {'os': platform.get('os', ''), 'arch': platform.get('architecture', ''), 'variant': platform.get('variant', '')}
    recorded = material['recorded_digest']
    try:
        raw, data = node.inspect_remote(ref, query_cache)
        top, selected, _ = node.platform_manifest(repo, raw, data, item, query_cache)
        if recorded in (top, selected):
            status = 'ok'
        else:
            old_raw, old = node.inspect_remote(repo + '@' + recorded, query_cache)
            old_top, old_selected, _ = node.platform_manifest(repo, old_raw, old, item, query_cache)
            if old_top != recorded:
                raise ValueError('Previous digest mismatch')
            status = 'ok' if old_selected == selected else 'changed'
        return {**material, 'state': status, 'current_manifest': top, 'pinned': '@sha256:' in ref}
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        return {**material, 'state': 'unknown', 'detail': node.registry_failure(exc)}


def probable_layers(item):
    """Match immutable filesystem layer prefixes, never claim an exact FROM."""
    target = node.docker_json(['image', 'inspect', item['image_id']])[0]
    layers = (target.get('RootFS') or {}).get('Layers') or []
    if not layers:
        return []
    result = subprocess.run(['docker', 'image', 'ls', '--quiet', '--no-trunc'], capture_output=True, text=True, check=True, timeout=60)
    ids = list(dict.fromkeys(result.stdout.splitlines()))
    if len(ids) > 1000:
        raise ValueError('Too many local images to compare')
    matches = []
    for start in range(0, len(ids), 50):
        try:
            images = node.docker_json(['image', 'inspect', *ids[start:start + 50]])
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ValueError('Local image inventory incomplete')
        for image in images:
            if image.get('Id') == item['image_id']:
                continue
            if image.get('Os') != item['os'] or image.get('Architecture') != item['arch']:
                continue
            if item.get('variant') and image.get('Variant', '') != item['variant']:
                continue
            tags = sorted(t for t in (image.get('RepoTags') or []) if t and '<none>' not in t and node.REFERENCE.fullmatch(t))
            base_layers = (image.get('RootFS') or {}).get('Layers') or []
            if tags and base_layers and len(base_layers) <= len(layers) and layers[:len(base_layers)] == base_layers:
                matches.append({'tags': tags[:10], 'layers': len(base_layers), 'image_id': image.get('Id', '')})
    if not matches:
        return []
    longest = max(match['layers'] for match in matches)
    return sorted((match for match in matches if match['layers'] == longest), key=lambda x: x['image_id'])[:10]


def compare_from_reference(reference, item, platform=None, query_cache=None):
    """Compare a Dockerfile FROM tag with its locally cached and remote image.

    This answers whether a build without --pull could use stale local base data.
    It does not claim that the running image was built from this tag.
    """
    ref = node.remote_ref(reference)
    repo = node.normalized_repo(reference)
    selected_platform = dict(platform or {'os': item.get('os', ''),
                                           'architecture': item.get('arch', ''),
                                           'variant': item.get('variant', '')})
    if not selected_platform.get('os') or not selected_platform.get('architecture'):
        return {'reference': reference, 'state': 'unknown',
                'detail': 'The target platform is unavailable.'}
    try:
        raw, manifest = node.inspect_remote(ref, query_cache)
        platform_item = {'os': selected_platform['os'],
                         'arch': selected_platform['architecture'],
                         'variant': selected_platform.get('variant', '')}
        top, selected, config = node.platform_manifest(repo, raw, manifest, platform_item, query_cache)
        try:
            inspected = node.docker_json(['image', 'inspect', reference])
            local = inspected[0] if inspected and isinstance(inspected[0], dict) else {}
        except subprocess.CalledProcessError as exc:
            message = (exc.stderr or b'').decode('utf-8', 'replace').lower() if isinstance(exc.stderr, bytes) else str(exc.stderr or '').lower()
            if 'no such image' in message or 'no such object' in message:
                local = {}
            else:
                raise
        local_id = local.get('Id', '') if isinstance(local, dict) else ''
        local_config = (local.get('Config') or {}) if isinstance(local, dict) else {}
        local_labels = local_config.get('Labels') or {}
        local_version = local_labels.get('org.opencontainers.image.version')
        if not isinstance(local_version, str) or len(local_version) > 128:
            local_version = None
        if local_id and not node.DIGEST.fullmatch(local_id):
            raise ValueError('local image identity unavailable')
        if local_id and (local.get('Os') != selected_platform.get('os')
                         or local.get('Architecture') != selected_platform.get('architecture')
                         or (selected_platform.get('variant') and local.get('Variant', '') != selected_platform['variant'])):
            raise ValueError('local base platform differs')
        if local_id and local_id != config:
            state = 'pull_required'
            detail = 'The registry tag resolves to a different image than the local cache; use --pull for a future build. This does not identify the base used by the running image.'
        elif local_id:
            state = 'current'
            detail = 'The registry tag matches the locally cached base for this platform.'
        else:
            state = 'current'
            detail = 'No local copy is available; Docker will fetch the registry image during the build.'
        if not local_version and state == 'current':
            try:
                local_version = node.remote_image_version(repo, selected, query_cache)
            except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError):
                # Keep the freshness result even when optional version metadata
                # cannot be read from the registry.
                pass
        return {'reference': reference, 'state': state, 'local_config': local_id,
                'image_version': local_version,
                'remote_config': config, 'remote_manifest': top,
                'platform_manifest': selected, 'platform': selected_platform,
                'local_missing': not bool(local_id), 'detail': detail}
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        return {'reference': reference, 'state': 'unknown',
                'detail': node.registry_failure(exc)}


def check_from_references(references, item, unchecked=None, cache=None, query_cache=None):
    """Check every literal external FROM reference without changing Docker state."""
    unchecked = list(unchecked or [])
    checks, seen = [], set()
    for entry in references or []:
        if isinstance(entry, str):
            reference, platform, source = entry, None, 'FROM'
        elif isinstance(entry, dict):
            reference, platform = entry.get('reference'), entry.get('platform')
            source = entry.get('source', 'FROM')
        else:
            unchecked.append('Unrecognized FROM instruction.')
            continue
        if not isinstance(reference, str) or not node.REFERENCE.fullmatch(reference):
            unchecked.append('FROM reference cannot be resolved safely.')
            continue
        effective_platform = platform or {'os': item.get('os', ''),
                                         'architecture': item.get('arch', ''),
                                         'variant': item.get('variant', '')}
        key = (reference, json.dumps(effective_platform, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        if reference.lower() == 'scratch':
            continue
        if cache is not None and key in cache:
            check = cache[key]
        else:
            check = compare_from_reference(reference, item, platform, query_cache)
            if cache is not None:
                cache[key] = check
        checks.append({**check, 'source': source if source in ('FROM', 'COPY --from') else 'FROM'})
    states = [check['state'] for check in checks]
    if 'pull_required' in states:
        state = 'pull_required'
    elif unchecked or any(value == 'unknown' for value in states):
        state = 'unknown'
    else:
        state = 'current'
    if not checks and not unchecked:
        detail = 'The Dockerfile has no external FROM image; no base pull is required.'
    elif state == 'pull_required':
        detail = 'At least one Dockerfile image source differs from the local cache; use --pull for a future build. This does not identify the base used by the running image.'
    elif state == 'current':
        detail = 'Every checked build image tag matches the local cache, or has no local copy and will be fetched during the build. This does not identify the base used by the running image.'
    else:
        detail = 'One or more FROM references could not be compared; the check is incomplete.'
    return {'state': state, 'checks': checks, 'unchecked': unchecked, 'detail': detail}


def inspect_local_base(item, query_cache=None):
    try:
        materials, incomplete = provenance(item, query_cache)
        compared = [compare_material(material, query_cache) for material in materials]
        if any(m['state'] == 'changed' for m in compared):
            state = 'changed'
        elif incomplete or any(m['state'] != 'ok' for m in compared):
            state = 'unknown'
        else:
            state = 'ok'
        return {'state': state, 'method': 'provenance', 'materials': compared, 'incomplete': incomplete,
                'detail': 'Image dependencies are recorded in the provenance associated with the running manifest. The signature is unverified; they may include stages other than the final base.'}
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError, subprocess.SubprocessError, http.client.HTTPException):
        try:
            candidates = probable_layers(item)
        except (OSError, ValueError, TypeError, IndexError, json.JSONDecodeError, subprocess.SubprocessError):
            return {'state': 'unknown', 'method': 'unavailable', 'detail': 'Provenance and layer comparison unavailable.'}
        if candidates:
            return {'state': 'probable', 'method': 'layers', 'candidates': candidates,
                    'detail': 'Likely base: initial layers match local images, but this does not identify the exact source digest or prove which FROM produced the image. Treat it as a lead, not as evidence that a rebuild is needed.'}
        return {'state': 'unknown', 'method': 'layers', 'detail': 'Base cannot be identified: no readable provenance or compatible local image.'}
