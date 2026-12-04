"""Read-only evidence for bases used by locally configured Compose builds."""
import http.client
import json
import re
import socket
import subprocess
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

import node_inventory as node


class DockerConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(20)
        self.sock.connect('/var/run/docker.sock')


def docker_api(path):
    connection = DockerConnection('localhost', timeout=20)
    try:
        connection.request('GET', '/v1.55' + path, headers={'Accept': 'application/json'})
        response = connection.getresponse()
        body = response.read(4 * 1024 * 1024 + 1)
        if response.status != 200 or len(body) > 4 * 1024 * 1024:
            raise ValueError('Docker API o attestazioni non disponibili')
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


def provenance(item):
    """Return Docker image materials bound to the exact running manifest.

    This checks the attestation subject, not a cryptographic signature.
    Raw statements may contain secrets; never return or log them.
    """
    container = docker_api('/containers/' + quote(item['id'], safe='') + '/json')
    if container.get('Image') != item['image_id']:
        raise ValueError('Il container è cambiato durante il controllo')
    running = (container.get('ImageManifestDescriptor') or {}).get('digest', '')
    if not node.DIGEST.fullmatch(running):
        raise ValueError('Manifest in esecuzione non disponibile')
    platform = {'os': item['os'], 'architecture': item['arch']}
    if item.get('variant'):
        platform['variant'] = item['variant']
    query = urlencode({'statement': 'true', 'platform': json.dumps(platform, separators=(',', ':'))})
    statements = docker_api('/images/' + quote(item['image_id'], safe='') + '/attestations?' + query)
    if not isinstance(statements, list):
        raise ValueError('Attestazioni non riconosciute')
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
        raise ValueError('Nessuna base immagine riconosciuta nella provenienza')
    return found, incomplete


def parse_image_material(uri, digest, default_platform):
    parsed = urlsplit(uri)
    # pkg:docker/name@version?platform=linux/amd64
    path = unquote(parsed.path)
    if not path.startswith('docker/') or '@' not in path:
        raise ValueError('Riferimento immagine non riconosciuto')
    name, version = path[len('docker/'):].rsplit('@', 1)
    reference = name + ('@' if version.startswith('sha256:') else ':') + version
    if not node.REFERENCE.fullmatch(reference) or not isinstance(digest, dict) or not node.DIGEST.fullmatch('sha256:' + str(digest.get('sha256', ''))):
        raise ValueError('Riferimento o digest non riconosciuto')
    qualifiers = parse_qs(parsed.query)
    if any(key not in ('platform',) for key in qualifiers) or any(len(values) != 1 for values in qualifiers.values()):
        raise ValueError('Qualificatori immagine non riconosciuti')
    platform = dict(default_platform)
    if qualifiers.get('platform'):
        parts = qualifiers['platform'][0].split('/')
        if len(parts) not in (2, 3) or not all(re.fullmatch(r'[A-Za-z0-9._-]+', part) for part in parts):
            raise ValueError('Piattaforma non riconosciuta')
        platform = {'os': parts[0], 'architecture': parts[1]}
        if len(parts) == 3:
            platform['variant'] = parts[2]
    return node.remote_ref(reference), platform


def compare_material(material):
    ref = material['reference']
    repo = node.normalized_repo(ref)
    platform = material['platform']
    item = {'os': platform.get('os', ''), 'arch': platform.get('architecture', ''), 'variant': platform.get('variant', '')}
    recorded = material['recorded_digest']
    try:
        raw, data = node.inspect_remote(ref)
        top, selected, _ = node.platform_manifest(repo, raw, data, item)
        if recorded in (top, selected):
            status = 'ok'
        else:
            old_raw, old = node.inspect_remote(repo + '@' + recorded)
            old_top, old_selected, _ = node.platform_manifest(repo, old_raw, old, item)
            if old_top != recorded:
                raise ValueError('Digest precedente non corrispondente')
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
        raise ValueError('Troppe immagini locali per il confronto')
    matches = []
    for start in range(0, len(ids), 50):
        try:
            images = node.docker_json(['image', 'inspect', *ids[start:start + 50]])
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ValueError('Inventario delle immagini locali incompleto')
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


def inspect_local_base(item):
    try:
        materials, incomplete = provenance(item)
        compared = [compare_material(material) for material in materials]
        if any(m['state'] == 'changed' for m in compared):
            state = 'changed'
        elif incomplete or any(m['state'] != 'ok' for m in compared):
            state = 'unknown'
        else:
            state = 'ok'
        return {'state': state, 'method': 'provenance', 'materials': compared, 'incomplete': incomplete,
                'detail': 'Dipendenze immagine registrate nella provenienza associata al manifest in esecuzione. La firma non è verificata; potrebbero includere altri stadi oltre alla base finale.'}
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError, subprocess.SubprocessError, http.client.HTTPException):
        try:
            candidates = probable_layers(item)
        except (OSError, ValueError, TypeError, IndexError, json.JSONDecodeError, subprocess.SubprocessError):
            return {'state': 'unknown', 'method': 'unavailable', 'detail': 'Provenienza e confronto degli strati non disponibili.'}
        if candidates:
            return {'state': 'probable', 'method': 'layers', 'candidates': candidates,
                    'detail': 'Base probabile: strati iniziali coincidenti con immagini locali. Il tag originale e la versione del registry non sono verificati.'}
        return {'state': 'unknown', 'method': 'layers', 'detail': 'Base non identificabile: nessuna provenienza leggibile o immagine locale compatibile.'}
