"""Read-only Renovate lookups from a minimal Compose image list."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

import yaml

from core import node_inventory as node


def valid_image(value):
    if not isinstance(value, str) or not node.REFERENCE.fullmatch(value):
        return False
    if '@' in value:
        if value.count('@') != 1:
            return False
        name, digest = value.rsplit('@', 1)
        return bool(name) and bool(node.DIGEST.fullmatch(digest))
    return True


def load_stack(items):
    """Resolve effective images and retain only literal image fields, never env values."""
    first = items[0]
    root = Path(os.environ.get('IMAGERIA_STACKS_ROOT', '/nonexistent')).resolve()
    directory = Path(first.get('compose_dir', '')).resolve()
    files = [Path(p).resolve() for p in first.get('compose_files', '').split(',') if p]
    if not os.access(root, os.X_OK):
        raise ValueError('Imageria cannot traverse IMAGERIA_STACKS_ROOT; check directory and parent permissions.')
    if not directory.is_relative_to(root):
        raise ValueError('The Compose directory recorded by Docker is outside IMAGERIA_STACKS_ROOT.')
    if not directory.is_dir() or not os.access(directory, os.X_OK):
        raise ValueError('The Compose directory is absent from the container or cannot be traversed.')
    if not files:
        raise ValueError('Docker did not record the Compose files used to start the stack.')
    if len(files) > 20:
        raise ValueError('The stack uses more than 20 Compose files; check not performed.')
    if any(not p.is_relative_to(root) for p in files):
        raise ValueError('A Compose file recorded by Docker is outside IMAGERIA_STACKS_ROOT.')
    if any(not p.is_file() for p in files):
        raise ValueError('A Compose file recorded by Docker is missing from the mount.')
    if any(not os.access(p, os.R_OK) for p in files):
        raise ValueError('Imageria cannot read a Compose file; check file and parent directory permissions.')
    cmd = ['docker', 'compose', '--project-directory', str(directory)]
    for path in files:
        cmd += ['-f', str(path)]
    cmd += ['config', '--format', 'json', '--no-interpolate']
    result = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
    services = json.loads(result.stdout).get('services')
    if not isinstance(services, dict):
        raise ValueError('Unrecognized Compose configuration.')
    snapshots, literals, complex_services = {}, {}, set()
    global_complex = False
    for path in files:
        raw = path.read_bytes()
        if len(raw) > 1024 * 1024:
            raise ValueError('File Compose troppo grande.')
        snapshots[str(path)] = hashlib.sha256(raw).hexdigest()
        data = yaml.safe_load(raw) or {}
        if not isinstance(data, dict):
            raise ValueError('Unrecognized Compose file.')
        if data.get('include'):
            global_complex = True
        declared = data.get('services') or {}
        if not isinstance(declared, dict):
            raise ValueError('Unrecognized Compose services.')
        for name, service in declared.items():
            if not isinstance(name, str) or not isinstance(service, dict):
                continue
            if service.get('extends'):
                complex_services.add(name)
            if 'image' in service:
                value = service['image']
                literals[name] = (value, str(path.relative_to(root)))
    results = {}
    for item in items:
        name = item['service']
        service = services.get(name)
        resolved = service.get('image') if isinstance(service, dict) else None
        literal, filename = literals.get(name, (None, ''))
        if global_complex or name in complex_services:
            results[item['id']] = {'state': 'unknown', 'detail': 'Compose uses include or extends: reference origin cannot be verified.'}
        elif not valid_image(literal):
            results[item['id']] = {'state': 'unknown', 'detail': 'Reference missing, variable or unrecognized in the Compose file.'}
        elif resolved != literal:
            results[item['id']] = {'state': 'unknown', 'detail': 'The reference resolved by Compose differs from the declared one; check overrides and variables.'}
        else:
            results[item['id']] = {'state': 'ready', 'image': literal, 'file': filename,
                             'running_matches': node.remote_ref(literal) == node.remote_ref(item['reference']) if valid_image(item['reference']) else False}
    return results, snapshots


def parse_output(output, images):
    packages, warnings = None, []
    for line in output.splitlines():
        try:
            record = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(record, dict):
            continue
        if record.get('msg') == 'packageFiles with updates' and isinstance(record.get('config'), dict):
            packages = record['config']
        if isinstance(record.get('level'), int) and record['level'] >= 40:
            warnings.append('Renovate ha segnalato un avviso: l’analisi potrebbe essere incompleta.')
    if not isinstance(packages, dict) or not isinstance(packages.get('docker-compose'), list):
        raise ValueError('Renovate returned no recognizable Compose results.')
    found = {}
    for file in packages['docker-compose']:
        if not isinstance(file, dict) or not isinstance(file.get('deps', []), list):
            raise ValueError('Unrecognized Renovate result.')
        for dep in file.get('deps', []):
            if not isinstance(dep, dict):
                raise ValueError('Unrecognized Renovate result.')
            old = dep.get('replaceString')
            if old not in images:
                continue
            local_warnings = list(warnings)
            if dep.get('skipReason') or dep.get('warnings') or not dep.get('currentValue'):
                local_warnings.append('Renovate did not fully evaluate this dependency or the tag is not versioned.')
            proposals = []
            for update in dep.get('updates') or []:
                if not isinstance(update, dict):
                    local_warnings.append('An unrecognized Renovate proposal was returned.')
                    continue
                value, digest = update.get('newValue') or '', update.get('newDigest') or ''
                if value and not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}', str(value)):
                    local_warnings.append('An unrecognized Renovate proposal was returned.')
                    continue
                if digest and not node.DIGEST.fullmatch(str(digest)):
                    local_warnings.append('An unrecognized Renovate proposal was returned.')
                    continue
                current = dep.get('currentValue') or ''
                if value and (not isinstance(current, str) or not old.endswith(':' + current)):
                    local_warnings.append('Proposal cannot be reliably associated with the declared tag.')
                    continue
                if dep.get('currentDigest'):
                    local_warnings.append('Digest-pinned reference: preview unavailable.')
                    continue
                if value:
                    new = old[:len(old) - len(current)] + value
                elif digest:
                    new = old
                else:
                    continue
                if digest:
                    new += '@' + digest
                proposals.append({'old': old, 'new': new, 'kind': str(update.get('updateType', ''))[:40]})
            entry = {'state': 'partial' if local_warnings else 'updates' if proposals else 'complete',
                     'updates': proposals, 'warnings': list(dict.fromkeys(local_warnings))}
            if old in found and found[old] != entry:
                found[old] = {'state': 'partial', 'updates': [], 'warnings': ['Ambiguous results for the same image.']}
            else:
                found[old] = entry
    for image in images:
        if image not in found:
            found[image] = {'state': 'unknown', 'detail': 'Renovate returned no result for this image.'}
    return found


def renovate_images(images):
    # Never send the original file, environment, credentials, or Docker socket.
    content = yaml.safe_dump({'services': {f'image{n}': {'image': image} for n, image in enumerate(images)}}, sort_keys=True).encode()
    result = subprocess.run([
        'docker', 'run', '--rm', '-i', '--user', '0:0', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
        '--pids-limit', '128', '--memory', '1g', '-e', 'LOG_LEVEL=debug', '-e', 'LOG_FORMAT=json',
        '-e', 'RENOVATE_ENABLED_MANAGERS=docker-compose', '--entrypoint', 'sh', 'renovate/renovate:45.16.2', '-c',
        'mkdir -p /tmp/imageria && cat > /tmp/imageria/compose.yaml && cd /tmp/imageria && exec renovate --platform=local --dry-run=lookup'
    ], input=content, capture_output=True, timeout=900)
    if result.returncode:
        raise ValueError('Renovate did not complete the Compose check.')
    return parse_output(result.stdout.decode('utf-8', errors='replace'), images)


def check_stack(items, runner=renovate_images):
    try:
        selected, snapshots = load_stack(items)
    except ValueError as exc:
        detail = str(exc)
    except subprocess.CalledProcessError:
        detail = 'Docker Compose could not resolve the recorded files; check syntax, included files and required variables.'
    except subprocess.TimeoutExpired:
        detail = 'Resolving the recorded Compose files timed out.'
    except (OSError, TypeError, json.JSONDecodeError, yaml.YAMLError, subprocess.SubprocessError):
        detail = 'Reading the recorded Compose files or invoking Docker Compose failed; check the mount, permissions and Docker access.'
    else:
        images = sorted({entry['image'] for entry in selected.values() if entry.get('state') == 'ready'})
        try:
            results = runner(images) if images else {}
        except ValueError as exc:
            detail = str(exc)
        except subprocess.TimeoutExpired:
            detail = 'Compose files were read, but the Renovate image lookup timed out.'
        except (OSError, subprocess.SubprocessError, TypeError, json.JSONDecodeError):
            detail = 'Compose files were read, but the Renovate image lookup failed; check Docker access, image availability and network access.'
        else:
            try:
                changed = any(hashlib.sha256(Path(path).read_bytes()).hexdigest() != sha for path, sha in snapshots.items())
            except OSError:
                changed = True
            for service, entry in selected.items():
                if entry['state'] != 'ready':
                    continue
                result = copy.deepcopy(results.get(entry['image']) or {'state': 'unknown', 'detail': 'Renovate returned no result for this image.'})
                result['file'] = entry['file']
                result['configured'] = entry['image']
                result['running_matches'] = entry['running_matches']
                if changed:
                    result = {'state': 'unknown', 'detail': 'Compose files changed or became unreadable during the check; retry.'}
                elif not entry['running_matches']:
                    result['state'] = 'partial'
                    result.setdefault('warnings', []).append('The configured reference does not match the detected container.')
                entry.clear()
                entry.update(result)
            return selected
    return {item['id']: {'state': 'unknown', 'detail': detail} for item in items}


def check_running_image(reference, runner=renovate_images):
    """Suggest tags for the observed image without claiming its Compose source."""
    if not valid_image(reference):
        return {'state': 'unknown', 'scope': 'running', 'detail': 'Unrecognized running image reference.'}
    try:
        result = copy.deepcopy(runner([reference]).get(reference) or {'state': 'unknown'})
        result['scope'] = 'running'
        result['state'] = 'partial' if result.get('state') in ('complete', 'updates', 'partial') else 'unknown'
        result['detail'] = 'Proposal based on the running image: the Compose file and configured reference were not verified.'
        return result
    except (OSError, ValueError, TypeError, json.JSONDecodeError, yaml.YAMLError, subprocess.SubprocessError):
        return {'state': 'unknown', 'scope': 'running', 'detail': 'Finding alternative tags failed; retry the check.'}
