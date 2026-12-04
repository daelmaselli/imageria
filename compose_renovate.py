"""Read-only Renovate lookups from a minimal Compose image list."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

import yaml

import node_inventory as node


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
        raise ValueError('Imageria non può attraversare IMAGERIA_STACKS_ROOT; verifica i permessi della directory e delle sue directory superiori.')
    if not directory.is_relative_to(root):
        raise ValueError('La directory Compose registrata da Docker è fuori da IMAGERIA_STACKS_ROOT.')
    if not directory.is_dir() or not os.access(directory, os.X_OK):
        raise ValueError('La directory Compose non esiste nel container o Imageria non può attraversarla.')
    if not files:
        raise ValueError('Docker non ha registrato i file Compose usati per avviare lo stack.')
    if len(files) > 20:
        raise ValueError('Lo stack usa più di 20 file Compose; controllo non eseguito.')
    if any(not p.is_relative_to(root) for p in files):
        raise ValueError('Uno dei file Compose registrati da Docker è fuori da IMAGERIA_STACKS_ROOT.')
    if any(not p.is_file() for p in files):
        raise ValueError('Uno dei file Compose registrati da Docker non è presente nel mount.')
    if any(not os.access(p, os.R_OK) for p in files):
        raise ValueError('Imageria non può leggere uno dei file Compose; verifica i permessi del file e delle directory superiori.')
    cmd = ['docker', 'compose', '--project-directory', str(directory)]
    for path in files:
        cmd += ['-f', str(path)]
    cmd += ['config', '--format', 'json', '--no-interpolate']
    result = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
    services = json.loads(result.stdout).get('services')
    if not isinstance(services, dict):
        raise ValueError('Configurazione Compose non riconosciuta.')
    snapshots, literals, complex_services = {}, {}, set()
    global_complex = False
    for path in files:
        raw = path.read_bytes()
        if len(raw) > 1024 * 1024:
            raise ValueError('File Compose troppo grande.')
        snapshots[str(path)] = hashlib.sha256(raw).hexdigest()
        data = yaml.safe_load(raw) or {}
        if not isinstance(data, dict):
            raise ValueError('File Compose non riconosciuto.')
        if data.get('include'):
            global_complex = True
        declared = data.get('services') or {}
        if not isinstance(declared, dict):
            raise ValueError('Servizi Compose non riconosciuti.')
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
            results[item['id']] = {'state': 'unknown', 'detail': 'Compose usa include o extends: origine del riferimento non verificabile.'}
        elif not valid_image(literal):
            results[item['id']] = {'state': 'unknown', 'detail': 'Riferimento assente, variabile o non riconosciuto nel file Compose.'}
        elif resolved != literal:
            results[item['id']] = {'state': 'unknown', 'detail': 'Il riferimento risolto da Compose non coincide con quello dichiarato: verifica override e variabili.'}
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
        raise ValueError('Renovate non ha restituito risultati Compose riconoscibili.')
    found = {}
    for file in packages['docker-compose']:
        if not isinstance(file, dict) or not isinstance(file.get('deps', []), list):
            raise ValueError('Risultato Renovate non riconosciuto.')
        for dep in file.get('deps', []):
            if not isinstance(dep, dict):
                raise ValueError('Risultato Renovate non riconosciuto.')
            old = dep.get('replaceString')
            if old not in images:
                continue
            local_warnings = list(warnings)
            if dep.get('skipReason') or dep.get('warnings') or not dep.get('currentValue'):
                local_warnings.append('Renovate non ha valutato completamente questa dipendenza o il tag non è versionato.')
            proposals = []
            for update in dep.get('updates') or []:
                if not isinstance(update, dict):
                    local_warnings.append('Una proposta Renovate non è stata riconosciuta.')
                    continue
                value, digest = update.get('newValue') or '', update.get('newDigest') or ''
                if value and not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}', str(value)):
                    local_warnings.append('Una proposta Renovate non è stata riconosciuta.')
                    continue
                if digest and not node.DIGEST.fullmatch(str(digest)):
                    local_warnings.append('Una proposta Renovate non è stata riconosciuta.')
                    continue
                current = dep.get('currentValue') or ''
                if value and (not isinstance(current, str) or not old.endswith(':' + current)):
                    local_warnings.append('Proposta non associabile con certezza al tag dichiarato.')
                    continue
                if dep.get('currentDigest'):
                    local_warnings.append('Riferimento con digest fissato: anteprima non disponibile.')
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
                found[old] = {'state': 'partial', 'updates': [], 'warnings': ['Risultati ambigui per la stessa immagine.']}
            else:
                found[old] = entry
    for image in images:
        if image not in found:
            found[image] = {'state': 'unknown', 'detail': 'Renovate non ha restituito un risultato per questa immagine.'}
    return found


def renovate_images(images):
    # Never send the original file, environment, credentials, or Docker socket.
    content = yaml.safe_dump({'services': {f'image{n}': {'image': image} for n, image in enumerate(images)}}, sort_keys=True).encode()
    result = subprocess.run([
        'docker', 'run', '--rm', '-i', '--user', '0:0', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
        '--pids-limit', '128', '--memory', '1g', '-e', 'LOG_LEVEL=debug', '-e', 'LOG_FORMAT=json',
        '-e', 'RENOVATE_ENABLED_MANAGERS=docker-compose', '--entrypoint', 'sh', 'renovate/renovate:44.263.6', '-c',
        'mkdir -p /tmp/imageria && cat > /tmp/imageria/compose.yaml && cd /tmp/imageria && exec renovate --platform=local --dry-run=lookup'
    ], input=content, capture_output=True, timeout=900)
    if result.returncode:
        raise ValueError('Renovate non ha completato il controllo Compose.')
    return parse_output(result.stdout.decode('utf-8', errors='replace'), images)


def check_stack(items, runner=renovate_images):
    try:
        selected, snapshots = load_stack(items)
        images = sorted({entry['image'] for entry in selected.values() if entry.get('state') == 'ready'})
        results = runner(images) if images else {}
        changed = any(hashlib.sha256(Path(path).read_bytes()).hexdigest() != sha for path, sha in snapshots.items())
        for service, entry in selected.items():
            if entry['state'] != 'ready':
                continue
            result = copy.deepcopy(results.get(entry['image']) or {'state': 'unknown', 'detail': 'Risultato Renovate mancante.'})
            result['file'] = entry['file']
            result['configured'] = entry['image']
            result['running_matches'] = entry['running_matches']
            if changed:
                result = {'state': 'unknown', 'detail': 'I file Compose sono cambiati durante il controllo; ripeti la verifica.'}
            elif not entry['running_matches']:
                result['state'] = 'partial'
                result.setdefault('warnings', []).append('Il riferimento configurato non coincide con quello del container rilevato.')
            entry.clear()
            entry.update(result)
        return selected
    except ValueError as exc:
        detail = str(exc)
    except subprocess.CalledProcessError:
        detail = 'Docker Compose non riesce a risolvere la configurazione; controlla sintassi, file inclusi e variabili richieste.'
    except subprocess.TimeoutExpired:
        detail = 'La risoluzione della configurazione Compose o il controllo Renovate ha superato il tempo limite.'
    except (OSError, TypeError, json.JSONDecodeError, yaml.YAMLError, subprocess.SubprocessError):
        detail = 'Lettura dei file Compose o controllo Renovate non riusciti; controlla i dettagli di accesso e ripeti la verifica.'
    return {item['id']: {'state': 'unknown', 'detail': detail} for item in items}


def check_running_image(reference, runner=renovate_images):
    """Suggest tags for the observed image without claiming its Compose source."""
    if not valid_image(reference):
        return {'state': 'unknown', 'scope': 'running', 'detail': 'Riferimento in esecuzione non riconosciuto.'}
    try:
        result = copy.deepcopy(runner([reference]).get(reference) or {'state': 'unknown'})
        result['scope'] = 'running'
        result['state'] = 'partial' if result.get('state') in ('complete', 'updates', 'partial') else 'unknown'
        result['detail'] = 'Proposta basata sull’immagine in esecuzione: il file Compose e il riferimento configurato non sono stati verificati.'
        return result
    except (OSError, ValueError, TypeError, json.JSONDecodeError, yaml.YAMLError, subprocess.SubprocessError):
        return {'state': 'unknown', 'scope': 'running', 'detail': 'Ricerca di tag alternativi non riuscita; ripeti il controllo.'}
