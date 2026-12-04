"""Pure analysis of scan findings and Renovate proposals."""
import difflib
import json
import re


def compare_findings(before, after):
    # Match the vulnerability and package, so version changes are not counted as new CVEs.
    def key(item):
        return (item.get("id", ""), item.get("package", ""))
    previous = {key(f): f for f in before}
    current = {key(f): f for f in after}
    return ([previous[k] for k in sorted(previous.keys() - current.keys())],
            [current[k] for k in sorted(current.keys() - previous.keys())],
            [current[k] for k in sorted(previous.keys() & current.keys())])


def propose_os_upgrade(content, filename, family, findings):
    # Only Trivy OS-package findings with a fix are eligible; never infer from FROM.
    family = (family or "").lower()
    package_types = {
        "alpine": {"alpine"}, "debian": {"debian"}, "ubuntu": {"ubuntu"},
        "redhat": {"redhat"}, "rhel": {"redhat", "rhel"},
        "rocky": {"rocky"}, "almalinux": {"almalinux"},
    }
    if family not in package_types:
        return None, "Distribuzione non riconosciuta o non supportata: nessuna proposta automatica."
    packages = sorted({f.get("package", "") for f in findings
                       if f.get("class") == "os-pkgs" and f.get("type") in package_types[family]
                       and f.get("fixed") and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9+_.:-]*", f.get("package", ""))})
    if not packages:
        return None, "Nessun pacchetto del sistema con una correzione indicata da Trivy."
    if content.rstrip().endswith("\\"):
        return None, "Dockerfile non adatto a una proposta automatica: istruzione finale incompleta."
    names = " ".join(packages)
    if family == "alpine":
        command = f"apk upgrade --no-cache {names}"
    elif family in ("debian", "ubuntu"):
        command = f"apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade {names} && rm -rf /var/lib/apt/lists/*"
    else:
        command = f"dnf upgrade -y {names} && dnf clean all"
    original = content if not content or content.endswith("\n") else content + "\n"
    updated = original + "\n# Update vulnerable OS packages (verify before applying).\nRUN " + command + "\n"
    diff = ''.join(difflib.unified_diff(content.splitlines(keepends=True), updated.splitlines(keepends=True), fromfile=filename, tofile=filename))
    return {"diff": diff, "command": command, "packages": packages, "family": family}, "Proposta da verificare su una candidata separata."



def renovate_diff(content, filename, dep, update):
    current, new = dep.get("currentValue"), update.get("newValue")
    old = dep.get("replaceString")
    names = {str(dep.get("depName", "")), str(dep.get("packageName", ""))}
    if not isinstance(current, str) or not current or not isinstance(new, str) or dep.get("currentDigest") or update.get("newDigest") or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", new) or old not in {f"{name}:{current}" for name in names if name}:
        return ""
    lines = content.splitlines(keepends=True)
    matches = []
    pattern = re.compile(r"^(\s*FROM\s+(?:--platform=\S+\s+)?)(\S+)(.*)$", re.IGNORECASE)
    for index, line in enumerate(lines):
        match = pattern.match(line.rstrip("\r\n"))
        if match and match.group(2) == old:
            matches.append((index, match))
    if len(matches) != 1:
        return ""
    index, match = matches[0]
    ending = lines[index][len(lines[index].rstrip("\r\n")):]
    replacement = old[:len(old) - len(current)] + new
    updated = list(lines)
    updated[index] = match.group(1) + replacement + match.group(3) + ending
    return ''.join(difflib.unified_diff(lines, updated, fromfile=filename, tofile=filename))


def parse_renovate_output(output, content="", filename="Dockerfile"):
    packages = None
    warnings = []
    for line in output.splitlines():
        try:
            item = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(item, dict):
            continue
        if item.get("msg") == "packageFiles with updates" and isinstance(item.get("config"), dict):
            packages = item["config"]
        if isinstance(item.get("level"), int) and item["level"] >= 40:
            if item.get("msg") == "Unknown error fetching default owner preset":
                warnings.append("Renovate non è riuscito a verificare la configurazione predefinita del proprietario.")
            else:
                warnings.append("Renovate ha segnalato un avviso; verifica rete e configurazione.")
    if packages is None or not isinstance(packages.get("dockerfile"), list):
        raise ValueError("Renovate non ha restituito risultati Dockerfile riconoscibili; il controllo non è completo.")
    proposals = []
    for file in packages["dockerfile"]:
        for dep in file.get("deps", []):
            if dep.get("skipReason"):
                dep_name = str(dep.get("depName", "dipendenza"))[:160]
                reason = str(dep["skipReason"])[:100]
                if reason == "unspecified-version":
                    warnings.append(f"{dep_name}: versione non specificata nel Dockerfile; Renovate non può confrontarla.")
                else:
                    warnings.append(f"{dep_name}: non valutata da Renovate (motivo: {reason}).")
            if dep.get("warnings"):
                warnings.append(f"{str(dep.get('depName', 'dipendenza'))[:160]}: Renovate ha segnalato avvisi durante la verifica.")
            for update in dep.get("updates", []):
                if update.get("newValue") or update.get("newDigest"):
                    proposals.append({"dependency": str(dep.get("depName", "")), "current": str(dep.get("currentValue", "")), "new": str(update.get("newValue", "")), "digest": str(update.get("newDigest", "")), "kind": str(update.get("updateType", "")), "diff": renovate_diff(content, filename, dep, update)})
    return proposals, list(dict.fromkeys(warnings))

