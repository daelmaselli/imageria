"""Dashboard message lookup. English is used when no catalog is available."""
import gettext
import os
from pathlib import Path


def load_catalog(language=None):
    """Load a selected catalog, falling back to the original English messages."""
    return gettext.translation('imageria', localedir=Path(__file__).resolve().parent.parent / 'locale',
                               languages=[language or 'en'], fallback=True)


_catalog = load_catalog(os.environ.get('IMAGERIA_LANGUAGE'))


def tr(message):
    return _catalog.gettext(message)


def shell_messages():
    """Catalog entries currently used by the dashboard shell."""
    messages = ('Your container image workshop', 'PROTOTYPE', 'Projects',
                'Check all sources and public images', 'Configuration',
                'Save configuration', 'GHCR credentials', 'Save credential',
                'Invalid publication preview.', 'Before publication', 'Nothing has been published yet.',
                'Project', 'Destination', 'Scanned image', 'Image ID', 'Source revision', 'Trivy results',
                'The operating system is out of support; the scan may be incomplete.',
                'The operating system is supported according to Trivy.',
                'Operating system support could not be determined.',
                'GHCR visibility is not verified: the package may be public or private. Check its settings on GitHub before continuing. Publishing can update the remote tag.',
                'I checked the package visibility and want to continue.', 'Publish to GHCR', 'Cancel', 'Confirm publication',
                'The configuration changed. Reload the page before saving.', 'Another operation is already in progress.',
                'The project or its build configuration was not found.', 'The stack is not in the inventory. Run a full inventory first.',
                'No image is available for this scan.', 'The configuration is unavailable or invalid.',
                'The server could not complete the request.', 'The request could not be completed: ',
                'In progress', 'Pending', 'Error', 'Build needed', 'Changes available', 'Attention',
                'OK', 'Not configured', 'Scan complete', 'Out of support', 'Update needed',
                'Configuration changed', 'Remote state unknown', 'Source state unknown', 'Interrupted',
                'Complete', 'Partial', 'Check source', 'Check with Renovate', 'Build the new version',
                'Scan with Trivy', 'Review before push', 'Analyzes without modifying files.',
                'Checks the image; does not publish.', 'Does not publish: opens a preview only.',
                'Update available', 'System out of support', 'Essential checks incomplete', 'Up to date',
                'Check in progress', 'Check incomplete', 'Action available', 'No update detected',
                'No action identified', 'Unverified', 'Current image', 'Not applicable',
                'No update suggested', 'Update suggested', 'Partial analysis',
                'The operating system', 'Operating system unidentified', 'Operating system',
                'No update detected · other checks incomplete',
                'Remote commit', 'Source fingerprint', 'Source',
                '{diagnostic} Remote state unknown.', '{label}: {revision} · no candidate available.',
                '{label}: {revision} · last candidate: {candidate}. A new build is needed.',
                '{label} and last candidate: {revision}',
                'Changes detected: {revision} · initial baseline: {baseline}', 'No changes · baseline: {baseline}',
                ' · Previous candidate result (commit {revision}).', ' · Result for commit {revision}; remote state unknown.',
                'Local', 'Remote', 'Loading local inventory…', 'Loading projects…', 'Loading configuration…',
                'Configuration could not be loaded. Reload to retry.',
                'This check does not pull, run Renovate, build or push. Use the individual action buttons for those operations.',
                'The YAML file is shared with the server. Source directories are under',
                'Do not put passwords or tokens in this file.',
                'The token is stored in a private file on the server. Use HTTPS or an SSH tunnel: HTTP can expose it.',
                'Credential name', 'GitHub user', 'Token',
                'GHCR publication requires confirmation. Private repositories and notifications are not yet available.',
                'Could not refresh all results. Displayed information may be out of date; retrying automatically.',
                'Could not refresh results. Displayed information may be out of date; retrying automatically.',
                'Trivy reports {system} as out of support in the running image. This concerns the distribution inside the image and does not check support for the application tag. A supported distribution version is needed.',
                'Candidate not applied: {old} → {new}.',
                'Candidate check {reference}: {system}, {state}. The scan covers the digest shown in the details and does not verify service compatibility.',
                'Candidate {reference} was not verified: {detail}',
                'repeat the check.',
                '{system} out of support · tag suggested',
                '{system} in the image is out of support',
                'supported according to Trivy',
                'out of support according to Trivy',
                'support not determined by Trivy',
                'Pull available: open for details',
                'Base updated: consider a local build',
                'Newer base tag suggested: open to review',
                'New tag suggested: open to review',
                'Previous result: check the stack again',
                'Check incomplete: open for details',
                'A base is pinned to a digest: later versions cannot be verified by comparing that fixed digest.',
                'A base used by the build has changed: consider a local rebuild and recreate the service, then scan again. CVE fixes are not yet verified.',
                'A new image is available for this tag: pull it and recreate the service, then repeat the check. It is not yet known whether this will fix the CVEs.',
                'Completed checks did not identify updates or vulnerabilities.',
                'For a local build, consider a supported base in the Dockerfile and verify a new build before applying it.',
                'No verified proposal has been identified: check the stack to search for an alternative tag.',
                'Other base versions were not checked. Make the Dockerfile accessible and retry to look for them.',
                'Recorded bases are current. The checks did not identify a required build; Trivy findings remain available in the summary and details.',
                'Renovate completed only part of the Dockerfile analysis: see the check details.',
                'Renovate suggests a different tag in Compose: review the proposal and compatibility; if adopted, update the file, pull and recreate the service.',
                'Renovate suggests a new tag for a base that has changed in the registry: review it, then consider a local rebuild and a new scan.',
                'Renovate suggests an alternative tag based on the running reference. Compose was not read: identify the file and line to update.',
                'Renovate suggests changes, but a FROM change could not be confirmed: see the details.',
                'Source changes are not yet compared with the running build.',
                'Source type is unconfirmed: changes to build files have not been checked.',
                'The Trivy scan is unavailable: check the stack again.',
                'The actual base is unverified: see provenance or layer details.',
                'The candidate has not yet been checked with Trivy: repeat the stack check.',
                'The registry cannot be compared: check the stack again and verify network and registry access if needed.',
                'The running tag matches the registry. The checks did not identify a required pull; CVE results are available in the details.',
                'There is not enough information to recommend a reliable action.',
                'To search for other tags, check access to the Compose file and retry; see details if Renovate reports a partial analysis.',
                'Trivy did not determine operating system support: see the details.',
                'Wait for completion before deciding on an action.',
                )
    return {message: tr(message) for message in messages}
