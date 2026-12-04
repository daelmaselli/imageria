"""Private credential persistence, independent of presentation."""
import json
import os
import re
import tempfile

NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")


def save_credential(secrets_dir, name, username, token):
    if not NAME.fullmatch(name) or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", username):
        raise ValueError("Invalid credential name or GitHub username.")
    if not token or len(token) > 4096 or "\n" in token or "\r" in token:
        raise ValueError("Invalid token.")
    secrets_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(secrets_dir, 0o700)
    fd, temporary = tempfile.mkstemp(prefix=".credential-", dir=secrets_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"username": username, "token": token}, stream)
        os.chmod(temporary, 0o600)
        os.replace(temporary, secrets_dir / (name + ".json"))
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


