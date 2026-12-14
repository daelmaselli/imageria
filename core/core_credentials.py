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


def save_notification_credential(secrets_dir, username, password):
    """Store SMTP credentials in the existing private secret directory."""
    if not isinstance(username, str) or not isinstance(password, str):
        raise ValueError("Invalid email credential.")
    if not username or len(username) > 320 or "\n" in username or "\r" in username:
        raise ValueError("Invalid email credential.")
    if not password or len(password) > 4096 or "\n" in password or "\r" in password:
        raise ValueError("Invalid email credential.")
    secrets_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(secrets_dir, 0o700)
    fd, temporary = tempfile.mkstemp(prefix=".notification-", dir=secrets_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"username": username, "password": password}, stream)
        os.chmod(temporary, 0o600)
        os.replace(temporary, secrets_dir / "notification-email.json")
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def delete_notification_credential(secrets_dir):
    """Remove the optional SMTP credential without disturbing other secrets."""
    path = secrets_dir / "notification-email.json"
    if path.is_symlink():
        raise ValueError("Invalid email credential.")
    path.unlink(missing_ok=True)


def notification_credential(secrets_dir):
    path = secrets_dir / "notification-email.json"
    if path.is_symlink() or not path.is_file():
        return None
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
        username, password = result["username"], result["password"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not isinstance(username, str) or not isinstance(password, str):
        return None
    return {"username": username, "password": password}


