import json
import getpass
from pathlib import Path
from werkzeug.security import generate_password_hash

username = input("Admin username [admin]: ").strip() or "admin"

password = getpass.getpass("Enter admin password: ")
confirm = getpass.getpass("Confirm admin password: ")

if password != confirm:
    print("Passwords do not match.")
    raise SystemExit(1)

if len(password) < 8:
    print("Password must be at least 8 characters.")
    raise SystemExit(1)

data = {
    "username": username,
    "password_hash": generate_password_hash(password)
}

config = Path(__file__).resolve().parent / "config"
config.mkdir(exist_ok=True)
with (config / "admin_auth.json").open("w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)

print("Admin account created successfully.")
