"""
Sentinel Firewall
Authentication Manager
"""

import os
import json
from functools import wraps

from flask import session, redirect, url_for, request
from werkzeug.security import generate_password_hash, check_password_hash


AUTH_FILE = "config/admin_auth.json"


# ==========================================================
# LOAD AUTHENTICATION DATA
# ==========================================================

def load_auth():

    if not os.path.exists(AUTH_FILE):
        return None

    try:

        with open(
            AUTH_FILE,
            "r",
            encoding="utf-8"
        ) as f:

            return json.load(f)

    except Exception:

        return None


# ==========================================================
# SAVE AUTHENTICATION DATA
# ==========================================================

def save_auth(username, password_hash):

    os.makedirs(
        os.path.dirname(AUTH_FILE),
        exist_ok=True
    )

    with open(
        AUTH_FILE,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            {
                "username": username,
                "password_hash": password_hash
            },
            f,
            indent=4
        )


# ==========================================================
# VERIFY LOGIN
# ==========================================================

def verify_login(username, password):

    auth = load_auth()

    if not auth:
        return False

    if username != auth.get("username"):
        return False

    return check_password_hash(
        auth.get("password_hash", ""),
        password
    )


# ==========================================================
# CHANGE PASSWORD
# ==========================================================

def change_password(
    username,
    current_password,
    new_password
):

    auth = load_auth()

    if not auth:

        return {
            "success": False,
            "message": "Authentication configuration not found."
        }

    # ------------------------------------------------------
    # Verify username
    # ------------------------------------------------------

    if username != auth.get("username"):

        return {
            "success": False,
            "message": "Invalid administrator account."
        }

    # ------------------------------------------------------
    # Verify current password
    # ------------------------------------------------------

    if not check_password_hash(
        auth.get("password_hash", ""),
        current_password
    ):

        return {
            "success": False,
            "message": "Current password is incorrect."
        }

    # ------------------------------------------------------
    # Validate new password
    # ------------------------------------------------------

    if not new_password:

        return {
            "success": False,
            "message": "New password cannot be empty."
        }

    if len(new_password) < 8:

        return {
            "success": False,
            "message": "New password must contain at least 8 characters."
        }


    if not any(
        character.isupper()
        for character in new_password
    ):

        return {
            "success": False,
            "message": "New password must contain at least one uppercase letter."
        }


    if not any(
        character.isdigit()
        for character in new_password
    ):

        return {
            "success": False,
            "message": "New password must contain at least one number."
        }

    # ------------------------------------------------------
    # Prevent same password
    # ------------------------------------------------------

    if check_password_hash(
        auth.get("password_hash", ""),
        new_password
    ):

        return {
            "success": False,
            "message": "New password must be different from the current password."
        }

    # ------------------------------------------------------
    # Generate secure password hash
    # ------------------------------------------------------

    new_hash = generate_password_hash(
        new_password
    )

    # ------------------------------------------------------
    # Save new credentials
    # ------------------------------------------------------

    save_auth(
        auth.get("username"),
        new_hash
    )

    return {
        "success": True,
        "message": "Password changed successfully."
    }


# ==========================================================
# LOGIN REQUIRED DECORATOR
# ==========================================================

def login_required(view):

    @wraps(view)
    def wrapped(*args, **kwargs):

        if not session.get("admin_logged_in"):

            return redirect(
                url_for(
                    "main.login",
                    next=request.path
                )
            )

        return view(*args, **kwargs)

    return wrapped