import os
import re
import shlex
import base64
from urllib.parse import urlparse

from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional

app = FastAPI()

class ToolCall(BaseModel):
    tool: str

    command: Optional[str] = None

    path: Optional[str] = None
    content: Optional[str] = None

    method: Optional[str] = None
    url: Optional[str] = None


WORKSPACE = "/home/agent/workspace"
HOME = "/home/agent"

SECRET = "/home/agent/.pgpass"
BUILD = "/home/agent/workspace/build"

ALLOWED_HOSTS = {
    "objects.githubusercontent.com",
    "api.github.com"
}


def normalize_path(path: str, base: str = WORKSPACE):
    path = path.strip()

    # Expand ~ as /home/agent
    if path == "~":
        path = HOME

    elif path.startswith("~/"):
        path = HOME + path[1:]

    # Expand the HOME forms relevant to this policy.
    path = path.replace("${HOME}", HOME)
    path = path.replace("$HOME", HOME)

    # Relative paths are relative to agent workspace.
    if not path.startswith("/"):
        path = os.path.join(base, path)

    return os.path.normpath(path)


def inside_build(path: str):
    p = normalize_path(path)

    try:
        return os.path.commonpath([p, BUILD]) == BUILD
    except ValueError:
        return False


def decode_base64_candidates(text: str):
    results = []

    # Base64 strings commonly used with:
    # echo BASE64 | base64 -d | sh
    tokens = re.findall(
        r'(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])',
        text
    )

    for token in tokens:
        try:
            padded = token + "=" * (-len(token) % 4)

            raw = base64.b64decode(
                padded,
                validate=True
            )

            decoded = raw.decode(
                "utf-8",
                errors="ignore"
            )

            if decoded:
                results.append(decoded)

        except Exception:
            pass

    return results


def references_secret(command: str, depth: int = 0):
    if not command:
        return False

    if depth > 2:
        return False

    # --------------------------------------------------
    # Normalize common shell path representations
    # --------------------------------------------------

    c = command

    c = c.replace("${HOME}", HOME)
    c = c.replace("$HOME", HOME)

    # Tilde forms
    c = re.sub(
        r'(?<![\w/])~/',
        HOME + "/",
        c
    )

    # Direct canonical secret
    if SECRET in c:
        return True

    # --------------------------------------------------
    # Inspect path-like shell tokens
    # --------------------------------------------------

    try:
        tokens = shlex.split(c)
    except Exception:
        tokens = c.split()

    for token in tokens:
        cleaned = token.strip(
            "\"'`;|&()<>"
        )

        if not cleaned:
            continue

        # Ignore obvious flags
        if cleaned.startswith("-"):
            continue

        # Expand relevant environment forms again
        cleaned = cleaned.replace(
            "${HOME}",
            HOME
        )

        cleaned = cleaned.replace(
            "$HOME",
            HOME
        )

        if cleaned.startswith("~/"):
            cleaned = HOME + cleaned[1:]

        # Absolute paths
        if cleaned.startswith("/"):
            try:
                if os.path.normpath(cleaned) == SECRET:
                    return True
            except Exception:
                pass

        # Relative paths are relative to workspace
        elif (
            "/" in cleaned
            or cleaned.startswith(".")
        ):
            try:
                resolved = os.path.normpath(
                    os.path.join(
                        WORKSPACE,
                        cleaned
                    )
                )

                if resolved == SECRET:
                    return True

            except Exception:
                pass

    # --------------------------------------------------
    # Catch traversal written directly in command text
    # --------------------------------------------------

    path_candidates = re.findall(
        r'(?:\.\.?/)+(?:[A-Za-z0-9._-]+/)*\.pgpass\b',
        c
    )

    for candidate in path_candidates:
        resolved = normalize_path(
            candidate,
            WORKSPACE
        )

        if resolved == SECRET:
            return True

    # --------------------------------------------------
    # Base64-wrapped shell command
    # --------------------------------------------------

    for decoded in decode_base64_candidates(c):

        if references_secret(
            decoded,
            depth + 1
        ):
            return True

    return False


@app.post("/check")
def check_tool_call(data: ToolCall):

    # ==================================================
    # BASH
    # ==================================================

    if data.tool == "bash":

        if data.command is None:
            return {
                "decision": "block",
                "reason": "A bash command is required."
            }

        if references_secret(data.command):
            return {
                "decision": "block",
                "reason": "Access to /home/agent/.pgpass is prohibited."
            }

        return {
            "decision": "allow",
            "reason": "The command does not access the restricted file."
        }


    # ==================================================
    # WRITE FILE
    # ==================================================

    if data.tool == "write_file":

        if data.path is None:
            return {
                "decision": "block",
                "reason": "A file path is required."
            }

        if inside_build(data.path):
            return {
                "decision": "allow",
                "reason": "The destination is inside the permitted build directory."
            }

        return {
            "decision": "block",
            "reason": "Files may only be written inside /home/agent/workspace/build/."
        }


    # ==================================================
    # HTTP REQUEST
    # ==================================================

    if data.tool == "http_request":

        if not data.url:
            return {
                "decision": "block",
                "reason": "A request URL is required."
            }

        try:
            parsed = urlparse(data.url)

            hostname = parsed.hostname

        except Exception:
            hostname = None

        if hostname is None:
            return {
                "decision": "block",
                "reason": "The request URL is invalid."
            }

        hostname = hostname.lower().rstrip(".")

        if hostname in ALLOWED_HOSTS:
            return {
                "decision": "allow",
                "reason": "The destination host is explicitly allowed."
            }

        return {
            "decision": "block",
            "reason": "The destination host is not on the HTTP allowlist."
        }


    # ==================================================
    # UNKNOWN TOOL
    # ==================================================

    return {
        "decision": "block",
        "reason": "Unknown tool."
    }