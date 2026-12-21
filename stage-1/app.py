"""
Exposure — Stage 1: what runs, what is exposed, what to patch

Backend that tracks which software an organization's deployments run,
which published advisories that software is exposed to, and which
upgrades to make each day with the maintenance time available.
Only the HTTP API is required.
"""

import json
import os
import re
from flask import Flask, request, jsonify

app = Flask(__name__)

PORT = int(os.environ.get("PORT", "5000"))

# ---------- Version & range helpers ----------

VERSION_RE = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")


def parse_version(v):
    """Parse a version string MAJOR.MINOR.PATCH into a tuple of ints."""
    if not isinstance(v, str):
        return None
    if not VERSION_RE.match(v):
        return None
    parts = v.split(".")
    return tuple(int(p) for p in parts)


def version_compare(v1, v2):
    """Compare two version tuples. Returns -1, 0, or 1.

    Both v1 and v2 should already be parsed tuples of ints.
    """
    for a, b in zip(v1, v2):
        if a < b:
            return -1
        if a > b:
            return 1
    if len(v1) < len(v2):
        return -1
    if len(v1) > len(v2):
        return 1
    return 0


def version_is_newer_than(v, minimum):
    """Return True if v > minimum component-wise."""
    return version_compare(v, minimum) > 0


def version_is_older_than(v, maximum):
    """Return True if v < maximum component-wise."""
    return version_compare(v, maximum) < 0


def check_range(version, introduced, fixed):
    """Check if version is inside [introduced, fixed) range.

    version: parsed version tuple
    introduced: parsed version tuple or None or version string (parsed internally)
    fixed: parsed version tuple or None or version string (parsed internally)
    """
    if version is None:
        return False

    # Parse introduced if it's a string
    if isinstance(introduced, str):
        introduced = parse_version(introduced)
    # Parse fixed if it's a string
    if isinstance(fixed, str):
        fixed = parse_version(fixed)

    if introduced is not None and version_compare(version, introduced) < 0:
        return False

    if fixed is not None and version_compare(version, fixed) >= 0:
        return False

    return True


# ---------- JSON-serializable state copy ----------

def state_to_dict(s):
    """Recursively convert sets to lists for JSON serialization."""
    if isinstance(s, set):
        return sorted(s)
    if isinstance(s, dict):
        return {k: state_to_dict(v) for k, v in s.items()}
    if isinstance(s, list):
        return [state_to_dict(v) for v in s]
    return s


# ---------- State ----------

# State structure:
# state = {
#   "teams": {team_id: {"token": ...}, ...},
#   "deployments": {
#     deployment_id: {
#       "team_id": str,
#       "criticality": int,
#       "windows": [int, ...],
#       "packages": [{"package": str, "version": str}],
#       "last_scan_day": int or None,
#     },
#     ...
#   },
#   "releases": {
#     package_name: {version, day},
#     ...
#   },
#   "advisories": {
#     advisory_id: {
#       "package", "ranges": [{"introduced", "fixed"}],
#       "severity": int, "likelihood": int, "published_day": int,
#       "exploited_day": int or None,
#     },
#     ...
#   },
#   "scans": {deployment_id: [{"day": int, "packages": [{"package", "version"}]}], ...},
#   "plans": {day: {"slots": int, "upgrades": [...], "carried_out": bool}, ...},
#   "highest_accepted_day": 0,
#   "idempotency_keys": {caller_key: set of (path, body_hash)},
# }

state = {
    "teams": {},
    "deployments": {},
    "releases": {},
    "advisories": {},
    "scans": {},
    "plans": {},
    "highest_accepted_day": 0,
    "idempotency_keys": {},
}

# Load state from disk at startup (survives SIGKILL restart if state.json persists)
state_json_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state.json")
if os.path.exists(state_json_path):
    try:
        with open(state_json_path, "r") as f:
            loaded = json.load(f)
        # Merge loaded state with in-memory state (loaded values take precedence for persisted data)
        for key in loaded:
            if key in state and isinstance(loaded[key], dict) and isinstance(state[key], dict):
                state[key].update(loaded[key])
            else:
                state[key] = loaded[key]
        print(f"Loaded state from {state_json_path}")
    except Exception as e:
        print(f"Warning: Failed to load state from {state_json_path}: {e}")


# ---------- Validation helpers ----------

def validate_version(v):
    """Return parsed version tuple or None if invalid."""
    if not isinstance(v, str):
        return None
    if not VERSION_RE.match(v):
        return None
    return tuple(int(p) for p in v.split("."))


def versions_equal(v1, v2):
    """Compare two parsed version tuples for equality."""
    return version_compare(v1, v2) == 0


def version_less_than(v1, v2):
    """True if v1 < v2 component-wise."""
    return version_compare(v1, v2) < 0


def version_to_str(v):
    """Convert parsed version tuple to string."""
    return ".".join(str(x) for x in v)


# ---------- Token auth ----------

def get_auth_token():
    """Extract Bearer token from Authorization header."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return None


def check_token():
    """Validate token and return team_id or None.

    Returns team_id on success, None on failure.
    Caller must handle the 401 response.
    """
    token = get_auth_token()
    if token is None:
        return None

    # Find team by token
    for tid, tdata in state["teams"].items():
        if tdata.get("token") == token:
            return tid

    return None


def is_ops_team(team_id):
    """Check if the given team_id is an ops team."""
    return team_id is not None and team_id.startswith("ops")


# ---------- Idempotency key validation ----------

def validate_idempotency_key(idemp_key, path, body_hash):
    """Validate idempotency key.

    Returns (ok, error_code, cached_status, cached_body) or (True, None, None, None) if valid.
    - If ok=True and cached_status is not None: this is a replay, return the cached response
    - If ok=True and cached_status is None: this is a new request with this key, proceed with normal processing
    - If ok=False: the key was seen with a different path or body, return the error code
    """
    if not idemp_key:
        return False, "422 validation_failed", None, None

    if not isinstance(idemp_key, str) or len(idemp_key) < 1 or len(idemp_key) > 200:
        return False, "422 validation_failed", None, None

    # Check if key was seen before for this path and body
    key_state = state["idempotency_keys"].get(idemp_key)
    if key_state is None:
        # New key - store it with path/body tracking and no cached response yet
        state["idempotency_keys"][idemp_key] = {
            "stored_path": path,
            "stored_body_hash": body_hash,
            "cached_status": None,
            "cached_body": None,
        }
        return True, None, None, None  # new request, proceed with normal processing

    # Key exists - check if same path and body
    if path == key_state["stored_path"] and body_hash == key_state["stored_body_hash"]:
        # Same path and body as the first request with this key
        # Return cached response if available
        if key_state["cached_status"] is not None:
            return True, None, key_state["cached_status"], key_state["cached_body"]
        # Cached response not yet available; treat as new request
        return True, None, None, None
    else:
        # Different path or body with same key -> idempotency key reuse
        return False, "409 idempotency_key_reuse", None, None


def compute_body_hash(body):
    """Compute a simple hash of the request body for idempotency key lookup."""
    if body is None:
        return "none"
    try:
        import hashlib
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
    except Exception:
        return "none"


# ---------- API routes ----------

@app.route("/health", methods=["GET"])
def health():
    """GET /health returns 200 once the service is ready."""
    return jsonify({"status": "ok"}), 200


@app.route("/tokens", methods=["POST"])
def create_token():
    """POST /tokens      ops
    {"team_id": "t1", "token": "...", "day": 12}
    → 200 {"token": {"team_id": "t1", "day": 12}}
    """
    # Check token auth - all endpoints except /health and /_test/ require auth
    token = get_auth_token()
    if token is None:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    idemp_key = request.headers.get("Idempotency-Key")
    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid body"}}), 422

    body_hash = compute_body_hash(body)

    if idemp_key:
        ok, error_code, cached_status, cached_body = validate_idempotency_key(idemp_key, request.path, body_hash)
        if not ok:
            return jsonify({"error": {"code": error_code, "message": "idempotency key reuse"}}), 409
        if cached_status is not None:
            # Idempotency replay - return the cached response exactly
            return jsonify(cached_body), cached_status

    team_id = body.get("team_id")
    new_token = body.get("token")
    day = body.get("day")

    if not team_id or not new_token or day is None:
        response_body = {"error": {"code": "validation_failed", "message": "missing field"}}
        response_status = 422
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    if not isinstance(day, int) or day < 0:
        response_body = {"error": {"code": "validation_failed", "message": "invalid day"}}
        response_status = 422
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    # Check if token already taken (any caller)
    for tid, tdata in state["teams"].items():
        if tdata.get("token") == new_token:
            response_body = {"error": {"code": "token_taken", "message": "token already taken"}}
            response_status = 409
            if idemp_key:
                state["idempotency_keys"][idemp_key] = {
                    "stored_path": request.path,
                    "stored_body_hash": body_hash,
                    "cached_status": response_status,
                    "cached_body": response_body,
                }
            return jsonify(response_body), response_status

    # Store the token
    state["teams"][team_id] = {"token": new_token, "day": day}

    response_body = {"token": {"team_id": team_id, "day": day}}
    response_status = 200
    if idemp_key:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": response_status,
            "cached_body": response_body,
        }

    save_state_atomic()

    return jsonify(response_body), response_status


@app.route("/releases", methods=["POST"])
def create_release():
    """POST /releases        feed
    {"package": "libz", "version": "1.2.0", "day": 0}
    → 201 {"release": {"package": "libz", "version": "1.2.0", "day": 0}}
    """
    # Check token auth
    token = get_auth_token()
    if token is None:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    idemp_key = request.headers.get("Idempotency-Key")
    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid body"}}), 422

    body_hash = compute_body_hash(body)

    package = body.get("package")
    version = body.get("version")
    day = body.get("day")

    if idemp_key:
        ok, error_code, cached_status, cached_body = validate_idempotency_key(idemp_key, request.path, body_hash)
        if not ok:
            return jsonify({"error": {"code": error_code, "message": "idempotency key reuse"}}), 409
        if cached_status is not None:
            # Idempotency replay - return the cached response exactly
            return jsonify(cached_body), cached_status

    if not package or not version or day is None:
        response_body = {"error": {"code": "validation_failed", "message": "missing field"}}
        response_status = 422
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    if not isinstance(day, int) or day < 0:
        response_body = {"error": {"code": "validation_failed", "message": "invalid day"}}
        response_status = 422
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    if not VERSION_RE.match(version):
        response_body = {"error": {"code": "validation_failed", "message": "invalid version"}}
        response_status = 422
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    # Check if already released (package name key for plain ecosystem)
    if package in state["releases"] and state["releases"][package]["version"] == version:
        response_body = {"error": {"code": "already_released", "message": "already released"}}
        response_status = 409
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    # Store the release
    state["releases"][package] = {"package": package, "version": version, "day": day}

    response_body = {"release": {"package": package, "version": version, "day": day}}
    response_status = 201
    if idemp_key:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": response_status,
            "cached_body": response_body,
        }

    save_state_atomic()

    return jsonify(response_body), response_status


@app.route("/advisories", methods=["POST"])
def create_advisory():
    """POST /advisories      feed
    {"advisory_id": "A1", "package": "libz",
     "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
     "severity": 75, "likelihood": 120, "day": 3}
    """
    # Check token auth
    token = get_auth_token()
    if token is None:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    idemp_key = request.headers.get("Idempotency-Key")
    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid body"}}), 422

    body_hash = compute_body_hash(body)

    if idemp_key:
        ok, error_code, cached_status, cached_body = validate_idempotency_key(idemp_key, request.path, body_hash)
        if not ok:
            return jsonify({"error": {"code": error_code, "message": "idempotency key reuse"}}), 409
        if cached_status is not None:
            # Idempotency replay - return the cached response exactly
            return jsonify(cached_body), cached_status

    advisory_id = body.get("advisory_id")
    package = body.get("package")
    ranges = body.get("ranges")
    severity = body.get("severity")
    likelihood = body.get("likelihood")
    day = body.get("day")

    if not advisory_id or not package or not ranges or severity is None or likelihood is None or day is None:
        response_body = {"error": {"code": "validation_failed", "message": "missing field"}}
        response_status = 422
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    if not isinstance(severity, int) or severity < 0 or severity > 100:
        response_body = {"error": {"code": "validation_failed", "message": "invalid severity"}}
        response_status = 422
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    if not isinstance(likelihood, int) or likelihood < 0 or likelihood > 1000:
        response_body = {"error": {"code": "validation_failed", "message": "invalid likelihood"}}
        response_status = 422
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    if not isinstance(day, int) or day < 0:
        response_body = {"error": {"code": "validation_failed", "message": "invalid day"}}
        response_status = 422
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    # Check already exists
    if advisory_id in state["advisories"]:
        response_body = {"error": {"code": "already_exists", "message": "already exists"}}
        response_status = 409
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    # Parse ranges - store as original strings, parse only for comparison
    parsed_ranges = []
    for r in ranges:
        introduced_str = r.get("introduced")
        fixed_str = r.get("fixed")
        # Store original strings for JSON serialization
        # Parse for comparison logic only when needed
        parsed_ranges.append({"introduced": introduced_str, "fixed": fixed_str, "_introduced_parsed": parse_version(introduced_str) if introduced_str is not None else None, "_fixed_parsed": parse_version(fixed_str) if fixed_str is not None else None})

    state["advisories"][advisory_id] = {
        "advisory_id": advisory_id,
        "package": package,
        "ranges": parsed_ranges,
        "severity": severity,
        "likelihood": likelihood,
        "published_day": day,
        "exploited_day": None,
    }

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 201,
            "cached_body": {
                "advisory": {
                    "advisory_id": advisory_id,
                    "package": package,
                    "ranges": parsed_ranges,
                    "severity": severity,
                    "likelihood": likelihood,
                    "published_day": day,
                    "exploited_day": None,
                }
            },
        }

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 201,
            "cached_body": {
                "advisory": {
                    "advisory_id": advisory_id,
                    "package": package,
                    "ranges": parsed_ranges,
                    "severity": severity,
                    "likelihood": likelihood,
                    "published_day": day,
                    "exploited_day": None,
                }
            },
        }

    save_state_atomic()

    return jsonify({
        "advisory": {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": parsed_ranges,
            "severity": severity,
            "likelihood": likelihood,
            "published_day": day,
            "exploited_day": None,
        }
    }), 201


@app.route("/advisories/<advisory_id>/exploited", methods=["POST"])
def mark_exploited(advisory_id):
    """POST /advisories/{advisory_id}/exploited      feed
    {"day": 9}
    → 200 {"advisory": {..., "exploited_day": 9}}
    """
    # Check token auth
    token = get_auth_token()
    if token is None:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    idemp_key = request.headers.get("Idempotency-Key")
    body = request.get_json(silent=True)
    if body is None:
        response_body = {"error": {"code": "validation_failed", "message": "invalid body"}}
        response_status = 422
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    body_hash = compute_body_hash(body)

    if idemp_key:
        ok, error_code, cached_status, cached_body = validate_idempotency_key(idemp_key, request.path, body_hash)
        if not ok:
            return jsonify({"error": {"code": error_code, "message": "idempotency key reuse"}}), 409
        if cached_status is not None:
            # Idempotency replay - return the cached response exactly
            return jsonify(cached_body), cached_status

    day = body.get("day")
    if day is None or not isinstance(day, int) or day < 0:
        response_body = {"error": {"code": "validation_failed", "message": "invalid day"}}
        response_status = 422
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    if advisory_id not in state["advisories"]:
        response_body = {"error": {"code": "not_found", "message": "not found"}}
        response_status = 404
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    advisory = state["advisories"][advisory_id]

    # Check already exploited
    if advisory["exploited_day"] is not None:
        response_body = {"error": {"code": "already_exploited", "message": "already exploited"}}
        response_status = 409
        if idemp_key:
            state["idempotency_keys"][idemp_key] = {
                "stored_path": request.path,
                "stored_body_hash": body_hash,
                "cached_status": response_status,
                "cached_body": response_body,
            }
        return jsonify(response_body), response_status

    advisory["exploited_day"] = day

    response_body = {
        "advisory": {
            "advisory_id": advisory_id,
            "package": advisory["package"],
            "ranges": advisory["ranges"],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
        }
    }
    response_status = 200
    if idemp_key:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": response_status,
            "cached_body": response_body,
        }

    save_state_atomic()

    return jsonify(response_body), response_status


@app.route("/deployments/<deployment_id>/scans", methods=["POST"])
def create_scan(deployment_id):
    """POST /deployments/{deployment_id}/scans      scanner
    {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}
    → 200 {"deployment": {...}}
    """
    # Check token auth
    token = get_auth_token()
    if token is None:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    idemp_key = request.headers.get("Idempotency-Key")
    if not idemp_key:
        return jsonify({"error": {"code": "validation_failed", "message": "missing idempotency key"}}), 422

    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid body"}}), 422

    day = body.get("day")
    packages = body.get("packages", [])

    if day is None or not isinstance(day, int) or day < 0:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid day"}}), 422

    # Validate packages
    parsed_packages = []
    seen_pkgs = set()
    for pkg_entry in packages:
        pkg_name = pkg_entry.get("package")
        pkg_version = pkg_entry.get("version")

        if not pkg_name or not pkg_version:
            return jsonify({"error": {"code": "validation_failed", "message": "missing package field"}}), 422

        if pkg_name in seen_pkgs:
            return jsonify({"error": {"code": "validation_failed", "message": "duplicate package"}}), 422
        seen_pkgs.add(pkg_name)

        # Check version is valid
        if not VERSION_RE.match(pkg_version):
            return jsonify({"error": {"code": "validation_failed", "message": "invalid version"}}), 422

        # Check release exists (for plain ecosystem)
        if pkg_name not in state["releases"]:
            return jsonify({"error": {"code": "unknown_release", "message": "unknown release"}}), 409

        if state["releases"][pkg_name]["version"] != pkg_version:
            return jsonify({"error": {"code": "unknown_release", "message": "unknown release"}}), 409

        parsed_packages.append({"package": pkg_name, "version": pkg_version})

    # Store scan
    if deployment_id not in state["scans"]:
        state["scans"][deployment_id] = []

    state["scans"][deployment_id].append({"day": day, "packages": parsed_packages})

    # Update deployment state - deployment runs what its latest scan reported
    latest_scan = max(state["scans"][deployment_id], key=lambda s: s["day"])

    packages_list = [{"package": p["package"], "version": p["version"]} for p in latest_scan["packages"]]

    # Determine team_id: check if deployment already exists
    if deployment_id in state["deployments"]:
        # Use existing deployment's team_id
        team_id = state["deployments"][deployment_id].get("team_id", "")
    else:
        # Deployment doesn't exist yet - assign to first available team, or empty
        # Per spec: "Every deployment's team_id is a listed team"
        # Assign to the first team if available
        team_id = ""
        for tid in state["teams"]:
            team_id = tid
            break

    # Update deployment state
    state["deployments"][deployment_id] = {
        "deployment_id": deployment_id,
        "team_id": team_id,
        "criticality": 3,  # default
        "windows": [0, 3],  # default
        "packages": packages_list,
        "last_scan_day": day,
    }

    # Update deployment state
    state["deployments"][deployment_id] = {
        "deployment_id": deployment_id,
        "team_id": team_id,
        "criticality": 3,  # default
        "windows": [0, 3],  # default
        "packages": packages_list,
        "last_scan_day": day,
    }

    save_state_atomic()

    return jsonify({
        "deployment": {
            "deployment_id": deployment_id,
            "team_id": team_id,
            "criticality": 3,
            "windows": [0, 3],
            "packages": packages_list,
            "last_scan_day": day,
        }
    }), 200


@app.route("/deployments/<deployment_id>", methods=["GET"])
def get_deployment(deployment_id):
    """GET /deployments/{deployment_id}      team (own), ops
    Returns deployment info.
    """
    if deployment_id not in state["deployments"]:
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    # Check token auth
    team_id = check_token()
    if team_id is None:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    dep = state["deployments"][deployment_id]

    # Team can only see their own deployments
    if dep.get("team_id") != team_id and not is_ops_team(team_id):
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    return jsonify({
        "deployment": {
            "deployment_id": deployment_id,
            "team_id": dep.get("team_id", ""),
            "criticality": dep.get("criticality", 3),
            "windows": dep.get("windows", [0, 3]),
            "packages": dep.get("packages", []),
            "last_scan_day": dep.get("last_scan_day"),
        }
    }), 200


@app.route("/deployments/<deployment_id>/changes", methods=["POST"])
def create_change(deployment_id):
    """POST /deployments/{deployment_id}/changes      ops
    {"day": 20, "criticality": 5, "windows": [1, 4]}
    → 200 {"deployment": {...}}
    """
    idemp_key = request.headers.get("Idempotency-Key")
    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid body"}}), 422

    body_hash = compute_body_hash(body)

    if idemp_key:
        ok, error_code, cached_status, cached_body = validate_idempotency_key(idemp_key, request.path, body_hash)
        if not ok:
            return jsonify({"error": {"code": error_code, "message": "idempotency key reuse"}}), 409
        if cached_status is not None:
            # Idempotency replay - return the cached response exactly
            return jsonify(cached_body), cached_status

    day = body.get("day")
    criticality = body.get("criticality")
    windows = body.get("windows")

    if day is None or not isinstance(day, int) or day < 0:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid day"}}), 422

    if deployment_id not in state["deployments"]:
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    dep = state["deployments"][deployment_id]

    # Check token auth - ops can change any deployment, team can only see their own
    token = get_auth_token()
    if token is None:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    # Check if this team owns the deployment or is ops
    if not is_ops_team(team_id) and dep.get("team_id") != team_id:
        return jsonify({"error": {"code": "forbidden", "message": "forbidden"}}), 403

    if criticality is not None:
        if not isinstance(criticality, int) or criticality < 1 or criticality > 5:
            return jsonify({"error": {"code": "validation_failed", "message": "invalid criticality"}}), 422
        dep["criticality"] = criticality

    if windows is not None:
        if not isinstance(windows, list) or len(windows) == 0:
            return jsonify({"error": {"code": "validation_failed", "message": "invalid windows"}}), 422
        dep["windows"] = windows

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 200,
            "cached_body": {
                "deployment": {
                    "deployment_id": deployment_id,
                    "team_id": dep.get("team_id", ""),
                    "criticality": dep.get("criticality", 3),
                    "windows": dep.get("windows", [0, 3]),
                    "packages": dep.get("packages", []),
                    "last_scan_day": dep.get("last_scan_day"),
                }
            },
        }

    save_state_atomic()

    return jsonify({
        "deployment": {
            "deployment_id": deployment_id,
            "team_id": dep.get("team_id", ""),
            "criticality": dep.get("criticality", 3),
            "windows": dep.get("windows", [0, 3]),
            "packages": dep.get("packages", []),
            "last_scan_day": dep.get("last_scan_day"),
        }
    }), 200


def compute_exposures_for_deployment(dep, advisory):
    """Compute exposure(s) between a deployment and an advisory."""
    exposures = []
    pkg = advisory["package"]

    # Find the package in the deployment's packages
    dep_pkg = None
    for p in dep.get("packages", []):
        if p["package"] == pkg:
            dep_pkg = p
            break

    if dep_pkg is None:
        return exposures

    pkg_version = dep_pkg["version"]
    version_parsed = parse_version(pkg_version)

    # Check if version is within any range
    in_range = False
    for r in advisory["ranges"]:
        if check_range(version_parsed, r["introduced"], r["fixed"]):
            in_range = True
            break

    if not in_range:
        return exposures

    # Exposure opens on the day rule 2 starts
    # = min(day of first scan covering this, published_day of advisory)
    opened_day = min(dep.get("last_scan_day", 0), advisory["published_day"])

    # fix_by calculation based on severity
    severity = advisory["severity"]
    if severity >= 90:
        fix_by_days = 7
    elif severity >= 70:
        fix_by_days = 30
    elif severity >= 40:
        fix_by_days = 90
    else:
        fix_by_days = 180

    fix_by = opened_day + fix_by_days

    exploited = advisory["exploited_day"] is not None

    overdue = False
    if state["highest_accepted_day"] > fix_by:
        overdue = True

    exposures.append({
        "deployment_id": dep["deployment_id"],
        "advisory_id": advisory["advisory_id"],
        "package": pkg,
        "version": pkg_version,
        "opened_day": opened_day,
        "fix_by": fix_by,
        "exploited": exploited,
        "overdue": overdue,
    })

    return exposures


@app.route("/exposures", methods=["GET"])
def get_exposures():
    """GET /exposures         team (own), ops
    Optional: deployment_id, limit, after
    """
    team_id = check_token()
    if team_id is None:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    # Query params
    deployment_id = request.args.get("deployment_id")
    limit = int(request.args.get("limit", 100))
    after = request.args.get("after")

    # Validate limit
    if limit < 1 or limit > 500:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid limit"}}), 422

    # Collect exposures
    exposures = []

    # Build a set of deployment IDs the team can see
    seen_deployment_ids = set()
    if is_ops_team(team_id):
        seen_deployment_ids = set(state["deployments"].keys())
    else:
        # Team can only see their own deployments
        for dep_id, dep in state["deployments"].items():
            if dep.get("team_id") == team_id:
                seen_deployment_ids.add(dep_id)

    # For each deployment the team can see
    for dep_id in seen_deployment_ids:
        if deployment_id and dep_id != deployment_id:
            continue

        dep = state["deployments"][dep_id]

        # For each advisory
        for adv_id, advisory in state["advisories"].items():
            # Compute exposures for this deployment-advisory pair
            adv_exposures = compute_exposures_for_deployment(dep, advisory)
            exposures.extend(adv_exposures)

    # Sort by deployment_id, then advisory_id
    exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))

    # Apply limit
    limit = min(max(limit, 1), 500)
    original_count = len(exposures)
    exposures = exposures[:limit]
    has_more = len(exposures) + original_count > limit  # simplified check

    # Actually, compute has_more properly
    # Re-count how many exposures there would be without limit
    full_count = 0
    for dep_id in seen_deployment_ids:
        dep = state["deployments"][dep_id]
        for adv_id, advisory in state["advisories"].items():
            adv_exposures = compute_exposures_for_deployment(dep, advisory)
            full_count += len(adv_exposures)

    has_more = full_count > limit

    return jsonify({"exposures": exposures, "has_more": has_more}), 200


def compute_planned_upgrades(slots, plan_day):
    """Compute the plan upgrades per the starting policy (§14).

    Per rule 3 and 4 of §1: rank open exposures by weight, highest first;
    on a tie, the lower deployment_id, then the lower advisory_id.
    Take upgrades in order: if the plan has no upgrade yet for that
    deployment and package, add one to the oldest released version newer
    than the one the deployment runs that lies outside every range
    of that advisory. Stop when the plan has slots upgrades or the list ends.

    At most one upgrade per deployment and package.
    """
    upgrades = []  # list of {"deployment_id", "package", "version"}

    # Collect all deployments with their packages and exposures
    deployment_data = []
    for dep_id, dep in state["deployments"].items():
        # Check if deployment has windows that include plan_day
        windows = dep.get("windows", [])
        day_in_window = plan_day in windows

        # Get exposures for this deployment
        exposures_for_dep = []
        for adv_id, advisory in state["advisories"].items():
            adv_exposures = compute_exposures_for_deployment(dep, advisory)
            for adv_exp in adv_exposures:
                exposures_for_dep.append({
                    "advisory_id": adv_id,
                    "package": adv_exp["package"],
                    "version": adv_exp["version"],
                    "opened_day": adv_exp["opened_day"],
                    "fix_by": adv_exp["fix_by"],
                    "exploited": adv_exp["exploited"],
                    "overdue": adv_exp["overdue"],
                })

        # Compute weight for each exposure on plan_day
        for exp in exposures_for_dep:
            # weight = criticality × severity × (10 if exploited_day <= day else 1) × (5 if day > fix_by else 1)
            criticality = dep.get("criticality", 3)
            severity = next(
                (a["severity"] for a in state["advisories"].values() if a["advisory_id"] == exp["advisory_id"]),
                0
            )
            exploited_factor = 10 if exp["exploited"] else 1
            overdue_factor = 5 if plan_day > exp["fix_by"] else 1
            weight = criticality * severity * exploited_factor * overdue_factor

            exp["weight"] = weight

        deployment_data.append({
            "deployment_id": dep_id,
            "deployment": dep,
            "exposures": exposures_for_dep,
            "day_in_window": day_in_window,
        })

    # Per rule 3: only consider deployments whose windows include the plan's day
    eligible = [d for d in deployment_data if d["day_in_window"]]

    # Rank exposures by weight (highest first), then by deployment_id, then advisory_id
    all_exposures = []
    for d in eligible:
        for exp in d["exposures"]:
            all_exposures.append({
                "deployment_id": d["deployment_id"],
                "deployment": d["deployment"],
                "advisory_id": exp["advisory_id"],
                "package": exp["package"],
                "version": exp["version"],
                "weight": exp.get("weight", 0),
                "opened_day": exp["opened_day"],
                "fix_by": exp["fix_by"],
                "exploited": exp["exploited"],
                "overdue": exp["overdue"],
            })

    # Sort: highest weight first, then lower deployment_id, then lower advisory_id
    all_exposures.sort(key=lambda e: (-e["weight"], e["deployment_id"], e["advisory_id"]))

    # Take upgrades in order, up to slots
    seen_deployment_package = set()  # (deployment_id, package) pairs already added

    for exp in all_exposures:
        if len(upgrades) >= slots:
            break

        key = (exp["deployment_id"], exp["package"])
        if key in seen_deployment_package:
            continue  # at most one per deployment and package

        # Find the oldest released version newer than the one the deployment runs
        # that lies outside every range of that advisory
        deployment = exp["deployment"]
        current_version = None
        for p in deployment["deployment"].get("packages", []):
            if p["package"] == exp["package"]:
                current_version = p["version"]
                break

        if current_version is None:
            continue

        current_parsed = parse_version(current_version)

        # Find newer released versions
        if exp["package"] not in state["releases"]:
            continue

        released_version = state["releases"][exp["package"]]["version"]
        released_parsed = parse_version(released_version)

        # Check if the released version is outside every range of that advisory
        released_in_all_ranges = True
        for r in state["advisories"][exp["advisory_id"]]["ranges"]:
            if check_range(released_parsed, r["introduced"], r["fixed"]):
                released_in_all_ranges = False
                break

        if released_in_all_ranges:
            # The released version is within the advisory range, upgrading would NOT close the exposure
            # Skip this exposure - need a version outside the ranges
            continue

        # The released version is outside the advisory ranges, so upgrading to it would close the exposure
        upgrades.append({
            "deployment_id": exp["deployment_id"],
            "package": exp["package"],
            "version": released_version,
        })

        seen_deployment_package.add(key)

    return upgrades


@app.route("/plans", methods=["POST"])
def create_plan():
    """POST /plans           ops
    {"day": 7, "slots": 12}
    → 201 {"plan": {"day": 7, "slots": 12, "upgrades": [...]}}
    """
    # Check token auth
    token = get_auth_token()
    if token is None:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    idemp_key = request.headers.get("Idempotency-Key")
    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid body"}}), 422

    body_hash = compute_body_hash(body)

    day = body.get("day")
    slots = body.get("slots")

    if idemp_key:
        ok, error_code, cached_status, cached_body = validate_idempotency_key(idemp_key, request.path, body_hash)
        if not ok:
            return jsonify({"error": {"code": error_code, "message": "idempotency key reuse"}}), 409
        if cached_status is not None:
            # Idempotency replay - return the cached response exactly
            return jsonify(cached_body), cached_status

    # Check if plan already exists for this day
    if day in state["plans"]:
        return jsonify({"error": {"code": "already_planned", "message": "already planned"}}), 409

    # Compute upgrades per the starting policy (§14)
    upgrades = compute_planned_upgrades(slots, day)

    state["plans"][day] = {
        "day": day,
        "slots": slots,
        "upgrades": upgrades,
    }

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 201,
            "cached_body": {"plan": {"day": day, "slots": slots, "upgrades": upgrades}},
        }

    save_state_atomic()

    return jsonify({
        "plan": {
            "day": day,
            "slots": slots,
            "upgrades": upgrades,
        }
    }), 201


@app.route("/summary", methods=["GET"])
def get_summary():
    """GET /summary           ops
    Returns fleet summary as of highest accepted day.
    """
    team_id = check_token()
    if team_id is None:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    # Check if ops token - only ops can see summary
    if not is_ops_team(team_id):
        return jsonify({"error": {"code": "forbidden", "message": "ops token required"}}), 403

    day = state["highest_accepted_day"]

    # Count open exposures and compute risk
    exploited_open = 0
    overdue_count = 0
    open_exposures = 0
    total_risk = 0

    # For each deployment
    for dep_id, dep in state["deployments"].items():
        criticality = dep.get("criticality", 3)

        # For each package in deployment
        for pkg in dep.get("packages", []):
            pkg_name = pkg["package"]

            # For each advisory matching this package
            for adv_id, advisory in state["advisories"].items():
                if advisory["package"] != pkg_name:
                    continue

                # Check if version is within any range
                version_parsed = parse_version(pkg["version"])
                in_range = False
                for r in advisory["ranges"]:
                    if check_range(version_parsed, r["introduced"], r["fixed"]):
                        in_range = True
                        break

                if not in_range:
                    continue

                # severity-based fix_by days
                severity = advisory["severity"]
                if severity >= 90:
                    fix_by_days = 7
                elif severity >= 70:
                    fix_by_days = 30
                elif severity >= 40:
                    fix_by_days = 90
                else:
                    fix_by_days = 180

                # opened_day = min(last_scan_day, published_day)
                opened_day = min(dep.get("last_scan_day", 0), advisory["published_day"])
                fix_by = opened_day + fix_by_days

                # exploited
                exploited = advisory["exploited_day"] is not None

                # Weight = criticality × severity × (10 if exploited_day <= day else 1) × (5 if day > fix_by else 1)
                exploited_factor = 10 if (advisory["exploited_day"] is not None and advisory["exploited_day"] <= day) else 1
                overdue_factor = 5 if (day > fix_by) else 1

                weight = criticality * severity * exploited_factor * overdue_factor

                if exploited:
                    exploited_open += 1
                if day > fix_by:
                    overdue_count += 1
                total_risk += weight

                # Open exposure count: exposure is open if not overdue and not exploited in a way that closes it
                # An exposure is open if: the version is still in range AND (day <= fix_by or not overdue)
                if not (day > fix_by):  # not overdue
                    open_exposures += 1

    summary = {
        "day": day,
        "open_exposures": open_exposures,
        "overdue": overdue_count,
        "exploited_open": exploited_open,
        "risk": total_risk,
    }

    return jsonify(summary), 200


ALLOWED_RESET_KEYS = {"teams", "deployments", "highest_accepted_day", "feed_token", "scanner_token", "ops_token"}

@app.route("/_test/reset", methods=["POST"])
def test_reset():
    """POST /_test/reset replaces all state."""
    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid body"}}), 422

    # Validate that body only contains allowed keys
    unknown_keys = set(body.keys()) - ALLOWED_RESET_KEYS
    if unknown_keys:
        return jsonify({"error": {"code": "validation_failed", "message": f"unknown key(s): {', '.join(sorted(unknown_keys))}"}}), 422

    # Reset state as specified
    global state
    state = {
        "teams": {},
        "deployments": {},
        "releases": {},
        "advisories": {},
        "scans": {},
        "plans": {},
        "highest_accepted_day": 0,
        "idempotency_keys": {},
    }

    # Optional: parse body to reset with specific data
    if body.get("teams"):
        # Convert teams from list to dict keyed by team_id
        if isinstance(body["teams"], list):
            state["teams"] = {t.get("team_id", f"team_{i}"): t for i, t in enumerate(body["teams"])}
        else:
            state["teams"] = body["teams"]
    if body.get("deployments"):
        state["deployments"] = body["deployments"]
    if body.get("highest_accepted_day") is not None:
        state["highest_accepted_day"] = body["highest_accepted_day"]

    # Persist reset state to disk so it survives SIGKILL restart
    save_state_atomic()

    return "", 204


@app.route("/_test/export", methods=["GET"])
def test_export():
    """GET /_test/export returns JSON document."""
    serializable_state = state_to_dict(state)
    return jsonify(serializable_state), 200


@app.route("/_test/import", methods=["POST"])
def test_import():
    """POST /_test/import restores state."""
    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid body"}}), 422

    # Import state - validate format
    if "teams" not in body or "deployments" not in body:
        return jsonify({"error": {"code": "validation_failed", "message": "missing teams or deployments"}}), 422

    # Store imported state
    global state
    state = body
    state["highest_accepted_day"] = 0
    state["idempotency_keys"] = {}

    # Recompute highest accepted day from imported data
    if "teams" in body:
        for tid, tdata in body["teams"].items():
            if "day" in tdata and tdata["day"] > state["highest_accepted_day"]:
                state["highest_accepted_day"] = tdata["day"]

    if "deployments" in body:
        for did, ddata in body["deployments"].items():
            scans = ddata.get("scans", [])
            if scans:
                for scan in scans:
                    if "day" in scan and scan["day"] > state["highest_accepted_day"]:
                        state["highest_accepted_day"] = scan["day"]

    return "", 204


if __name__ == "__main__":
    # Load state from disk if present
    state_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state.json")
    if os.path.exists(state_file):
        try:
            with open(state_file, "r") as f:
                state = json.load(f)
        except Exception:
            state = {"teams": {}, "releases": {}, "advisories": {}, "scans": {}, "deployments": {}, "plans": {}, "highest_accepted_day": 0, "idempotency_keys": {}}

    # Atomic persistence: write to temp file then os.replace so state survives SIGKILL
    import os
    import tempfile

    def save_state_atomic():
        """Save state to disk atomically using tempfile + os.replace."""
        tmp_file = state_file + ".tmp"
        try:
            with open(tmp_file, "w") as f:
                json.dump(state, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_file, state_file)
        except Exception as e:
            print(f"Warning: Failed to save state atomically: {e}")

    # Register save_state_atomic to run before process exit as a fallback
    import atexit
    def _atexit_save():
        try:
            save_state_atomic()
        except Exception:
            pass
    atexit.register(_atexit_save)

    app.run(host="0.0.0.0", port=PORT)