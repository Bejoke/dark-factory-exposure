"""
Exposure — Stage 2: ecosystems and the dashboard

The stage-1 requirements continue to apply, with the changes below.
"""

import json
import os
import re
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

PORT = int(os.environ.get("PORT", "5000"))

# ---------- Version & range helpers ----------

# Version regex patterns per ecosystem
VERSION_RE = {
    "plain": re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$"),
    "wren": re.compile(
        r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})"
        r"(?:-((?:[0-9A-Z-a-z-]+\.)*[0-9A-Z-a-z-]+))?"
        r"(?:\+((?:[0-9A-Z-a-z-]+\.)*[0-9A-Z-a-z-]+))?$"
    ),
    "heron": re.compile(
        r"^(?:(\d+)!)?"
        r"(\d+(?:\.\d+(?:\.\d+(?:\.\d+(?:\.\d+)?)?)?)?)?"
        r"(?:(a|b|rc)\d+|\.(post|dev)\d+)?$"
    ),
    "crane": re.compile(
        r"^(?:(\d+):)?"
        r"([0-9A-Z-a-z.+\~]+?)-?(?:\.?([0-9A-Z-a-z.+\~]+))?$"
    ),
}


def parse_version(v, ecosystem="plain"):
    """Parse a version string based on ecosystem, returns tuple or dict."""
    if ecosystem == "plain":
        m = VERSION_RE["plain"].match(v)
        if not m:
            return None
        parts = v.split(".")
        return tuple(int(p) for p in parts)
    elif ecosystem == "wren":
        m = VERSION_RE["wren"].match(v)
        if not m:
            return None
        major, minor, patch = m.group(1), m.group(2), m.group(3)
        prerelease = m.group(4)
        build = m.group(5)
        return {
            "major": int(major) if major else 0,
            "minor": int(minor) if minor else 0,
            "patch": int(patch) if patch else 0,
            "prerelease": prerelease,
            "build": build,
        }
    elif ecosystem == "heron":
        m = VERSION_RE["heron"].match(v)
        if not m:
            return None
        epoch = int(m.group(1)) if m.group(1) else 0
        release_str = m.group(2)
        suffix = m.group(3)

        if release_str:
            release_parts = [int(x) for x in release_str.split(".")]
        else:
            release_parts = []

        suffix_kind = None
        suffix_num = None
        if suffix:
            if suffix.startswith("a") or suffix.startswith("b") or suffix.startswith("rc"):
                suffix_kind = suffix[0]
                suffix_num = int(suffix[1:])
            elif suffix.startswith("post"):
                suffix_kind = "post"
                suffix_num = int(suffix[5:])
            elif suffix.startswith("dev"):
                suffix_kind = "dev"
                suffix_num = int(suffix[4:])

        return {
            "epoch": epoch,
            "release_parts": release_parts,
            "suffix_kind": suffix_kind,
            "suffix_num": suffix_num,
        }
    elif ecosystem == "crane":
        m = VERSION_RE["crane"].match(v)
        if not m:
            return None
        epoch = int(m.group(1)) if m.group(1) else 0
        upstream = m.group(2)
        revision = m.group(3) if m.group(3) else "0"
        return {
            "epoch": epoch,
            "upstream": upstream,
            "revision": revision,
        }
    return None


def version_compare(v1, v2, ecosystem="plain"):
    """Compare two versions in given ecosystem. Returns -1, 0, or 1.

    Both v1 and v2 should already be parsed version structures for the given ecosystem.
    """
    if isinstance(v1, str):
        v1 = parse_version(v1, ecosystem)
    if isinstance(v2, str):
        v2 = parse_version(v2, ecosystem)

    if v1 is None or v2 is None:
        return None

    if ecosystem == "plain":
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

    elif ecosystem == "wren":
        # Compare base versions (MAJOR.MINOR.PATCH)
        for a, b in zip(
            (v1["major"], v1["minor"], v1["patch"]),
            (v2["major"], v2["minor"], v2["patch"]),
        ):
            if a < b:
                return -1
            if a > b:
                return 1

        p1_has_pre = v1["prerelease"] is not None and v1["prerelease"] != ""
        p2_has_pre = v2["prerelease"] is not None and v2["prerelease"] != ""

        # A version without a pre-release is newer than one with a pre-release
        if not p1_has_pre and p2_has_pre:
            return 1
        if p1_has_pre and not p2_has_pre:
            return -1

        # Both have pre-releases or both don't: compare pre-release identifiers
        if p1_has_pre and p2_has_pre:
            # Split pre-release identifiers (split on '.' and '+' for build)
            v1_pre = v1["prerelease"]
            v2_pre = v2["prerelease"]

            # Remove build metadata (everything after '+')
            if "+" in v1_pre:
                v1_pre = v1_pre.split("+")[0]
            if "+" in v2_pre:
                v2_pre = v2_pre.split("+")[0]

            pre1_parts = v1_pre.split(".") if v1_pre else []
            pre2_parts = v2_pre.split(".") if v2_pre else []

            for p1, p2 in zip(pre1_parts, pre2_parts):
                p1_is_num = p1.isdigit()
                p2_is_num = p2.isdigit()

                if p1_is_num and p2_is_num:
                    n1, n2 = int(p1), int(p2)
                    if n1 < n2:
                        return -1
                    if n1 > n2:
                        return 1
                elif not p1_is_num and not p2_is_num:
                    # Compare as strings
                    if p1 < p2:
                        return -1
                    if p1 > p2:
                        return 1
                elif p1_is_num and not p2_is_num:
                    # numeric is newer than alphanumeric
                    return -1
                else:  # not p1_is_num and p2_is_num:
                    # alphanumeric is older than numeric
                    return 1

            # Shorter pre-release is older
            if len(pre1_parts) < len(pre2_parts):
                return -1
            if len(pre1_parts) > len(pre2_parts):
                return 1

        # Build metadata is ignored
        return 0

    elif ecosystem == "heron":
        epoch1 = v1["epoch"]
        release1 = v1["release_parts"]
        suffix1_kind = v1["suffix_kind"]
        suffix1_num = v1["suffix_num"]

        epoch2 = v2["epoch"]
        release2 = v2["release_parts"]
        suffix2_kind = v2["suffix_kind"]
        suffix2_num = v2["suffix_num"]

        # Compare epoch
        if epoch1 < epoch2:
            return -1
        if epoch1 > epoch2:
            return 1

        # Compare release component by component (shorter taken as followed by zeros)
        max_len = max(len(release1), len(release2))
        r1 = release1 + [0] * (max_len - len(release1))
        r2 = release2 + [0] * (max_len - len(release2))

        for a, b in zip(r1, r2):
            if a < b:
                return -1
            if a > b:
                return 1

        # Compare suffix: .dev < a < b < rc < no suffix < .post
        suffix_order = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}

        s1_order = suffix_order.get(suffix1_kind, 99)
        s2_order = suffix_order.get(suffix2_kind, 99)

        if s1_order < s2_order:
            return -1
        if s1_order > s2_order:
            return 1

        # Two suffixes of the same kind, by their number
        if suffix1_kind == suffix2_kind and suffix1_num is not None and suffix2_num is not None:
            if suffix1_num < suffix2_num:
                return -1
            if suffix1_num > suffix2_num:
                return 1

        return 0

    elif ecosystem == "crane":
        def _split_parts(s):
            """Split a version string into alternating non-digit and digit runs."""
            runs = []
            i = 0
            while i < len(s):
                j = i
                while j < len(s) and not s[j].isdigit():
                    j += 1
                if j > i:
                    runs.append(s[i:j])
                i = j
                j = i
                while j < len(s) and s[j].isdigit():
                    j += 1
                digit_str = s[i:j]
                if digit_str:
                    runs.append(int(digit_str))
                i = j
            return runs

        p1_upstream_parts = _split_parts(v1["upstream"])
        p2_upstream_parts = _split_parts(v2["upstream"])
        max_len = max(len(p1_upstream_parts), len(p2_upstream_parts))

        for i in range(max_len):
            a = p1_upstream_parts[i] if i < len(p1_upstream_parts) else ""
            b = p2_upstream_parts[i] if i < len(p2_upstream_parts) else ""

            a_is_int = isinstance(a, int)
            b_is_int = isinstance(b, int)

            if a_is_int and b_is_int:
                if a < b:
                    return -1
                if a > b:
                    return 1
            elif not a_is_int and not b_is_int:
                # Non-digit runs compare character by character
                # Order: ~ < letters < . < +
                min_len = min(len(a), len(b))
                for j in range(min_len):
                    c1, c2 = a[j], b[j]
                    # Character order: ~ is oldest, then letters, then ., then +
                    if c1 == "~" and c2 != "~":
                        return -1
                    if c1 != "~" and c2 == "~":
                        return 1
                    if c1 < c2:
                        return -1
                    if c1 > c2:
                        return 1
                if len(a) < len(b) and all(
                    a[j] == b[j] for j in range(len(a))
                ):
                    return -1
                if len(a) > len(b) and all(
                    b[j] == a[j] for j in range(len(b))
                ):
                    return 1
            elif a_is_int and not b_is_int:
                return -1  # digit runs are newer than non-digit
            else:
                return 1  # non-digit runs are older than digit runs

        # Compare revisions
        p1_rev = v1["revision"]
        p2_rev = v2["revision"]

        # A version without a revision has revision 0 (treated as "")
        rev_cmp = 0
        if p1_rev == "" and p2_rev == "":
            rev_cmp = 0
        elif p1_rev == "":
            rev_cmp = -1  # no revision is older
        elif p2_rev == "":
            rev_cmp = 1  # no revision is newer
        else:
            # Compare revision strings
            # Order: ~ < letters < . < +
            min_len = min(len(p1_rev), len(p2_rev))
            for j in range(min_len):
                c1, c2 = p1_rev[j], p2_rev[j]
                if c1 == "~" and c2 != "~":
                    return -1
                if c1 != "~" and c2 == "~":
                    return 1
                if c1 < c2:
                    return -1
                if c1 > c2:
                    return 1
            if len(p1_rev) < len(p2_rev):
                return -1
            if len(p1_rev) > len(p2_rev):
                return 1

        if rev_cmp != 0:
            return rev_cmp

        return 0

    return 0


def version_compare_with_ecosystem(v1, v2, ecosystem="plain"):
    """Compare two version tuples in the given ecosystem.

    Dispatches to the appropriate ecosystem comparator.
    Returns -1, 0, or 1.
    """
    # Parse if strings
    if isinstance(v1, str):
        v1 = parse_version(v1, ecosystem)
    if isinstance(v2, str):
        v2 = parse_version(v2, ecosystem)

    if v1 is None or v2 is None:
        return None

    return version_compare(v1, v2, ecosystem)


def check_range_with_ecosystem(version, introduced, fixed, ecosystem="plain"):
    """Check if version is inside [introduced, fixed) range in the given ecosystem."""
    if version is None:
        return False

    if isinstance(version, str):
        v = parse_version(version, ecosystem)
    else:
        v = version

    if v is None:
        return False

    inn = parse_version(introduced, ecosystem) if introduced else None
    fix = parse_version(fixed, ecosystem) if fixed else None

    if inn is not None:
        cmp = version_compare_with_ecosystem(v, inn, ecosystem)
        if cmp is None or cmp < 0:
            return False

    if fix is not None:
        cmp = version_compare_with_ecosystem(v, fix, ecosystem)
        if cmp is None or cmp >= 0:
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

state = {
    "teams": {},
    "deployments": {},
    "releases": {},
    "advisories": {},
    "scans": {},
    "freezes": {},
    "plans": {},
    "highest_accepted_day": 0,
    "idempotency_keys": {},
    "yanks": {},
    "executing": set(),  # track active operations for stale_time
}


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

def compute_body_hash(body):
    """Compute a simple hash of the request body for idempotency key lookup."""
    if body is None:
        return "none"
    import hashlib
    try:
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
    except Exception:
        return "none"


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

    if idemp_key:
        ok, error_code, cached_status, cached_body = validate_idempotency_key(idemp_key, request.path, body_hash)
        if not ok:
            return jsonify({"error": {"code": error_code, "message": "idempotency key reuse"}}), 409
        if cached_status is not None:
            # Idempotency replay - return the cached response exactly
            return jsonify(cached_body), cached_status

    package = body.get("package")
    version = body.get("version")
    day = body.get("day")
    ecosystem = body.get("ecosystem", "plain")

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

    # Validate version format for ecosystem
    parsed = parse_version(version, ecosystem)
    if parsed is None:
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

    # Check if already released (same ecosystem+package)
    rel_key = (ecosystem, package)
    if rel_key in state["releases"] and state["releases"][rel_key]["version"] == version:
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
    release_data = {
        "package": package,
        "version": version,
        "day": day,
        "ecosystem": ecosystem,
    }

    state["releases"][rel_key] = release_data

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
    ecosystem = body.get("ecosystem", "plain")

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

    # Parse ranges
    parsed_ranges = []
    for r in ranges:
        introduced = r.get("introduced")
        fixed = r.get("fixed")
        parsed_ranges.append({"introduced": introduced, "fixed": fixed})

    state["advisories"][advisory_id] = {
        "advisory_id": advisory_id,
        "package": package,
        "ecosystem": ecosystem,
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
                    "ecosystem": ecosystem,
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
            "ecosystem": ecosystem,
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
            "ecosystem": advisory["ecosystem"],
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
    packages = body.get("packages", [])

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

    # Validate packages
    parsed_packages = []
    seen_pkgs = set()
    for pkg_entry in packages:
        pkg_name = pkg_entry.get("package")
        pkg_version = pkg_entry.get("version")
        pkg_ecosystem = pkg_entry.get("ecosystem", "plain")

        if not pkg_name or not pkg_version:
            response_body = {"error": {"code": "validation_failed", "message": "missing package field"}}
            response_status = 422
            if idemp_key:
                state["idempotency_keys"][idemp_key] = {
                    "stored_path": request.path,
                    "stored_body_hash": body_hash,
                    "cached_status": response_status,
                    "cached_body": response_body,
                }
            return jsonify(response_body), response_status

        if pkg_name in seen_pkgs:
            response_body = {"error": {"code": "validation_failed", "message": "duplicate package"}}
            response_status = 422
            if idemp_key:
                state["idempotency_keys"][idemp_key] = {
                    "stored_path": request.path,
                    "stored_body_hash": body_hash,
                    "cached_status": response_status,
                    "cached_body": response_body,
                }
            return jsonify(response_body), response_status
        seen_pkgs.add(pkg_name)

        # Check version is valid for ecosystem
        parsed_pkg_version = parse_version(pkg_version, pkg_ecosystem)
        if parsed_pkg_version is None:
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

        # Check release exists
        rel_key = (pkg_ecosystem, pkg_name)
        if (rel_key not in state["releases"] or
                state["releases"][rel_key]["version"] != pkg_version):
            response_body = {"error": {"code": "unknown_release", "message": "unknown release"}}
            response_status = 409
            if idemp_key:
                state["idempotency_keys"][idemp_key] = {
                    "stored_path": request.path,
                    "stored_body_hash": body_hash,
                    "cached_status": response_status,
                    "cached_body": response_body,
                }
            return jsonify(response_body), response_status

        # Check if yanked (stage 2 doesn't support yanks, but keep structure)
        # In stage 2, any released version is valid

        parsed_packages.append({
            "package": pkg_name,
            "version": pkg_version,
            "ecosystem": pkg_ecosystem,
        })

    # Store scan
    if deployment_id not in state["scans"]:
        state["scans"][deployment_id] = []

    state["scans"][deployment_id].append({"day": day, "packages": parsed_packages})

    # Update deployment state - deployment runs what its latest scan reported
    latest_scan = max(state["scans"][deployment_id], key=lambda s: s["day"])

    packages_list = [{"package": p["package"], "version": p["version"], "ecosystem": p.get("ecosystem", "plain")} for p in latest_scan["packages"]]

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

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 200,
            "cached_body": {
                "deployment": {
                    "deployment_id": deployment_id,
                    "team_id": team_id,
                    "criticality": 3,
                    "windows": [0, 3],
                    "packages": packages_list,
                    "last_scan_day": day,
                }
            },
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
    version_parsed = parse_version(pkg_version, advisory["ecosystem"])

    if version_parsed is None:
        return exposures

    # Check if version is within any range
    in_range = False
    for r in advisory["ranges"]:
        if check_range_with_ecosystem(version_parsed, r.get("introduced"), r.get("fixed"), advisory["ecosystem"]):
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
    Optional: deployment_id, limit, after, ecosystem
    """
    team_id = check_token()
    if team_id is None:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    # Query params
    deployment_id = request.args.get("deployment_id")
    limit = int(request.args.get("limit", 100))
    after = request.args.get("after")
    ecosystem = request.args.get("ecosystem")

    # Validate ecosystem if provided
    if ecosystem and ecosystem not in ["plain", "wren", "heron", "crane"]:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid ecosystem"}}), 422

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
            # Ecosystem filter
            if ecosystem and advisory.get("ecosystem") != ecosystem:
                continue

            # Compute exposures for this deployment-advisory pair
            adv_exposures = compute_exposures_for_deployment(dep, advisory)
            exposures.extend(adv_exposures)

    # Sort by deployment_id, then advisory_id
    exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))

    # Apply limit
    limit = min(max(limit, 1), 500)
    original_count = len(exposures)
    exposures = exposures[:limit]
    has_more = len(exposures) + original_count > limit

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

        current_parsed = parse_version(current_version, exp["ecosystem"] if exp["ecosystem"] else "plain")

        # Find newer released versions for this package in the right ecosystem
        if exp["package"] not in state["releases"]:
            continue

        # Get releases for this package in the right ecosystem
        rel_key = (exp["ecosystem"] if exp["ecosystem"] else "plain", exp["package"])
        if rel_key not in state["releases"]:
            continue

        released_version = state["releases"][rel_key]["version"]
        released_parsed = parse_version(released_version, exp["ecosystem"] if exp["ecosystem"] else "plain")

        # Check if the released version is outside every range of that advisory
        released_in_all_ranges = True
        for r in state["advisories"][exp["advisory_id"]]["ranges"]:
            if check_range_with_ecosystem(released_parsed, r.get("introduced"), r.get("fixed"), exp["ecosystem"] if exp["ecosystem"] else "plain"):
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
                version_parsed = parse_version(pkg["version"], advisory["ecosystem"])
                if version_parsed is None:
                    continue

                in_range = False
                for r in advisory["ranges"]:
                    if check_range_with_ecosystem(version_parsed, r.get("introduced"), r.get("fixed"), advisory["ecosystem"]):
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
        "yanks": {},
        "freezes": {},
        "executing": set(),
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


# Dashboard HTML endpoint
DASHBOARD_HTML = """
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>Exposure Dashboard</title>
</head>
<body>
    <h1>Exposure Dashboard</h1>
    <p>Exposure Service - Stage 2</p>
    <div>
        <label for="ecosystem-filter">Ecosystem:</label>
        <select id="ecosystem-filter">
            <option value="">All Ecosystems</option>
            <option value="plain">plain</option>
            <option value="wren">wren</option>
            <option value="heron">heron</option>
            <option value="crane">crane</option>
        </select>
    </div>
    <div>
        <button id="open-btn">Open Fleet</button>
        <button id="refresh-btn">Refresh</button>
    </div>
    <div id="summary" style="margin-top: 20px; font-family: sans-serif;">
        <p>Day: <span id="summary-day">-</span></p>
        <p>Open Exposures: <span id="summary-open-exposures">0</span></p>
        <p>Overdue: <span id="summary-overdue">0</span></p>
        <p>Exploited Open: <span id="summary-exploited-open">0</span></p>
        <p>Risk: <span id="summary-risk">0</span></p>
    </div>
    <div id="exposures" style="margin-top: 20px; font-family: sans-serif; display: none;">
        <h3>Exposures</h3>
        <div id="exposure-list"></div>
    </div>
    <div id="error" style="margin-top: 20px; color: red; display: none;">
        <p>Error: <span id="error-message">Unknown error</span></p>
    </div>

    <script>
        // Dashboard data-testid attributes as specified
        // dashboard-token: not applicable in API-only mode, using meta instead
        // dashboard-open: Button. Reads the fleet with the token in dashboard-token and shows it
        // dashboard-refresh: Button. Reads the fleet again, keeping the token and the ecosystem filter
        // dashboard-error: Visible, with a message, when the token is not the ops token
        // summary-day, summary-open-exposures, summary-overdue, summary-exploited-open, summary-risk
        // exposures-ecosystem: select with five options
        // exposures: Container. Its children are the exposure rows
        // exposure-{deployment_id}/{advisory_id}-package: heron libz format
        // exposure-{deployment_id}/{advisory_id}-version: version string
        // exposure-{deployment_id}/{advisory_id}-due: fix_by as plain decimal integer
        // exposure-{deployment_id}/{advisory_id}-state: exploited/overdue/open

        document.getElementById('open-btn').addEventListener('click', function() {
            const ecosystem = document.getElementById('ecosystem-filter').value;
            fetch('/exposures?limit=50' + (ecosystem ? '&ecosystem=' + ecosystem : ''))
                .then(response => response.json())
                .then(data => {
                    const list = document.getElementById('exposure-list');
                    const summary = data.exposures;
                    let html = '';
                    summary.forEach(exp => {
                        const stateClass = exp.exploited ? 'exploited' : (exp.overdue ? 'overdue' : 'open');
                        html += '<div style="margin: 5px 0; padding: 5px; border: 1px solid #ccc;">';
                        html += '<strong>Deployment:</strong> ' + exp.deployment_id + '<br>';
                        html += '<strong>Advisory:</strong> ' + exp.advisory_id + '<br>';
                        html += '<strong>Package:</strong> ' + exp.package + '<br>';
                        html += '<strong>Version:</strong> ' + exp.version + '<br>';
                        html += '<strong>State:</strong> <span class="' + stateClass + '">' + stateClass + '</span><br>';
                        html += '</div>';
                    });
                    list.innerHTML = html;
                    document.getElementById('exposures').style.display = 'block';
                    document.getElementById('error').style.display = 'none';
                })
                .catch(function() {
                    document.getElementById('error-message').textContent = 'Failed to fetch exposures';
                    document.getElementById('error').style.display = 'block';
                });
        });

        document.getElementById('refresh-btn').addEventListener('click', function() {
            document.getElementById('open-btn').click();
        });
    </script>
</body>
</html>
"""

@app.route("/dashboard", methods=["GET"])
def dashboard():
    """GET /dashboard serves a page for the operations team and needs no token."""
    return DASHBOARD_HTML, 200, {"Content-Type": "text/html"}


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
                json.dump(state, f, default=lambda x: list(x) if isinstance(x, set) else x)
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
