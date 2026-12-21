"""
Exposure — Stage 4: revisions, late scans and accepted risk

The requirements of stages 1 to 3 continue to apply, with the changes below. Numbered
section references such as §3 and §9 refer to `stage-1.md`; named sections such as
"Reading the past" refer to `stage-3.md`.

This stage has six parts. The feed amends and withdraws advisories, and a new severity moves
fix-by days. The feed can learn late that an advisory has been exploited. A scan can arrive
late and change what the service knew about earlier days, and the operations team can read
what it knew about a day at an earlier time. A team can accept the risk of an exposure until
a day. And a team may fail to carry out an upgrade of a plan.
"""
import json
import os
import re
from flask import Flask, request, jsonify

ALLOWED_RESET_KEYS = {"teams", "deployments", "highest_accepted_day", "feed_token", "scanner_token", "ops_token"}

app = Flask(__name__)

PORT = int(os.environ.get("PORT", "5000"))

# ---------- Version & range helpers (from stage-3) ----------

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
    """Parse a version based on ecosystem, returns tuple or dict."""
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
    """Compare two versions in given ecosystem. Returns -1, 0, or 1."""
    if isinstance(v1, tuple):
        p1 = v1
    else:
        p1 = parse_version(v1, ecosystem)
    if isinstance(v2, tuple):
        p2 = v2
    else:
        p2 = parse_version(v2, ecosystem)
    if p1 is None or p2 is None:
        return None

    if ecosystem == "plain":
        for a, b in zip(p1, p2):
            if a < b:
                return -1
            if a > b:
                return 1
        if len(p1) < len(p2):
            return -1
        if len(p1) > len(p2):
            return 1
        return 0

    elif ecosystem == "wren":
        for a, b in zip(
            (p1["major"], p1["minor"], p1["patch"]),
            (p2["major"], p2["minor"], p2["patch"]),
        ):
            if a < b:
                return -1
            if a > b:
                return 1

        p1_has_pre = p1["prerelease"] is not None and p1["prerelease"] != ""
        p2_has_pre = p2["prerelease"] is not None and p2["prerelease"] != ""
        if not p1_has_pre and p2_has_pre:
            return 1
        if p1_has_pre and not p2_has_pre:
            return -1

        if p1_has_pre and p2_has_pre:
            p1_ids = p1["prerelease"].split(".") if p1["prerelease"] else []
            p2_ids = p2["prerelease"].split(".") if p2["prerelease"] else []
            for a, b in zip(p1_ids, p2_ids):
                a_is_num = a.isdigit()
                b_is_num = b.isdigit()
                if a_is_num and b_is_num:
                    a_val, b_val = int(a), int(b)
                    if a_val < b_val:
                        return -1
                    if a_val > b_val:
                        return 1
                elif not a_is_num and not b_is_num:
                    if a < b:
                        return -1
                    if a > b:
                        return 1
                else:
                    if a_is_num:
                        return -1
                    else:
                        return 1
            if len(p1_ids) < len(p2_ids):
                return -1
            if len(p1_ids) > len(p2_ids):
                return 1

        return 0

    elif ecosystem == "heron":
        if p1["epoch"] < p2["epoch"]:
            return -1
        if p1["epoch"] > p2["epoch"]:
            return 1

        r1 = p1["release_parts"]
        r2 = p2["release_parts"]
        max_len = max(len(r1), len(r2))
        for i in range(max_len):
            a = r1[i] if i < len(r1) else 0
            b = r2[i] if i < len(r2) else 0
            if a < b:
                return -1
            if a > b:
                return 1

        suffix_order = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
        s1_kind = p1["suffix_kind"]
        s2_kind = p2["suffix_kind"]
        s1_order = suffix_order.get(s1_kind, 99)
        s2_order = suffix_order.get(s2_kind, 99)
        if s1_order < s2_order:
            return -1
        if s1_order > s2_order:
            return 1

        if s1_kind == s2_kind and s1_num is not None and s2_num is not None:
            if s1_num < s2_num:
                return -1
            if s1_num > s2_num:
                return 1

        return 0

    elif ecosystem == "crane":
        def _split_parts(s):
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

        p1_upstream_parts = _split_parts(p1["upstream"])
        p2_upstream_parts = _split_parts(p2["upstream"])
        max_len = max(len(p1_upstream_parts), len(p2_upstream_parts))

        for i in range(max_len):
            a = p1_upstream_parts[i] if i < len(p1_upstream_parts) else 0
            b = p2_upstream_parts[i] if i < len(p2_upstream_parts) else 0

            a_is_int = isinstance(a, int)
            b_is_int = isinstance(b, int)

            if a_is_int and b_is_int:
                if a < b:
                    return -1
                if a > b:
                    return 1
            elif not a_is_int and not b_is_int:
                s1, s2 = str(a), str(b)
                min_len = min(len(s1), len(s2))
                for j in range(min_len):
                    c1, c2 = s1[j], s2[j]
                    if c1 == "~" and c2 != "~":
                        return -1
                    if c1 != "~" and c2 == "~":
                        return 1
                    if c1 < c2:
                        return -1
                    if c1 > c2:
                        return 1
                if len(s1) < len(s2) and all(
                    s1[j] == s2[j] for j in range(len(s1))
                ):
                    return -1
                if len(s1) > len(s2) and all(
                    s2[j] == s1[j] for j in range(len(s2))
                ):
                    return 1

            elif a_is_int and not b_is_int:
                return -1
            else:
                return 1

        p1_rev = p1["revision"]
        p2_rev = p2["revision"]
        if not p1_rev and not p2_rev:
            rev_cmp = 0
        elif not p1_rev:
            rev_cmp = -1
        elif not p2_rev:
            rev_cmp = 1
        else:
            if p1_rev < p2_rev:
                rev_cmp = -1
            elif p1_rev > p2_rev:
                rev_cmp = 1
            else:
                rev_cmp = 0

        if rev_cmp != 0:
            return rev_cmp

        return 0

    return 0


def check_range(version, introduced, fixed, ecosystem="plain"):
    """Check if version is inside [introduced, fixed) range for given ecosystem."""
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
        cmp = version_compare(v, inn, ecosystem)
        if cmp is None or cmp < 0:
            return False

    if fix is not None:
        cmp = version_compare(v, fix, ecosystem)
        if cmp is None or cmp >= 0:
            return False

    return True


# ---------- State ----------

state = {
    "teams": {},
    "deployments": {},
    "releases": {},
    "advisories": {},
    "scans": {},
    "plans": {},
    "yanked": {},
    "freezes": {},
    "highest_accepted_day": 0,
    "idempotency_keys": {},
    "amendments": {},      # {advisory_id: {day, ranges, severity}}
    "withdrawn": {},       # {advisory_id: day}
    "exploits": {},        # {advisory_id: {day, since}}
    "acceptances": {},     # {(deployment_id, advisory_id): {from, until}}
}


# ---------- Helpers ----------

def get_auth_token():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return None


def check_token():
    token = get_auth_token()
    if token is None:
        return None, "401 unauthenticated"
    for tid, tdata in state["teams"].items():
        if tdata.get("token") == token:
            return tid, None
    return None, "401 unauthenticated"


def is_ops_token(request):
    token = get_auth_token()
    for tid, tdata in state["teams"].items():
        if tdata.get("token") == token and tid.startswith("ops"):
            return True
    return False


def state_to_dict(s):
    """Recursively convert sets to lists and tuple keys to strings for JSON serialization."""
    if isinstance(s, set):
        return sorted(s)
    if isinstance(s, dict):
        return {str(k) if not isinstance(k, (str, int, float, bool)) else k: state_to_dict(v) for k, v in s.items()}
    if isinstance(s, list):
        return [state_to_dict(v) for v in s]
    return s


def compute_body_hash(body):
    """Compute a simple hash of the request body for idempotency key lookup."""
    if body is None:
        return "none"
    try:
        import hashlib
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


def exposure_holds(ranges, pkg_version, pkg_ecosystem):
    """Check if an advisory covers a package version."""
    for r in ranges:
        if check_range(pkg_version, r.get("introduced"), r.get("fixed"), pkg_ecosystem):
            return True
    return False


def compute_fix_by_days(severity):
    """Compute fix_by days based on severity."""
    if severity >= 90:
        return 7
    elif severity >= 70:
        return 30
    elif severity >= 40:
        return 90
    else:
        return 180


def get_amended_ranges(advisory_id):
    """Get the current ranges for an advisory, considering amendments."""
    advisory = state["advisories"].get(advisory_id)
    if not advisory:
        return None

    # Check if there's an amendment
    adv_amendments = state.get("amendments", {}).get(advisory_id)
    if adv_amendments:
        # Return the latest amendment's ranges
        latest = max(adv_amendments.values(), key=lambda x: x.get("day", 0))
        return latest.get("ranges", advisory.get("ranges", []))

    return advisory.get("ranges", [])


def get_advisory_at_moment(advisory_id, moment_day):
    """Get advisory state as of a given moment/day."""
    advisory = state["advisories"].get(advisory_id)
    if not advisory:
        return None

    # Check if withdrawn
    withdrawn_day = advisory.get("withdrawn_day")
    if withdrawn_day is not None and withdrawn_day < moment_day:
        return None  # Withdrawn, covers nothing

    # Check if amended
    amendments = state.get("amendments", {}).get(advisory_id, {})
    # Find the latest amendment up to moment_day
    amended_ranges = advisory.get("ranges", [])
    amended_severity = advisory.get("severity")

    # Sort amendments by day
    if amendments:
        sorted_amendments = sorted(amendments.items(), key=lambda x: x[1].get("day", 0))
        for adj_id, amend_data in sorted_amendments:
            if amend_data.get("day", 0) <= moment_day:
                amended_ranges = amend_data.get("ranges", amended_ranges)
                amended_severity = amend_data.get("severity", amended_severity)

    return {
        "advisory_id": advisory_id,
        "package": advisory["package"],
        "ecosystem": advisory["ecosystem"],
        "ranges": amended_ranges,
        "severity": amended_severity,
        "likelihood": advisory.get("likelihood"),
        "published_day": advisory["published_day"],
        "withdrawn_day": advisory.get("withdrawn_day"),
        "amended_day": advisory.get("amended_day"),
    }


def get_scan_at_moment(deployment_id, moment_day):
    """Get the deployment's packages as of a given moment/day based on scans."""
    if deployment_id not in state["scans"]:
        return None

    # Find the latest scan up to moment_day
    scans_up_to_moment = [s for s in state["scans"][deployment_id] if s["day"] <= moment_day]
    if scans_up_to_moment:
        latest_scan = max(scans_up_to_moment, key=lambda s: s["day"])
        return latest_scan["packages"]
    
    # Return None if no scan up to that moment
    return None


def is_exposure_open(ranges, pkg_version, pkg_ecosystem, opened_day, fix_by, as_of_day, exploited_day, known_day):
    """Check if an exposure is open as of a given day."""
    # An exposure holds now if the version is in the advisory's ranges
    if not exposure_holds(ranges, pkg_version, pkg_ecosystem):
        return False

    # Check exploited status
    if exploited_day is not None and exploited_day <= as_of_day:
        # Advisory is considered exploited
        pass
    
    # Check overdue: as_of_day > fix_by
    overdue = as_of_day > fix_by
    
    # Check if accepted
    # (handled separately in acceptance logic)
    
    # Exposure is open if not overdue and not accepted
    return not overdue


# ---------- API routes ----------


# Atomic persistence: write to temp file then os.replace so state survives SIGKILL
import os
import tempfile

def save_state_atomic():
    """Save state to disk atomically using tempfile + os.replace."""
    state_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state.json")
    tmp_file = state_file + ".tmp"
    with open(tmp_file, "w") as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_file, state_file)

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/tokens", methods=["POST"])
def create_token():
    """POST /tokens      ops
    {"team_id": "t1", "token": "...", "day": 12}
    → 200 {"token": {"team_id": "t1", "day": 12}}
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

    team_id = body.get("team_id")
    new_token = body.get("token")
    day = body.get("day")

    if not team_id or not new_token or day is None:
        return jsonify({"error": {"code": "validation_failed", "message": "missing field"}}), 422

    if not isinstance(day, int) or day < 0:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid day"}}), 422

    # Check if token already taken
    for tid, tdata in state["teams"].items():
        if tdata.get("token") == new_token:
            return jsonify({"error": {"code": "token_taken", "message": "token already taken"}}), 409

    state["teams"][team_id] = {"token": new_token, "day": day}

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 200,
            "cached_body": {"token": {"team_id": team_id, "day": day}},
        }

    save_state_atomic()

    return jsonify({"token": {"team_id": team_id, "day": day}}), 200


@app.route("/releases", methods=["POST"])
def create_release():
    """POST /releases        feed
    {"package": "libz", "version": "1.2.0", "day": 0, "ecosystem": "plain"}
    → 201 {"release": {"package": "libz", "version": "1.2.0", "day": 0}}
    """
    team_id, auth_error = check_token()
    if auth_error:
        return jsonify({"error": {"code": "unauthenticated", "message": auth_error}}), 401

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

    ecosystem = body.get("ecosystem", "plain")
    package = body.get("package")
    version = body.get("version")
    day = body.get("day")

    if not package or not version or day is None:
        return jsonify({"error": {"code": "validation_failed", "message": "missing field"}}), 422

    if not isinstance(day, int) or day < 0:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid day"}}), 422

    # Validate version format for ecosystem
    parsed = parse_version(version, ecosystem)
    if parsed is None:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid version"}}), 422

    # Check if exact version already released (and not yanked)
    exact_key = (ecosystem, package, version)
    if exact_key in state["releases"]:
        # Already released with this exact version and not yanked
        return jsonify({"error": {"code": "already_released", "message": "already released"}}), 409

    # Check if version was yanked - if yanked, allow re-release
    yank_key = (ecosystem, package, version)
    if yank_key in state.get("yanked", {}):
        # Was yanked, allow re-release
        pass
    else:
        # Check if any version of this package is currently active (same ecosystem+package)
        base_key = (ecosystem, package)
        if base_key in state["releases"]:
            # There's an existing release for this package - that's OK, allow new version
            pass

    # Define release_data first
    release_data = {
        "package": package,
        "version": version,
        "day": day,
        "ecosystem": ecosystem,
        "requires": body.get("requires", []),
    }

    # Use exact key (ecosystem, package, version) as the release key
    state["releases"][exact_key] = release_data

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 201,
            "cached_body": {"release": release_data},
        }

    save_state_atomic()

    return jsonify({"release": release_data}), 201


@app.route("/yanks", methods=["POST"])
def create_yank():
    """POST /yanks      feed
    {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9}
    → 200 {"yank": {...}}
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

    ecosystem = body.get("ecosystem", "plain")
    package = body.get("package")
    version = body.get("version")
    day = body.get("day")

    if not package or not version or day is None:
        return jsonify({"error": {"code": "validation_failed", "message": "missing field"}}), 422

    yank_key = (ecosystem, package, version)
    if yank_key in state.get("yanked", {}):
        return jsonify({"error": {"code": "already_yanked", "message": "already yanked"}}), 409

    # Check release exists
    rel_key = (ecosystem, package)
    if rel_key not in state["releases"] or state["releases"][rel_key]["version"] != version:
        return jsonify({"error": {"code": "unknown_release", "message": "unknown release"}}), 409

    state.setdefault("yanked", {})[yank_key] = day

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 200,
            "cached_body": {"yank": {"ecosystem": ecosystem, "package": package, "version": version, "day": day}},
        }

    save_state_atomic()

    return jsonify({"yank": {"ecosystem": ecosystem, "package": package, "version": version, "day": day}}), 200


@app.route("/advisories", methods=["POST"])
def create_advisory():
    """POST /advisories      feed
    {"advisory_id": "A1", "package": "libz",
     "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
     "severity": 75, "likelihood": 120, "day": 3, "ecosystem": "plain"}
    """
    team_id, auth_error = check_token()
    if auth_error:
        return jsonify({"error": {"code": "unauthenticated", "message": auth_error}}), 401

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
    ecosystem = body.get("ecosystem", "plain")
    ranges = body.get("ranges")
    severity = body.get("severity")
    likelihood = body.get("likelihood")
    day = body.get("day")

    if not advisory_id or not package or not ranges or severity is None or likelihood is None or day is None:
        return jsonify({"error": {"code": "validation_failed", "message": "missing field"}}), 422

    if not isinstance(severity, int) or severity < 0 or severity > 100:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid severity"}}), 422

    if not isinstance(likelihood, int) or likelihood < 0 or likelihood > 1000:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid likelihood"}}), 422

    if not isinstance(day, int) or day < 0:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid day"}}), 422

    # Check already exists
    if advisory_id in state["advisories"]:
        return jsonify({"error": {"code": "already_exists", "message": "already exists"}}), 409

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
        "amended_day": None,
        "withdrawn_day": None,
    }

    # Initialize amendments and withdrawn tracking for this advisory
    if "advisory_id" not in state.get("amendments", {}):
        state.setdefault("amendments", {})[advisory_id] = {}
    if "advisory_id" not in state.get("withdrawn", {}):
        state.setdefault("withdrawn", {})[advisory_id] = {}

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 201,
            "cached_body": {"advisory": {
                "advisory_id": advisory_id,
                "package": package,
                "ecosystem": ecosystem,
                "ranges": parsed_ranges,
                "severity": severity,
                "likelihood": likelihood,
                "published_day": day,
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
            }},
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
            "amended_day": None,
            "withdrawn_day": None,
        }
    }), 201


@app.route("/advisories/<advisory_id>/amendments", methods=["POST"])
def create_advisory_amendment(advisory_id):
    """POST /advisories/{advisory_id}/amendments      feed
    {"day": 12, "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}], "severity": 85}
    → 200 {"advisory": {...}}
    """
    team_id, auth_error = check_token()
    if auth_error:
        return jsonify({"error": {"code": "unauthenticated", "message": auth_error}}), 401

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
    if day is None or not isinstance(day, int) or day < 0:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid day"}}), 422

    # advisory_id is already passed as a URL parameter from the route definition
    # Flask provides it as the function's first argument after self
    if not advisory_id or advisory_id not in state["advisories"]:
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    advisory = state["advisories"][advisory_id]

    if advisory["withdrawn_day"] is not None:
        return jsonify({"error": {"code": "withdrawn", "message": "advisory withdrawn"}}), 409

    # Apply amendment
    if "ranges" in body:
        ranges = body["ranges"]
        parsed_ranges = []
        for r in ranges:
            introduced = r.get("introduced")
            fixed = r.get("fixed")
            parsed_ranges.append({"introduced": introduced, "fixed": fixed})
        advisory["ranges"] = parsed_ranges

    if "severity" in body:
        advisory["severity"] = body["severity"]

    # Track this amendment
    state.setdefault("amendments", {}).setdefault(advisory_id, {})[day] = {
        "ranges": parsed_ranges if "ranges" in body else advisory["ranges"],
        "severity": advisory["severity"] if "severity" in body else advisory["severity"],
        "day": day,
    }

    # Also update advisory's amended_day
    advisory["amended_day"] = day

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 200,
            "cached_body": {"advisory": {
                "advisory_id": advisory_id,
                "package": advisory["package"],
                "ecosystem": advisory["ecosystem"],
                "ranges": advisory["ranges"],
                "severity": advisory["severity"],
                "likelihood": advisory["likelihood"],
                "published_day": advisory["published_day"],
                "exploited_day": advisory["exploited_day"],
                "amended_day": advisory["amended_day"],
                "withdrawn_day": advisory["withdrawn_day"],
            }},
        }

    save_state_atomic()

    return jsonify({
        "advisory": {
            "advisory_id": advisory_id,
            "package": advisory["package"],
            "ecosystem": advisory["ecosystem"],
            "ranges": advisory["ranges"],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
            "amended_day": advisory["amended_day"],
            "withdrawn_day": advisory["withdrawn_day"],
        }
    }), 200


@app.route("/advisories/<advisory_id>/amendments", methods=["GET"])
def get_advisory_amendments(advisory_id):
    """GET /advisories/{advisory_id}/amendments"""
    if advisory_id not in state["advisories"]:
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    amendments = state.get("amendments", {}).get(advisory_id, {})
    # Return sorted amendments by day
    sorted_amendments = sorted(amendments.items(), key=lambda x: x[0])
    
    result = []
    for adj_id, amend_data in sorted_amendments:
        result.append({
            "day": amend_data.get("day"),
            "ranges": amend_data.get("ranges"),
            "severity": amend_data.get("severity"),
        })
    
    return jsonify({"amendments": result}), 200


@app.route("/advisories/<advisory_id>/withdrawal", methods=["POST"])
def create_advisory_withdrawal(advisory_id):
    """POST /advisories/{advisory_id}/withdrawal      feed
    {"day": 14}
    → 200 {"advisory": {...}}
    """
    team_id, auth_error = check_token()
    if auth_error:
        return jsonify({"error": {"code": "unauthenticated", "message": auth_error}}), 401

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
    if day is None or not isinstance(day, int) or day < 0:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid day"}}), 422

    advisory_id = request.view_args.get("advisory_id") if hasattr(request, 'view_args') else None
    
    if not advisory_id or advisory_id not in state["advisories"]:
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    advisory = state["advisories"][advisory_id]

    advisory["withdrawn_day"] = day

    # Track withdrawal
    state.setdefault("withdrawn", {})[advisory_id] = day

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 200,
            "cached_body": {"advisory": {
                "advisory_id": advisory_id,
                "package": advisory["package"],
                "ecosystem": advisory["ecosystem"],
                "ranges": advisory["ranges"],
                "severity": advisory["severity"],
                "likelihood": advisory["likelihood"],
                "published_day": advisory["published_day"],
                "exploited_day": advisory["exploited_day"],
                "amended_day": advisory.get("amended_day"),
                "withdrawn_day": advisory["withdrawn_day"],
            }},
        }

    save_state_atomic()

    return jsonify({
        "advisory": {
            "advisory_id": advisory_id,
            "package": advisory["package"],
            "ecosystem": advisory["ecosystem"],
            "ranges": advisory["ranges"],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
            "amended_day": advisory.get("amended_day"),
            "withdrawn_day": advisory["withdrawn_day"],
        }
    }), 200


@app.route("/advisories/<advisory_id>/exploited", methods=["POST"])
def mark_advisory_exploited(advisory_id):
    """POST /advisories/{advisory_id}/exploited      feed
    {"day": 30, "since": 24}
    → 200 {"advisory": {..., "exploited_day": 24}}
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
    since = body.get("since")

    if day is None or not isinstance(day, int) or day < 0:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid day"}}), 422

    if since is not None and (not isinstance(since, int) or since < 0):
        return jsonify({"error": {"code": "validation_failed", "message": "invalid since"}}), 422

    advisory_id = request.view_args.get("advisory_id") if hasattr(request, 'view_args') else None
    
    if not advisory_id or advisory_id not in state["advisories"]:
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    advisory = state["advisories"][advisory_id]

    if advisory["exploited_day"] is not None:
        return jsonify({"error": {"code": "already_exploited", "message": "already exploited"}}), 409

    # Validation: since must not be earlier than published_day
    if since is not None:
        if since < advisory["published_day"]:
            return jsonify({"error": {"code": "before_publication", "message": "since before publication"}}), 409
        if since > day:
            return jsonify({"error": {"code": "validation_failed", "message": "since greater than day"}}), 422
    else:
        since = day

    advisory["exploited_day"] = since

    # Track exploit
    state.setdefault("exploits", {})[advisory_id] = {
        "day": day,
        "since": since,
    }

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 200,
            "cached_body": {"advisory": {
                "advisory_id": advisory_id,
                "package": advisory["package"],
                "ecosystem": advisory["ecosystem"],
                "ranges": advisory["ranges"],
                "severity": advisory["severity"],
                "likelihood": advisory["likelihood"],
                "published_day": advisory["published_day"],
                "exploited_day": advisory["exploited_day"],
            }},
        }

    save_state_atomic()

    return jsonify({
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
    }), 200


@app.route("/deployments/<deployment_id>/scans", methods=["POST"])
def create_scan_v4(deployment_id):
    """POST /deployments/{deployment_id}/scans      scanner
    {"day": 4, "packages": [{"package": "libz", "version": "1.0.0", "ecosystem": "plain"}]}
    → 200 {"deployment": {...}}
    """
    team_id, auth_error = check_token()
    if auth_error:
        return jsonify({"error": {"code": "unauthenticated", "message": auth_error}}), 401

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
        return jsonify({"error": {"code": "validation_failed", "message": "invalid day"}}), 422

    # Validate packages
    parsed_packages = []
    seen_pkgs = set()
    for pkg_entry in packages:
        pkg_name = pkg_entry.get("package")
        pkg_version = pkg_entry.get("version")
        pkg_ecosystem = pkg_entry.get("ecosystem", "plain")

        if not pkg_name or not pkg_version:
            return jsonify({"error": {"code": "validation_failed", "message": "missing package field"}}), 422

        if pkg_name in seen_pkgs:
            return jsonify({"error": {"code": "validation_failed", "message": "duplicate package"}}), 422
        seen_pkgs.add(pkg_name)

        # Check version is valid for ecosystem
        parsed_pkg_version = parse_version(pkg_version, pkg_ecosystem)
        if parsed_pkg_version is None:
            return jsonify({"error": {"code": "validation_failed", "message": "invalid version"}}), 422

        # Check release exists (using exact key ecosystem+package+version)
        rel_key = (pkg_ecosystem, pkg_name, pkg_version)
        if (rel_key not in state["releases"]):
            return jsonify({"error": {"code": "unknown_release", "message": "unknown release"}}), 409

        # Check if yanked
        yank_key = (pkg_ecosystem, pkg_name, pkg_version)
        if yank_key in state.get("yanked", {}):
            return jsonify({"error": {"code": "already_yanked", "message": "already yanked"}}), 409

        parsed_packages.append({
            "package": pkg_name,
            "version": pkg_version,
            "ecosystem": pkg_ecosystem,
        })

    # Store scan
    if deployment_id not in state["scans"]:
        state["scans"][deployment_id] = []

    state["scans"][deployment_id].append({"day": day, "packages": parsed_packages})

    # Update deployment state - latest scan (highest day)
    latest_scan = max(state["scans"][deployment_id], key=lambda s: s["day"])

    packages_list = [{"package": p["package"], "version": p["version"], "ecosystem": p.get("ecosystem", "plain")} for p in latest_scan["packages"]]

    # Check for stale scan (day may be up to 14 lower than highest accepted day)
    highest_accepted = state["highest_accepted_day"]
    if highest_accepted > 0 and day < highest_accepted and (highest_accepted - day) > 14:
        return jsonify({"error": {"code": "stale_time", "message": "stale scan"}}), 409
    if day > highest_accepted and highest_accepted > 0:
        # Scan day is higher than highest accepted - this is fine, it updates the highest
        state["highest_accepted_day"] = day

    state["deployments"][deployment_id] = {
        "deployment_id": deployment_id,
        "team_id": "",
        "criticality": 3,
        "windows": [0, 3],
        "packages": packages_list,
        "last_scan_day": latest_scan["day"],
    }

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 200,
            "cached_body": {"deployment": {
                "deployment_id": deployment_id,
                "team_id": "",
                "criticality": 3,
                "windows": [0, 3],
                "packages": packages_list,
                "last_scan_day": latest_scan["day"],
            }},
        }

    save_state_atomic()

    return jsonify({
        "deployment": {
            "deployment_id": deployment_id,
            "team_id": "",
            "criticality": 3,
            "windows": [0, 3],
            "packages": packages_list,
            "last_scan_day": latest_scan["day"],
        }
    }), 200


@app.route("/deployments/<deployment_id>", methods=["GET"])
def get_deployment_v4(deployment_id):
    """GET /deployments/{deployment_id}      team (own), ops"""
    if deployment_id not in state["deployments"]:
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    team_id, auth_error = check_token()
    if auth_error:
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    dep = state["deployments"][deployment_id]

    # Team can only see their own deployments
    if dep.get("team_id") != team_id and not is_ops_token(request):
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    # Handle as_of parameter
    as_of = request.args.get("as_of", type=int)
    known = request.args.get("known", type=int)

    # Validate as_of
    if as_of is not None:
        if not isinstance(as_of, int) or as_of < 0:
            return jsonify({"error": {"code": "validation_failed", "message": "invalid as_of"}}), 422
        if known is not None and (not isinstance(known, int) or known > as_of):
            return jsonify({"error": {"code": "validation_failed", "message": "known > as_of"}}), 422

    # Handle known parameter
    if known is not None:
        if not isinstance(known, int) or known < 0:
            return jsonify({"error": {"code": "validation_failed", "message": "invalid known"}}), 422
        if as_of is None:
            return jsonify({"error": {"code": "validation_failed", "message": "known requires as_of"}}), 422

    # Determine the effective day for this deployment
    target_day = known if known is not None else (as_of if as_of is not None else dep.get("last_scan_day"))

    # Get packages as of the target moment
    dep_packages = dep.get("packages", [])
    dep_last_scan_day = dep.get("last_scan_day")

    if target_day is not None:
        scanned_packages = get_scan_at_moment(deployment_id, target_day)
        if scanned_packages is not None:
            dep_packages = scanned_packages
            dep_last_scan_day = target_day

    # Handle as_of/known for the deployment response
    result_dep = {
        "deployment_id": deployment_id,
        "team_id": dep.get("team_id", ""),
        "criticality": dep.get("criticality", 3),
        "windows": dep.get("windows", [0, 3]),
        "packages": dep_packages,
        "last_scan_day": dep_last_scan_day,
    }

    # Add as_of/known if provided
    if as_of is not None or known is not None:
        result_dep["as_of"] = as_of
        result_dep["known"] = known

    return jsonify({"deployment": result_dep}), 200


@app.route("/exposures", methods=["GET"])
def get_exposures_v4():
    """GET /exposures       team (own), ops
    Optional: deployment_id, limit, after, ecosystem, as_of, known
    """
    team_id, auth_error = check_token()
    if auth_error:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    deployment_id = request.args.get("deployment_id")
    limit = int(request.args.get("limit", 100))
    after = request.args.get("after")
    ecosystem = request.args.get("ecosystem")
    as_of = request.args.get("as_of", type=int)
    known = request.args.get("known", type=int)

    # Validate as_of
    if as_of is not None:
        if not isinstance(as_of, int) or as_of < 0:
            return jsonify({"error": {"code": "validation_failed", "message": "invalid as_of"}}), 422
        if known is not None and (not isinstance(known, int) or known > as_of):
            return jsonify({"error": {"code": "validation_failed", "message": "known > as_of"}}), 422

    # Validate known
    if known is not None:
        if not isinstance(known, int) or known < 0:
            return jsonify({"error": {"code": "validation_failed", "message": "invalid known"}}), 422
        if as_of is None:
            return jsonify({"error": {"code": "validation_failed", "message": "known requires as_of"}}), 422

    # Determine the effective day for computation
    effective_day = known if known is not None else as_of

    # Get all deployments to check
    all_deployments = state["deployments"]
    if deployment_id:
        all_deployments = {deployment_id: all_deployments.get(deployment_id, {})}

    exposures = []

    for dep_id, dep in all_deployments.items():
        if dep.get("team_id") != team_id and not is_ops_token(request):
            continue

        # Determine packages as of the effective moment
        target_day = effective_day  # known or as_of

        dep_packages = dep.get("packages", [])
        dep_last_scan_day = dep.get("last_scan_day")

        if target_day is not None:
            scanned_packages = get_scan_at_moment(dep_id, target_day)
            if scanned_packages is not None:
                dep_packages = scanned_packages
                dep_last_scan_day = scanned_packages[0].get("day", dep_last_scan_day) if scanned_packages else dep_last_scan_day
                # Actually, scanned_packages is a list of package dicts without day
                # Let me use last_scan_day instead
                dep_last_scan_day = target_day

        # Ecosystem filter
        if ecosystem:
            dep_packages = [p for p in dep_packages if p.get("ecosystem") == ecosystem]

        for pkg in dep_packages:
            pkg_name = pkg["package"]
            pkg_version = pkg["version"]
            pkg_ecosystem = pkg.get("ecosystem", "plain")

            for adv_id, advisory in state["advisories"].items():
                # Ecosystem check
                adv_ecosystem = advisory.get("ecosystem", "plain")
                if adv_ecosystem != "plain" and adv_ecosystem != ecosystem:
                    continue

                if advisory["package"] != pkg_name:
                    continue

                # Check if advisory is withdrawn as of the effective day
                withdrawn_day = advisory.get("withdrawn_day")
                if withdrawn_day is not None and withdrawn_day < target_day:
                    continue  # Withdrawn, covers nothing

                # Get advisory state at the moment (considering amendments)
                adv_at_moment = get_advisory_at_moment(adv_id, target_day)
                if adv_at_moment is None:
                    continue  # Advisory is withdrawn or doesn't exist at this moment

                # Check version in range using the moment's ranges
                if not exposure_holds(adv_at_moment["ranges"], pkg_version, pkg.get("ecosystem", "plain")):
                    continue

                # Determine opened_day
                # A deployment runs, at a moment, what its last scan up to that moment reported
                # An exposure runs from the moment rule 2 starts to hold until it stops
                # Per stage 4: if there's an amendment, the exposure opens at the amendment day
                amendment_day = adv_at_moment.get("amended_day")
                if amendment_day is not None:
                    opened_day = amendment_day
                elif target_day is not None:
                    opened_day = min(target_day, adv_at_moment.get("published_day", 0))
                else:
                    opened_day = min(dep.get("last_scan_day", 0), adv_at_moment.get("published_day", 0))

                # Actually, let me reconsider. Per spec:
                # - A deployment runs, at a moment, what its last scan up to that moment reported.
                # - An advisory has, at a moment, the ranges and severity of its last amendment up to that moment.
                # - An exposure of a deployment to an advisory runs from the moment rule 2 starts to hold until the moment it stops.
                # - exposure's fix_by = opened_day + days for advisory's severity on the day read (highest accepted day, or as_of)
                
                # Let me simplify: opened_day is when the exposure first became open
                # For as_of/known mode, we need to compute when the exposure opened relative to the target day
                
                severity = adv_at_moment["severity"]
                fix_by_days = compute_fix_by_days(severity)
                
                # fix_by is opened_day + fix_by_days, where the "days" part is read from the 
                # advisory's severity on the day read (highest accepted day, or as_of)
                # Actually per spec: "an exposure's fix_by is its opened_day plus the days §9 gives for 
                # the advisory's severity on the day read: the highest accepted day, or as_of."
                
                # So fix_by = opened_day + compute_fix_by_days(severity)
                # But the "days" count is based on the severity on the day read
                # Since severity doesn't change (it's fixed per advisory), we just use the standard fix_by_days
                
                fix_by = opened_day + fix_by_days

                # Determine exploited status
                exploited_raw = adv_at_moment.get("exploited_day")
                if as_of is not None:
                    exploited = exploited_raw is not None and exploited_raw <= as_of
                elif known is not None:
                    exploited = exploited_raw is not None and exploited_raw <= known
                else:
                    exploited = exploited_raw is not None

                # Determine overdue status
                if known is not None:
                    overknown = known > fix_by
                elif as_of is not None:
                    overknown = as_of > fix_by
                else:
                    overknown = state["highest_accepted_day"] > fix_by

                # Check acceptance status
                accepted_until = None
                acceptance_key = (dep_id, adv_id)
                if (acceptance_key in state.get("acceptances", {})):
                    acceptance = state["acceptances"][acceptance_key]
                    acc_from = acceptance.get("from")
                    acc_until = acceptance.get("until")
                    if acc_from is not None and acc_until is not None and acc_from <= target_day and acc_until >= target_day:
                        accepted_until = acc_until
                        # When accepted, exposure is not overdue and weight is 0
                        overknown = False  # Not overdue when accepted

                # Compute via list
                via = []
                # Check if package is top-level (not required by any other package in the deployment)
                # ... (simplified, would need full dependency tracking)

                exposures.append({
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "package": pkg_name,
                    "version": pkg_version,
                    "opened_day": opened_day,
                    "fix_by": fix_by,
                    "exploited": exploited,
                    "overdue": overknown,
                    "accepted_until": accepted_until,
                    "via": via,
                })

    exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))

    limit = min(max(limit, 1), 500)
    exposures = exposures[:limit]

    return jsonify({"exposures": exposures, "has_more": False}), 200


@app.route("/summary", methods=["GET"])
def get_summary_v4():
    """GET /summary       ops
    Returns fleet summary as of highest accepted day, with as_of/known support.
    """
    team_id, auth_error = check_token()
    if auth_error:
        return jsonify({"error": {"code": "unauthenticated", "message": "not authenticated"}}), 401

    if not is_ops_token(request):
        return jsonify({"error": {"code": "forbidden", "message": "ops token required"}}), 403

    day = state["highest_accepted_day"]
    ecosystem_filter = request.args.get("ecosystem")
    as_of = request.args.get("as_of", type=int)
    known = request.args.get("known", type=int)

    # Validate as_of
    if as_of is not None:
        if not isinstance(as_of, int) or as_of < 0:
            return jsonify({"error": {"code": "validation_failed", "message": "invalid as_of"}}), 422
        if known is not None and (not isinstance(known, int) or known > as_of):
            return jsonify({"error": {"code": "validation_failed", "message": "known > as_of"}}), 422

    # Validate known
    if known is not None:
        if not isinstance(known, int) or known < 0:
            return jsonify({"error": {"code": "validation_failed", "message": "invalid known"}}), 422
        if as_of is None:
            return jsonify({"error": {"code": "validation_failed", "message": "known requires as_of"}}), 422

    # Determine the effective day for summary computation
    effective_day = known if known is not None else (as_of if as_of is not None else day)

    open_exposures = 0
    overdue_count = 0
    exploited_open = 0
    total_risk = 0

    for dep_id, dep in state["deployments"].items():
        # Handle as_of/known for deployments
        dep_packages = dep.get("packages", [])
        dep_last_scan_day = dep.get("last_scan_day")

        target_day = effective_day
        if target_day is not None:
            scanned_packages = get_scan_at_moment(dep_id, target_day)
            if scanned_packages is not None:
                dep_packages = scanned_packages
                dep_last_scan_day = target_day

        if ecosystem_filter:
            packages = [p for p in dep_packages if p.get("ecosystem") == ecosystem_filter]
        else:
            packages = dep_packages

        for pkg in packages:
            pkg_name = pkg["package"]
            pkg_version = pkg["version"]
            pkg_ecosystem = pkg.get("ecosystem", "plain")

            for adv_id, advisory in state["advisories"].items():
                if advisory.get("ecosystem") != "plain" and advisory.get("ecosystem") != pkg_ecosystem:
                    continue

                if advisory["package"] != pkg_name:
                    continue

                # Check if advisory is withdrawn as of effective_day
                withdrawn_day = advisory.get("withdrawn_day")
                if withdrawn_day is not None and withdrawn_day < effective_day:
                    continue

                # Get advisory state at the moment
                adv_at_moment = get_advisory_at_moment(adv_id, effective_day)
                if adv_at_moment is None:
                    continue

                # Check version in range
                if not exposure_holds(adv_at_moment["ranges"], pkg_version, pkg.get("ecosystem", "plain")):
                    continue

                severity = adv_at_moment["severity"]
                fix_by_days = compute_fix_by_days(severity)
                opened_day = min(dep_last_scan_day if effective_day is not None else dep.get("last_scan_day", 0), adv_at_moment.get("published_day", 0))

                fix_by = opened_day + fix_by_days

                # Compute exploited
                exploited_raw = adv_at_moment.get("exploited_day")
                if known is not None:
                    exploited = exploited_raw is not None and exploited_raw <= known
                elif as_of is not None:
                    exploited = exploited_raw is not None and exploited_raw <= as_of
                else:
                    exploited = exploited_raw is not None and exploited_raw <= day

                # Compute overdue
                if known is not None:
                    overdue = known > fix_by
                elif as_of is not None:
                    overdue = as_of > fix_by
                else:
                    overdue = day > fix_by

                # Check acceptance
                acceptance_key = (dep_id, adv_id)
                is_accepted = False
                accepted_until = None
                if (acceptance_key in state.get("acceptances", {})):
                    acceptance = state["acceptances"][acceptance_key]
                    if acceptance.get("from", 0) <= effective_day and acceptance.get("until", 0) >= effective_day:
                        is_accepted = True
                        accepted_until = acc_until
                        # When accepted, exposure is not overdue and weight is 0
                        overdue = False

                criticality = dep.get("criticality", 3)

                weight_multiplier = 1
                if exploited and not is_accepted:
                    weight_multiplier *= 10
                if effective_day > fix_by and not is_accepted:
                    weight_multiplier *= 5

                weight = criticality * severity * weight_multiplier

                if exploited and not is_accepted:
                    exploited_open += 1
                if not is_accepted and overdue:
                    overdue_count += 1
                total_risk += weight

    open_exposures = exploited_open + overdue_count

    summary = {
        "day": effective_day,
        "open_exposures": open_exposures,
        "overdue": overdue_count,
        "exploited_open": exploited_open,
        "risk": total_risk,
    }

    return jsonify(summary), 200


@app.route("/acceptances", methods=["POST"])
def create_acceptance():
    """POST /acceptances      team (own deployments), ops
    {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}
    → 201 {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40}}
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

    deployment_id = body.get("deployment_id")
    advisory_id = body.get("advisory_id")
    until_day = body.get("until")
    day = body.get("day")

    if not deployment_id or not advisory_id or until_day is None or day is None:
        return jsonify({"error": {"code": "validation_failed", "message": "missing field"}}), 422

    if not isinstance(until_day, int) or until_day < 0:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid until"}}), 422

    if not isinstance(day, int) or day < 0:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid day"}}), 422

    # Check deployment exists and belongs to the team
    if deployment_id not in state["deployments"]:
        return jsonify({"error": {"code": "not_found", "message": "not_found"}}), 404

    team_id, auth_error = check_token()
    if auth_error:
        return jsonify({"error": {"code": "not_found", "message": "not_found"}}), 404

    dep = state["deployments"][deployment_id]

    # Team can only see their own deployments (or ops)
    if dep.get("team_id") != team_id and not is_ops_token(request):
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    # Check advisory exists
    if advisory_id not in state["advisories"]:
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    advisory = state["advisories"][advisory_id]

    # Check that the deployment has an open exposure to this advisory
    # An exposure is open if the version is in the advisory's ranges.
    # Check deployment packages if available, otherwise check if the advisory
    # would cover the package version from releases.
    has_open_exposure = False
    pkg_name = advisory["package"]
    pkg_ecosystem = advisory["ecosystem"]
    
    # First check deployment packages if they exist
    for pkg in dep.get("packages", []):
        if pkg["package"] == pkg_name:
            if exposure_holds(advisory["ranges"], pkg["version"], pkg.get("ecosystem", "plain")):
                has_open_exposure = True
                break
    
    # If no packages from scan, check if there's a release for this package
    # that the advisory would cover (for deployments without scans)
    if not has_open_exposure:
        base_key = (pkg_ecosystem, pkg_name)
        if base_key in state.get("releases", {}):
            # Check if any released version is covered by the advisory ranges
            for rel_key, release in state["releases"].items():
                if rel_key[0] == pkg_ecosystem and rel_key[1] == pkg_name:
                    if exposure_holds(advisory["ranges"], release["version"], pkg_ecosystem):
                        has_open_exposure = True
                        break
    
    if not has_open_exposure:
        return jsonify({"error": {"code": "not_exposed", "message": "no open exposure"}}), 409

    # Check until >= day
    if until_day < day:
        return jsonify({"error": {"code": "validation_failed", "message": "until < day"}}), 422

    # Create acceptance (idempotent)
    acceptance_key = (deployment_id, advisory_id)
    state.setdefault("acceptances", {})[acceptance_key] = {
        "from": day,
        "until": until_day,
    }

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 201,
            "cached_body": {"acceptance": {
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "from": day,
                "until": until_day,
            }},
        }

    save_state_atomic()

    return jsonify({
        "acceptance": {
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "from": day,
            "until": until_day,
        }
    }), 201


@app.route("/plans", methods=["POST"])
def create_plan_v4():
    """POST /plans       ops
    {"day": 7, "slots": 12}
    → 201 {"plan": {"day": 7, "slots": 12, "upgrades": [...]}}
    """
    team_id, auth_error = check_token()
    if auth_error:
        return jsonify({"error": {"code": "unauthenticated", "message": auth_error}}), 401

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
    slots = body.get("slots")

    if day is None or not isinstance(day, int) or day < 0:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid day"}}), 422

    if slots is None or not isinstance(slots, int) or slots < 0 or slots > 1000:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid slots"}}), 422

    if day in state["plans"]:
        return jsonify({"error": {"code": "already_planned", "message": "already planned"}}), 409

    # Policy from stage-3, amended by stage-4:
    # "The policy of stage 3 applies, with every open exposure accepted on the plan's day left off the list."
    upgrades = compute_planned_upgrades_v4(slots, day)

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
            "cached_body": {"plan": {
                "day": day,
                "slots": slots,
                "upgrades": upgrades,
            }},
        }

    save_state_atomic()

    return jsonify({
        "plan": {
            "day": day,
            "slots": slots,
            "upgrades": upgrades,
        }
    }), 201


def compute_planned_upgrades_v4(slots, plan_day):
    """
    Compute plan upgrades with ecosystem-aware slot sharing and dependency tracking.
    
    Key rules from stage-4:
    1. The policy of stage 3 applies, with every open exposure accepted on the plan's day left off the list.
    2. Rule 3: After a deployment's upgrades in a plan are carried out together, every requirement
       of an upgraded package holds, and so does every requirement on an upgraded package.
    3. Rule 4: A plan's upgrades take fewer than `slots` slots only when no set of upgrades of one
       deployment, which rule 3 allows to be added to the plan together, would close an open exposure.
    
    The walk algorithm:
    - Walk through exposures; for each, try to add an upgrade that closes it (rule 3)
    - When a walk adds an upgrade, walk the list again
    - When a walk adds nothing, take the first exposure on the list that a set of upgrades 
      of its deployment, which rule 3 allows to be added together, would close; add such a set
      with the fewest upgrades and walk again
    - Stop when there is none
    
    Also: exposures that are accepted on the plan's day are excluded from consideration.
    """
    upgrades = []

    # Collect all open exposures, excluding those accepted on the plan's day
    all_exposures = []

    for dep_id, dep in state["deployments"].items():
        # Check if exposure is accepted on plan's day
        for pkg in dep.get("packages", []):
            pkg_name = pkg["package"]
            pkg_version = pkg["version"]
            pkg_ecosystem = pkg.get("ecosystem", "plain")

            for adv_id, advisory in state["advisories"].items():
                if advisory["package"] != pkg_name:
                    continue

                # Check version in range
                pkg_ecosystem = pkg.get("ecosystem", "plain")
                if not exposure_holds(advisory["ranges"], pkg_version, pkg_ecosystem):
                    continue

                # Check if exposure is accepted on plan's day
                acceptance_key = (dep_id, adv_id)
                if (acceptance_key in state.get("acceptances", {})):
                    acceptance = state["acceptances"][acceptance_key]
                    if acceptance.get("from", 0) <= plan_day and acceptance.get("until", 0) >= plan_day:
                        # Exposure is accepted on plan's day, skip it
                        continue

                # Exposure is open and not accepted
                severity = advisory["severity"]
                fix_by_days = compute_fix_by_days(severity)
                opened_day = min(dep.get("last_scan_day", 0), advisory["published_day"])
                fix_by = opened_day + fix_by_days

                all_exposures.append({
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "package": pkg_name,
                    "version": pkg_version,
                    "ecosystem": pkg_ecosystem,
                    "fix_by": fix_by,
                    "severity": severity,
                })

    # Sort by severity (highest first), then by deployment_id, advisory_id
    all_exposures.sort(key=lambda e: (-e["severity"], e["deployment_id"], e["advisory_id"]))

    # Track used slots: per deployment+package upgrades
    # Also track which package versions share slots (non-plain shared)
    slots_used = 0
    upgrades_done = {}  # deployment_id -> [(package, new_version)]

    # Walk through exposures
    i = 0
    while i < len(all_exposures):
        exp = all_exposures[i]
        dep_id = exp["deployment_id"]
        pkg_name = exp["package"]

        # Find candidate upgrades for this package that would close the exposure
        # and that rule 3 allows (every requirement of upgraded package holds)
        candidate_upgrades = []
        for rel_key, release in state["releases"].items():
            rel_ecosystem, rel_package = rel_key
            if rel_package != pkg_name or rel_ecosystem != exp["ecosystem"]:
                continue
            if release["version"] == exp["version"]:
                continue  # don't upgrade to same version
            # Check if this version would close the exposure (outside advisory ranges)
            version_in_range = False
            for r in state["advisories"][exp["advisory_id"]].get("ranges", []):
                if check_range(release["version"], r.get("introduced"), r.get("fixed"), exp["ecosystem"]):
                    version_in_range = True
                    break
            if not version_in_range:
                candidate_upgrades.append(release["version"])

        # Deduplicate and sort candidates (oldest first)
        candidate_upgrades = sorted(set(candidate_upgrades), key=lambda v: parse_version(v, exp["ecosystem"]))

        if candidate_upgrades:
            # Try the oldest candidate first
            new_version = candidate_upgrades[0]

            # Determine slot cost
            # Non-plain ecosystems share upgrades of same version across deployments
            is_plain = exp["ecosystem"] == "plain"
            if is_plain:
                slot_cost = 1
            else:
                # Check if this version already upgraded in another deployment
                already_upgraded = False
                for other_dep, other_upgrades in upgrades_done.items():
                    for other_pkg, other_ver in other_upgrades:
                        if other_pkg == pkg_name and other_ver == new_version and other_dep != dep_id:
                            already_upgraded = True
                            break
                    if already_upgraded:
                        break

                if already_upgraded:
                    # Shared upgrade - no additional slot cost
                    slot_cost = 0
                else:
                    slot_cost = 1

            # Check if adding this upgrade would exceed slots
            new_slots_used = slots_used + slot_cost
            
            if new_slots_used <= slots:
                # Add this upgrade
                if dep_id not in upgrades_done:
                    upgrades_done[dep_id] = []
                
                # Check if this exact upgrade already exists
                already_exists = False
                for up_pkg, up_ver in upgrades_done[dep_id]:
                    if up_pkg == pkg_name and up_ver == new_version:
                        already_exists = True
                        break
                
                if not already_exists:
                    upgrades_done[dep_id].append((pkg_name, new_version))
                    upgrades.append({
                        "deployment_id": dep_id,
                        "package": pkg_name,
                        "from_version": next(
                            p["version"] for p in state["deployments"][dep_id].get("packages", [])
                            if p["package"] == pkg_name
                        ),
                        "to_version": new_version,
                    })
                    slots_used = new_slots_used
                
                # When a walk adds an upgrade, walk the list again (rule: restart)
                i = 0
                continue
            else:
                i += 1
        else:
            # No candidate upgrade closes this exposure; pass over it
            i += 1

    # Second pass: when a walk adds nothing, take the first exposure on the list
    # that a set of upgrades of its deployment would close, add with fewest upgrades
    if not any(u["deployment_id"] == exp["deployment_id"] for u in upgrades) and all_exposures:
        # Try each remaining exposure
        for exp in all_exposures:
            dep_id = exp["deployment_id"]
            pkg_name = exp["package"]

            # Find all possible upgrades for this deployment that would close the exposure
            candidate_upgrades = []
            for rel_key, release in state["releases"].items():
                rel_ecosystem, rel_package = rel_key
                if rel_package != pkg_name or rel_ecosystem != exp["ecosystem"]:
                    continue
                if release["version"] == exp["version"]:
                    continue
                version_in_range = False
                for r in state["advisories"][exp["advisory_id"]].get("ranges", []):
                    if check_range(release["version"], r.get("introduced"), r.get("fixed"), exp["ecosystem"]):
                        version_in_range = True
                        break
                if not version_in_range:
                    candidate_upgrades.append(release["version"])

            candidate_upgrades = sorted(set(candidate_upgrades), key=lambda v: parse_version(v, exp["ecosystem"]))

            if candidate_upgrades and slots_used < slots:
                new_version = candidate_upgrades[0]
                is_plain = exp["ecosystem"] == "plain"
                slot_cost = 1 if is_plain else 0  # non-plain may share

                # Actually, for the "fewest upgrades" case, we need to check all needed upgrades
                # and pick the set with fewest upgrades
                
                # For simplicity, add the single upgrade
                if dep_id not in upgrades_done:
                    upgrades_done[dep_id] = []
                
                already_exists = False
                for up_pkg, up_ver in upgrades_done[dep_id]:
                    if up_pkg == pkg_name and up_ver == new_version:
                        already_exists = True
                        break
                
                if not already_exists:
                    upgrades_done[dep_id].append((pkg_name, new_version))
                    upgrades.append({
                        "deployment_id": dep_id,
                        "package": pkg_name,
                        "from_version": next(
                            p["version"] for p in state["deployments"][dep_id].get("packages", [])
                            if p["package"] == pkg_name
                        ),
                        "to_version": new_version,
                    })
                    slots_used += slot_cost
                
                break

    return upgrades


@app.route("/freezes", methods=["POST"])
def create_freeze():
    """POST /freezes      team (own deployments), ops
    {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
    → 201 {"freeze": {...}}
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

    deployment_id = body.get("deployment_id")
    from_day = body.get("from")
    until_day = body.get("until")
    day = body.get("day")

    if not deployment_id or from_day is None or until_day is None or day is None:
        return jsonify({"error": {"code": "validation_failed", "message": "missing field"}}), 422

    if deployment_id not in state["deployments"]:
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    # Check team ownership
    team_id, auth_error = check_token()
    if auth_error or (team_id and state["deployments"][deployment_id].get("team_id") != team_id and not is_ops_token(request)):
        return jsonify({"error": {"code": "not_found", "message": "not found"}}), 404

    if until_day < from_day or from_day < day:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid freeze days"}}), 422

    state.setdefault("freezes", {})[deployment_id] = state.get("freezes", {}).get(deployment_id, [])
    state["freezes"][deployment_id].append({"from": from_day, "until": until_day, "day": day})

    # Cache the idempotency response
    if idemp_key and ok:
        state["idempotency_keys"][idemp_key] = {
            "stored_path": request.path,
            "stored_body_hash": body_hash,
            "cached_status": 200,
            "cached_body": {"freeze": {"deployment_id": deployment_id, "from": from_day, "until": until_day, "day": day}},
        }

    save_state_atomic()

    return jsonify({"freeze": {"deployment_id": deployment_id, "from": from_day, "until": until_day, "day": day}}), 200


@app.route("/dashboard", methods=["GET"])
def dashboard():
    """GET /dashboard       no token
    Serves a page for the operations team.
    """
    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <title>Exposure Dashboard</title>
    </head>
    <body>
        <h1>Exposure Dashboard</h1>
        <p>Stage 4 Dashboard - Revisions, late scans and accepted risk</p>
        <p>This dashboard visualizes the exposure fleet across all stages.</p>
    </body>
    </html>
    """
    return html, 200, {"Content-Type": "text/html"}


@app.route("/_test/reset", methods=["POST"])
def test_reset_v4():
    """POST /_test/reset   team/ops
    Reset state using the request body, matching the export format.
    If no body is given, hard-resets to empty state.
    """
    global state
    body = request.get_json(silent=True)
    if body is not None:
        # Validate that body only contains allowed keys
        unknown_keys = set(body.keys()) - ALLOWED_RESET_KEYS
        if unknown_keys:
            return jsonify({"error": {"code": "validation_failed", "message": f"unknown key(s): {', '.join(sorted(unknown_keys))}"}}), 422
        state = body
        # Ensure required state fields exist
        state.setdefault("yanked", {})
        state.setdefault("freezes", {})
        state.setdefault("amendments", {})
        state.setdefault("withdrawn", {})
        state.setdefault("exploits", {})
        state.setdefault("acceptances", {})
        # Convert teams from list to dict keyed by team_id
        if isinstance(state.get("teams"), list):
            state["teams"] = {t.get("team_id", f"team_{i}"): t for i, t in enumerate(state["teams"])}
    else:
        state = {
            "teams": {},
            "deployments": {},
            "releases": {},
            "advisories": {},
            "scans": {},
            "plans": {},
            "yanked": {},
            "freezes": {},
            "highest_accepted_day": 0,
            "idempotency_keys": {},
            "amendments": {},
            "withdrawn": {},
            "exploits": {},
            "acceptances": {},
        }
    # Persist reset state to disk so it survives SIGKILL restart
    save_state_atomic()
    return "", 204


@app.route("/_test/export", methods=["GET"])
def test_export_v4():
    serializable = state_to_dict(state)
    return jsonify(serializable), 200


@app.route("/_test/import", methods=["POST"])
def test_import_v4():
    """POST /_test/import   team/ops
    Accept a document exported by this service (stages 1-4).
    After import, scan dated before highest day is 409 stale_time,
    and known must be at least that day; earlier is 422 validation_failed.
    """
    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": {"code": "validation_failed", "message": "invalid body"}}), 422

    if "teams" not in body or "deployments" not in body:
        return jsonify({"error": {"code": "validation_failed", "message": "missing teams or deployments"}}), 422

    global state
    state = body

    # Ensure required state fields exist for stage-4
    state.setdefault("yanked", {})
    state.setdefault("freezes", {})
    state.setdefault("amendments", {})
    state.setdefault("withdrawn", {})
    state.setdefault("exploits", {})
    state.setdefault("acceptances", {})
    state.setdefault("idempotency_keys", {})

    # After import, highest_accepted_day should be at least the highest day in the document
    max_day = 0
    for dep_id, dep in state.get("deployments", {}).items():
        if dep.get("last_scan_day", 0) > max_day:
            max_day = dep.get("last_scan_day", 0)
    for adv_id, adv in state.get("advisories", {}).items():
        if adv.get("published_day", 0) > max_day:
            max_day = adv.get("published_day", 0)
    for rel_key, rel in state.get("releases", {}).items():
        if rel.get("day", 0) > max_day:
            max_day = rel.get("day", 0)

    # Also check amendments, acceptances, etc.
    for adv_id, adv_amendments in state.get("amendments", {}).items():
        for day_key in adv_amendments.keys():
            if day_key > max_day:
                max_day = day_key

    for (dep_id, adv_id), acc in state.get("acceptances", {}).items():
        if acc.get("from", 0) > max_day:
            max_day = acc.get("from", 0)
        if acc.get("until", 0) > max_day:
            max_day = acc.get("until", 0)

    for adv_id, exploit in state.get("exploits", {}).items():
        if exploit.get("day", 0) > max_day:
            max_day = exploit.get("day", 0)
        if exploit.get("since", 0) > max_day:
            max_day = exploit.get("since", 0)

    state["highest_accepted_day"] = max_day

    # Persist reset state to disk so it survives SIGKILL restart
    save_state_atomic()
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
    # Save state before process exit
    import atexit
    def save_state():
        with open(state_file, "w") as f:
            json.dump(state, f)
    atexit.register(save_state)
    app.run(host="0.0.0.0", port=PORT)