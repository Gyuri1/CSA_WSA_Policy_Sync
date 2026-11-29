

#!/usr/bin/env python3
"""
csa_wsa_sync_access.py  (v11 - script 2/3: CSA Internet Access rules -> WSA access policies)

Run order:  1. csa_wsa_sync_objects.py
            2. csa_wsa_sync_access.py       (this script)
            3. csa_wsa_sync_decryption.py

Reads csa_wsa_objects.json (written by script 1) and syncs:
  CSA rules            -> WSA access policies (membership, URL filtering, ADC, file inspection)
  CSA default rule     -> WSA global access policy
Rules whose objects have an error are NOT synced (existing WSA policy kept).

Exit codes: 0 = OK, 1 = failure or skipped rules (see admin_actions_access.txt)
"""
import argparse
import base64
import copy
import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import stat
import sys
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler, SysLogHandler

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    import sync_api_credentials as cred
except ImportError:
    sys.stderr.write("FATAL: sync_api_credentials.py not found next to this script.  ")
    sys.exit(2)

SCRIPT_VERSION = "v11"
SCRIPT_TAG = "access"

# ============================ Files (shared by the 3 scripts) ============================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OBJECTS_FILE = os.path.join(BASE_DIR, "csa_wsa_objects.json")
OBJECTS_DRYRUN_FILE = os.path.join(BASE_DIR, "csa_wsa_objects.dryrun.json")
LOCK_FILE = os.path.join(BASE_DIR, ".csa_wsa_sync.lock")
LOCK_WAIT = 900
LOG_FILE = os.path.join(BASE_DIR, "logs", "csa_wsa_sync.log")
ADMIN_REPORT = os.path.join(BASE_DIR, "admin_actions_access.txt")
STATE_FILE = os.path.join(BASE_DIR, "sync_state_access.json")

# ============================ Settings ============================
SYSLOG_HOST = None
SYSLOG_PORT = 514
HTTP_TIMEOUT = 30
REGISTRY_MAX_AGE = 6 * 3600     # seconds; older registry -> refused (run script 1 first)
REGISTRY_VERSIONS = ("v11",)
WSA_BACKUP_BEFORE_CHANGE = True
ON_RULE_ERROR = "skip"          # "skip": sync the other rules | "stop": no WSA change at all

MANAGE_GLOBAL_POLICY = True     # CSA default / catch-all rule -> WSA global access policy
GLOBAL_POLICY_PUT_NAME = "global policy"
GLOBAL_POLICY_NAMES = {"global_policy", "global policy", "Global Policy"}
DEFAULT_PROFILE = "global_identification_profile"
ALL_PROFILES = "_all_"
PROFILE_AUTH = "No Authentication"
AUTH_ALL = "All Authenticated Users"
AUTH_SELECTED = "Selected Groups and Users"     # VERIFY membership format with --dump-wsa
WSA_ALLOW_ACTION = "monitor"    # CSA 'allow' -> WSA 'monitor' (keeps security scanning)

POLICY_PREFIX = "CSA "          # WSA policy names: letters, digits, '.', ' ' ; max 40
POLICY_NAME_MAX = 40
POLICY_ORDER_START = 1
URL_CAT_MEMBERSHIP_AS_LIST = False
MANAGED_MARKER = "managed by csa->wsa sync"

ACTION_MAP = {"allow": "allow", "block": "block", "warn": "warn"}
ISOLATE_AS = None               # CSA 'isolate' -> None (rule skipped) | "block" | "warn" | "allow"
APP_WARN_AS = None              # CSA 'warn' on applications -> None | "block" | "monitor"
APP_SCOPE_MODE = "strict"       # app rule narrower than a later WSA policy: "strict" | "broaden" | "skip"

SYNC_FILE_INSPECTION = True     # copy the template sections resolved by script 1
FILE_INSPECTION_REQUIRED = True # True: file inspection error -> rule skipped; False: REVIEW only

# --- CSA rule condition attributes ---
A_SRC_ALL = "umbrella.source.all"
A_SRC_IDS = "umbrella.source.identity_ids"
A_SRC_TYPES = "umbrella.source.identity_type_ids"
A_SRC_NETOBJ = "umbrella.source.networkObjectIds"
A_SRC_NETGRP = "umbrella.source.networkObjectGroupIds"
A_SRC_IP = "umbrella.source.ip_address"
A_DST_ALL = "umbrella.destination.all"
A_DLIST = "umbrella.destination.destination_list_ids"
A_CATS = "umbrella.destination.category_ids"
A_CAT_LISTS = "umbrella.destination.category_list_ids"
A_APPS = "umbrella.destination.application_ids"
A_APP_LISTS = "umbrella.destination.application_list_ids"
A_APP_CATS = "umbrella.destination.application_category_ids"
A_DST_NETOBJ = "umbrella.destination.networkObjectIds"
A_DST_NETGRP = "umbrella.destination.networkObjectGroupIds"
A_DST_IP = "umbrella.destination.ip_address"
A_DST_LOGIC = "umbrella.destination.logical_operator"
HANDLED_ATTRS = {A_SRC_ALL, A_SRC_IDS, A_SRC_TYPES, A_SRC_NETOBJ, A_SRC_NETGRP, A_SRC_IP,
                 A_DST_ALL, A_DLIST, A_CATS, A_CAT_LISTS, A_APPS, A_APP_LISTS, A_APP_CATS,
                 A_DST_NETOBJ, A_DST_NETGRP, A_DST_IP, A_DST_LOGIC}
IGNORED_ATTRS = set()           # conditions you accept to drop
SILENT_SETTINGS = {"umbrella.default.traffic", "umbrella.logLevel"}
SETTING_HINTS = (
    ("decryption", "handled by csa_wsa_sync_decryption.py"),
    ("ips", "no IPS on the WSA - keep it in CSA / firewall"),
    ("posture", "no endpoint posture on the WSA"),
    ("tenantcontrol", "WSA HTTP ReWrite Profile with tenant restriction headers"),
    ("m365", "WSA Office 365 external feed / bypass settings"),
)

# --- WSA endpoints (AsyncOS 16.0) ---
WSA_LOGIN = "/v2.0/login"
WSA_ACCESS_POLICIES = "/v3.0/web_security/access_policies"
WSA_ID_PROFILES = "/v3.0/web_security/identification_profiles"
WSA_URL_CATEGORIES = "/v3.0/generic_resources/url_categories"
WSA_CONFIG_FILE = "/v3.0/system_admin/configuration_file"

log = logging.getLogger("csa_wsa_sync")


# ============================ Helpers ============================
def setup_logging(verbose):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    fmt = logging.Formatter(f"%(asctime)s %(levelname)-7s [{SCRIPT_TAG}] %(message)s")
    fh = RotatingFileHandler(LOG_FILE, maxBytes=10 * 1024 * 1024, backupCount=10)
    fh.setFormatter(fmt)
    log.addHandler(fh)
    if sys.stdout.isatty():
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        log.addHandler(sh)
    if SYSLOG_HOST:
        sy = SysLogHandler(address=(SYSLOG_HOST, SYSLOG_PORT))
        sy.setFormatter(logging.Formatter(f"csa_wsa_sync[{SCRIPT_TAG}]: %(levelname)s %(message)s"))
        log.addHandler(sy)
    log.setLevel(logging.DEBUG if verbose else logging.INFO)


def check_credentials_file():
    try:
        if os.stat(cred.__file__).st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            log.warning("%s is readable by group/others -> chmod 600 it", cred.__file__)
    except OSError:
        pass


def acquire_lock():
    lock = open(LOCK_FILE, "w")
    deadline = time.time() + LOCK_WAIT
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return lock
        except BlockingIOError:
            if time.time() > deadline:
                lock.close()
                return None
            time.sleep(5)


def make_session(retry_methods):
    s = requests.Session()
    retry = Retry(total=4, backoff_factor=2, status_forcelist=(429, 500, 502, 503, 504),
                  allowed_methods=frozenset(retry_methods), respect_retry_after_header=True,
                  raise_on_status=False)
    s.mount("https://", HTTPAdapter(max_retries=retry))
    return s


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def as_list(v):
    return [] if v is None else (v if isinstance(v, list) else [v])


def is_true(v):
    return v is True or str(v).lower() == "true"


def ip_values(v):
    out = []
    for x in as_list(v):
        if isinstance(x, dict):
            x = x.get("ip") or x.get("value") or x.get("address") or x.get("ipAddress") or ""
        out += [p.strip() for p in str(x).split(",") if p.strip()]
    return out


def _nets(values):
    try:
        return [ipaddress.ip_network(str(v).strip(), strict=False) for v in values]
    except ValueError:
        return None


def nets_overlap(a, b):
    na, nb = _nets(a), _nets(b)
    if na is None or nb is None:
        return True
    return any(x.version == y.version and x.overlaps(y) for x in na for y in nb)


def nets_within(inner, outer):
    ni, no = _nets(inner), _nets(outer)
    if ni is None or no is None:
        return False
    return all(any(x.version == y.version and x.subnet_of(y) for y in no) for x in ni)


def http_detail(e):
    r = getattr(e, "response", None)
    if r is None:
        return str(e)
    return f"{r.request.method} {r.url} -> HTTP {r.status_code} {r.text[:500]}"


def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True, ensure_ascii=False, default=str)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default
    except ValueError:
        log.warning("%s is corrupt - ignored", path)
        return default


def is_managed(p, field="policy_description"):
    return MANAGED_MARKER in str(p.get(field) or "").lower()


class AdminReport:
    """ERROR = rule not synced, REVIEW = synced, but check."""

    def __init__(self):
        self.items = []

    def _add(self, level, scope, msg, fix):
        item = (level, scope, msg, fix)
        if item not in self.items:
            self.items.append(item)

    def error(self, scope, msg, fix=""):
        self._add("ERROR", scope, msg, fix)

    def review(self, scope, msg, fix=""):
        self._add("REVIEW", scope, msg, fix)

    @property
    def errors(self):
        return [i for i in self.items if i[0] == "ERROR"]

    def log_all(self):
        for level, scope, msg, fix in self.items:
            (log.error if level == "ERROR" else log.warning)(
                "%s %s: %s%s", level, scope, msg, f" -> {fix}" if fix else "")

    def write(self, path, dry_run=False):
        lines = [f"# CSA -> WSA sync {SCRIPT_VERSION} [{SCRIPT_TAG}] - admin actions - {now_iso()}"
                 f"{'  [DRY-RUN]' if dry_run else ''}",
                 f"# {len(self.errors)} ERROR (rule NOT synced), "
                 f"{len(self.items) - len(self.errors)} REVIEW", ""]
        if not self.items:
            lines.append("No admin action required.")
        for n, (level, scope, msg, fix) in enumerate(self.items, 1):
            lines += [f"{n:>3}. [{level}] {scope}", f"     problem: {msg}"]
            if fix:
                lines.append(f"     fix:     {fix}")
            lines.append("")
        with open(path, "w") as f:
            f.write("             ".join(lines) + "                ")


# ============================ WSA client ============================
class WSAClient:
    def __init__(self, dry_run=False):
        self.base = f"https://{cred.WSA_HOST}:{cred.WSA_PORT}/wsa/api"
        self.dry = dry_run
        self.s = make_session(("GET",))      # never auto-retry modifying calls
        self.s.verify = cred.WSA_VERIFY_SSL
        if cred.WSA_VERIFY_SSL is False:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            log.warning("WSA: TLS certificate verification is DISABLED")
        self.s.headers.update({"Content-Type": "application/json", "Accept": "application/json"})

    def login(self):
        b64 = lambda v: base64.b64encode(v.encode()).decode()
        r = self.s.post(self.base + WSA_LOGIN, timeout=HTTP_TIMEOUT,
                        json={"data": {"userName": b64(cred.WSA_USERNAME),
                                       "passphrase": b64(cred.WSA_PASSWORD)}})
        r.raise_for_status()
        token = (r.json().get("data") or {}).get("jwtToken")
        if not token:
            raise RuntimeError("WSA login response contains no jwtToken")
        self.s.headers["jwtToken"] = token

    def request(self, method, path, **kw):
        for attempt in (1, 2):
            r = self.s.request(method, self.base + path, timeout=HTTP_TIMEOUT, **kw)
            refreshed = r.headers.get("jwtToken")
            if refreshed and refreshed != self.s.headers.get("jwtToken"):
                self.s.headers["jwtToken"] = refreshed
            if r.status_code == 401 and attempt == 1:
                self.login()
                continue
            return r

    def get_json(self, path, params=None):
        r = self.request("GET", path, params=params)
        r.raise_for_status()
        return r.json() if r.content else {}

    def access_policies(self, names=None):
        params = {"policy_names": names} if names else None
        return self.get_json(WSA_ACCESS_POLICIES, params).get("access_policies", [])

    def inventory(self, reg):
        """Live check: objects referenced by the payloads must still exist on the WSA."""
        raw_p = self.get_json(WSA_ID_PROFILES)
        profiles = {p.get("profile_name") for p in (raw_p.get("identification_profiles") or [])
                    if p.get("profile_name")} | {DEFAULT_PROFILE}
        raw_c = self.get_json(WSA_URL_CATEGORIES)
        pre = set(raw_c.get("predefined") or []) if isinstance(raw_c, dict) else set()
        cus = set(raw_c.get("custom") or []) if isinstance(raw_c, dict) else set()
        if not pre:
            pre = set((reg.get("wsa") or {}).get("predefined") or [])
            log.warning("WSA %s returned no predefined categories -> using the %d from the registry",
                        WSA_URL_CATEGORIES, len(pre))
        if not pre:
            raise RuntimeError("no WSA predefined URL categories known - check script 1")
        log.info("WSA inventory: %d profile(s), %d predefined / %d custom URL categories",
                 len(profiles), len(pre), len(cus))
        return {"profiles": profiles, "predefined": pre, "custom": cus}

    @staticmethod
    def _failed(r):
        if not r.ok:
            return True
        if not r.content:
            return False
        try:
            j = r.json()
        except ValueError:
            return False
        if not isinstance(j, dict):
            return False
        rc = j.get("res_code")
        return bool(j.get("error") or j.get("failure_list") or int(j.get("failure_count") or 0) > 0
                    or (isinstance(rc, int) and rc >= 400))

    def change(self, action, label, name, method, path, payload=None, params=None):
        log.info("WSA %s %s '%s'%s", action, label, name, " [DRY-RUN]" if self.dry else "")
        if payload is not None:
            log.debug("WSA payload: %s", json.dumps(payload))
        if self.dry:
            return True
        try:
            r = self.request(method, path, json=payload, params=params)
        except requests.RequestException as e:
            log.error("WSA %s %s '%s' FAILED: %s", action, label, name, e)
            return False
        if self._failed(r):
            log.error("WSA %s %s '%s' FAILED: HTTP %s %s", action, label, name, r.status_code,
                      r.text[:2000])
            return False
        log.info("WSA %s %s '%s' OK (HTTP %s)", action, label, name, r.status_code)
        return True

    def save_config(self):
        log.info("WSA: saving configuration before changes")
        try:
            r = self.request("PUT", WSA_CONFIG_FILE, files={"action": (None, "save")},
                             headers={"Content-Type": None})
        except requests.RequestException as e:
            log.error("WSA configuration save FAILED: %s", e)
            return False
        if self._failed(r):
            log.error("WSA configuration save FAILED: HTTP %s %s", r.status_code, r.text[:1000])
            return False
        return True


# ============================ Registry ============================
def load_registry(dry):
    path = OBJECTS_DRYRUN_FILE if dry and os.path.exists(OBJECTS_DRYRUN_FILE) else OBJECTS_FILE
    reg = load_json(path, None)
    if not isinstance(reg, dict) or not isinstance(reg.get("rules"), dict) \
            or not isinstance(reg.get("objects"), dict):
        raise RuntimeError(f"object registry {path} missing or invalid - run "
                           f"csa_wsa_sync_objects.py first")
    if reg.get("version") not in REGISTRY_VERSIONS:
        raise RuntimeError(f"registry version {reg.get('version')} not supported "
                           f"({REGISTRY_VERSIONS}) - update the scripts together")
    try:
        ts = datetime.strptime(str(reg.get("generatedAt")), "%Y-%m-%dT%H:%M:%S%z")
    except ValueError:
        raise RuntimeError(f"registry {path}: invalid generatedAt '{reg.get('generatedAt')}'")
    age = (datetime.now(timezone.utc) - ts).total_seconds()
    if age > REGISTRY_MAX_AGE:
        raise RuntimeError(f"registry {os.path.basename(path)} is {age / 3600:.1f} h old (max "
                           f"{REGISTRY_MAX_AGE / 3600:.0f} h) - run csa_wsa_sync_objects.py first")
    log.info("Registry %s from %s: %d rule(s)%s", os.path.basename(path), reg["generatedAt"],
             len(reg["rules"]), " [dry-run registry]" if reg.get("dryRun") else "")
    return reg, path


# ===== END OF PART 1/3 =====



# ============================ Translation (registry -> WSA access policies) ============================
def rule_tag(rid, r):
    return f"rule '{r['name']}' (id={rid}, prio={r['priority']})"


def cond_values(r):
    return {k: (v or {}).get("value") for k, v in r["conditions"].items()}


def wsa_policy_name(rid, rule):
    """WSA: letters, numbers, period and space only; max 40 characters."""
    name = re.sub(r"[^A-Za-z0-9. ]+", " ", str(rule["name"] or "rule"))
    name = re.sub(r"\s+", " ", name).strip()
    return f"{POLICY_PREFIX}{rid} {name}"[:POLICY_NAME_MAX].rstrip()


def setting_hint(name):
    key = re.sub(r"[^a-z0-9]", "", name.lower())
    for k, hint in SETTING_HINTS:
        if k in key:
            return hint
    return "no WSA access-policy equivalent - configure manually if required"


def _active(v):
    return v not in (None, False, "", 0, [], {}) and str(v).lower() not in ("false", "none", "log_none")


def add_profile(profiles, name):
    e = {"profile_name": name, "auth": PROFILE_AUTH}
    if e not in profiles:
        profiles.append(e)


def add_identity(profiles, e):
    """No-auth identity -> profile entry. AD group/user -> ONE merged entry per auth profile.
    VERIFY the auth membership format against an existing policy (--dump-wsa)."""
    if e.get("kind") != "auth":
        return add_profile(profiles, e["profile"])
    p, realm = e["profile"], e.get("realm")
    groups, users = as_list(e.get("groups")), as_list(e.get("users"))
    cur = next((x for x in profiles if x["profile_name"] == p and x["auth"] != PROFILE_AUTH), None)
    if cur is None:
        cur = {"profile_name": p, "auth": AUTH_SELECTED, "groups_and_users": {}}
        if realm:
            cur["auth_realm"] = realm
        profiles.append(cur)
    if cur["auth"] == AUTH_ALL:
        return
    if not groups and not users:
        cur.pop("groups_and_users", None)
        cur["auth"] = AUTH_ALL
        return
    gu = cur["groups_and_users"]
    if groups:
        ag = gu.setdefault("auth_group", [])
        slot = next((x for x in ag if x.get("realm") == realm), None)
        if slot is None:
            ag.append({"realm": realm, "groups": sorted(set(groups))})
        else:
            slot["groups"] = sorted(set(slot["groups"]) | set(groups))
    if users:
        gu["username"] = sorted(set(gu.get("username") or []) | set(users))


class Translator:
    def __init__(self, reg, live):
        self.reg, self.obj, self.live = reg, reg["objects"], live

    def entry(self, section, key, what, errors):
        """Registry object or None (problem appended to errors)."""
        e = (self.obj.get(section) or {}).get(str(key))
        if e is None:
            errors.append(f"{what} {key} not in the object registry (run csa_wsa_sync_objects.py)")
            return None
        if e.get("error"):
            errors.append(f"{what} {key}: {e['error']}")
            return None
        return e

    def translate(self, rid, r):
        """-> (translation dict, errors, reviews)."""
        errors, reviews = [], []
        cond, live = cond_values(r), self.live

        # ---- action
        if r["action"] == "isolate":
            if ISOLATE_AS in ACTION_MAP:
                action = ACTION_MAP[ISOLATE_AS]
                reviews.append(f"action 'isolate' translated to '{ISOLATE_AS}' (ISOLATE_AS)")
            else:
                action = None
                errors.append("action 'isolate' has no WSA equivalent (set ISOLATE_AS)")
        else:
            action = ACTION_MAP.get(r["action"])
            if not action:
                errors.append(f"action '{r['action']}' has no WSA equivalent (extend ACTION_MAP)")

        # ---- conditions / settings
        for attr in cond:
            if attr in IGNORED_ATTRS:
                reviews.append(f"condition '{attr}' ignored (IGNORED_ATTRS) - WSA matches MORE traffic")
            elif attr not in HANDLED_ATTRS:
                errors.append(f"condition '{attr}' has no WSA equivalent (IGNORED_ATTRS to drop it)")
        pid = (self.obj.get("ruleSecurityProfiles") or {}).get(str(rid))
        for name, val in sorted(r["settings"].items()):
            if name in SILENT_SETTINGS or not _active(val) or (pid and str(val) == str(pid)):
                continue
            reviews.append(f"rule setting '{name}'={val} not part of a WSA access policy - "
                           f"{setting_hint(name)}")

        # ---- sources
        profiles, subnets = None, []
        if not r["default"] and not is_true(cond.get(A_SRC_ALL)):
            ids, types = as_list(cond.get(A_SRC_IDS)), as_list(cond.get(A_SRC_TYPES))
            nets = [self.entry("networkObjects", v, "source network object", errors)
                    for v in as_list(cond.get(A_SRC_NETOBJ)) + as_list(cond.get(A_SRC_NETGRP))]
            if ip_values(cond.get(A_SRC_IP)):
                nets.append(self.entry("sourceIps", rid, "source IPs of rule", errors))
            nets = [n for n in nets if n]
            if ids or types:
                profiles = []
                for v in ids:
                    e = self.entry("identities", v, "identity", errors)
                    if e:
                        add_identity(profiles, e)
                for v in types:
                    e = self.entry("identityTypes", v, "identity type", errors)
                    if e:
                        add_profile(profiles, e["profile"])
                for e in nets:                    # identities + networks are OR in CSA
                    if e.get("profile"):
                        add_profile(profiles, e["profile"])
                    else:
                        errors.append("source network / IP condition has no auto identification "
                                      "profile - run csa_wsa_sync_objects.py")
            else:
                for e in nets:
                    subnets += [n for n in as_list(e.get("subnets")) if n not in subnets]

        # ---- destinations
        all_dst = r["default"] or is_true(cond.get(A_DST_ALL))
        pre, cus, apps = {}, {}, {}
        if all_dst and action:
            pre = {c: action for c in live["predefined"]}
        for v in as_list(cond.get(A_DLIST)):
            e = self.entry("destinationLists", v, "destination list", errors)
            if e and action:
                cus[e["wsa"]] = action
        if ip_values(cond.get(A_DST_IP)):
            e = self.entry("destinationIps", rid, "destination IPs of rule", errors)
            if e and action:
                cus[e["wsa"]] = action
        for v in as_list(cond.get(A_DST_NETOBJ)) + as_list(cond.get(A_DST_NETGRP)):
            e = self.entry("destinationNetworkObjects", v, "destination network object", errors)
            if e and action:
                cus[e["wsa"]] = action
        for v in as_list(cond.get(A_CATS)):
            e = self.entry("categories", v, "category", errors)
            if e and e.get("wsa") and action:
                pre[e["wsa"]] = action
            elif e and e.get("skip"):
                log.debug("%s: CSA category %s not synced (security / ignored)", rule_tag(rid, r), v)
        for v in as_list(cond.get(A_CAT_LISTS)):
            e = self.entry("categorySettings", v, "content category setting", errors)
            if e and action:
                for n in as_list(e.get("wsa")):
                    pre[n] = action
                for n in as_list(e.get("warn")):
                    pre[n] = "warn" if action == "block" else action

        # ---- applications -> WSA ADC
        wanted, monitor_only = [], False          # (adc app, source, explicit)
        for v in as_list(cond.get(A_APPS)):
            e = self.entry("applications", v, "application", errors)
            if e:
                wanted.append((e, f"application {v}", True))
        for v in as_list(cond.get(A_APP_LISTS)):
            e = self.entry("applicationLists", v, "application list", errors)
            if e:
                wanted += [(a, f"application list {v}", True) for a in as_list(e.get("apps"))]
        for v in as_list(cond.get(A_APP_CATS)):
            e = self.entry("applicationCategories", v, "application category", errors)
            if e:
                wanted += [(a, f"application category {v}", False) for a in as_list(e.get("apps"))]
        if wanted and action:
            app_action = {"allow": "monitor", "block": "block"}.get(action)
            if action == "warn":
                if APP_WARN_AS in ("block", "monitor"):
                    app_action = APP_WARN_AS
                    reviews.append(f"'warn' on applications translated to '{APP_WARN_AS}'")
                else:
                    errors.append("action 'warn' on applications - WSA ADC supports only "
                                  "block/monitor (set APP_WARN_AS)")
            if app_action == "monitor":
                monitor_only = True               # monitor = WSA default -> no ADC entries needed
                reviews.append(f"{len(wanted)} application(s) allowed in CSA -> WSA default "
                               f"(monitor), not listed in the ADC section")
                app_action = None
            elif not all_dst and (pre or cus):
                reviews.append("WSA app controls only apply to traffic of this policy's URL "
                               "categories (WSA policies cannot match by application)")
                          
            if app_action:
                unsupported = 0
                for a, src, explicit in wanted:
                    acts = {str(x).lower() for x in as_list(a.get("actions"))}
                    if acts and app_action not in acts:
                        if explicit:
                            errors.append(f"{src}: WSA ADC application '{a['wsa']}' does not "
                                          f"support '{app_action}' (only {sorted(acts)})")
                        else:
                            unsupported += 1
                        continue
                    apps.setdefault(a["wsa"], (a.get("category"), app_action))
                if unsupported:
                    reviews.append(f"{unsupported} application(s) of the application categories do "
                                   f"not support '{app_action}' -> not controlled on the WSA")

        # ---- file inspection (sections copied from the WSA templates by script 1)
        fi = {}
        if SYNC_FILE_INSPECTION and pid and action and action != "block":
            sp = (self.obj.get("securityProfiles") or {}).get(str(pid))
            fie = (sp or {}).get("fileInspection")
            problem = None
            if sp is None:
                problem = f"security profile {pid} not in the object registry"
            elif sp.get("error"):
                problem = f"security profile {pid}: {sp['error']}"
            elif fie and fie.get("error"):
                problem = f"file inspection of security profile {pid}: {fie['error']}"
            elif fie:
                fi = copy.deepcopy(fie.get("sections") or {})
            if problem:
                (errors if FILE_INSPECTION_REQUIRED else reviews).append(
                    problem + ("" if FILE_INSPECTION_REQUIRED else
                               " -> synced WITHOUT file inspection (WSA global settings apply)"))

        # ---- live WSA check
        for p in profiles or []:
            if p["profile_name"] not in live["profiles"]:
                errors.append(f"WSA identification profile '{p['profile_name']}' does not exist "
                              f"(any more) - run csa_wsa_sync_objects.py")
        for c in cus:
            if c not in live["custom"]:
                errors.append(f"WSA custom URL category '{c}' does not exist (any more)")
        if not all_dst:
            for c in pre:
                if c not in live["predefined"]:
                    errors.append(f"WSA predefined category '{c}' does not exist")

        if action and not all_dst and not (pre or cus or apps or monitor_only) and not errors:
            errors.append("no translatable destinations")
            
        t = {"rid": rid, "tag": rule_tag(rid, r), "rule": r, "action": action, "profiles": profiles,
             "subnets": subnets, "all_dst": all_dst, "pre": pre, "cus": cus, "apps": apps, "fi": fi}
        return t, errors, reviews


# ============================ Payloads ============================
def _group(d, allow_word=None):
    g = {}
    for cat, act in sorted(d.items()):
        g.setdefault(allow_word if (allow_word and act == "allow") else act, []).append(cat)
    return g


def url_filtering(t, is_global=False):
    uf = {} if is_global else {"state": "custom"}
    if t["cus"]:
        uf["custom_cats"] = _group(t["cus"], WSA_ALLOW_ACTION)
    if t["pre"]:
        uf["predefined_cats"] = _group(t["pre"], WSA_ALLOW_ACTION)
    if t["all_dst"]:
        uf["uncategorized_url"] = WSA_ALLOW_ACTION if t["action"] == "allow" else t["action"]
    return uf


def adc_section(apps):
    out = {}
    for name, (cat, act) in sorted(apps.items()):
        g = out.setdefault(cat or "Other", {})
        if act == "block":
            g.setdefault("block", []).append(name)
        else:
            g.setdefault("monitor", {})[name] = {}
    return {"state": "custom", "applications": out}


def membership_for(t):
    ids = ([{"profile_name": ALL_PROFILES, "auth": PROFILE_AUTH}] if t["profiles"] is None
           else copy.deepcopy(t["profiles"]))
    membership = {"identification_profiles": ids}
    if t["subnets"]:
        membership["subnets"] = list(t["subnets"])
    if not t["all_dst"]:
        value = {}
        if t["pre"]:
            value["predefined"] = sorted(t["pre"])
        if t["cus"]:
            value["custom"] = sorted(t["cus"])
        membership["url_categories"] = ([{"id_profile": "", "value": value}]
                                        if URL_CAT_MEMBERSHIP_AS_LIST else value)
    return membership


def policy_payload(name, t, order, apps):
    r = t["rule"]
    payload = {"policy_name": name, "policy_order": order,
               "policy_status": "enable" if r["enabled"] else "disable",
               "policy_description": f"CSA rule '{r['name']}' (id {t['rid']}, prio {r['priority']}, "
                                     f"{r['action']}) - managed by CSA->WSA sync",
               "membership": membership_for(t), "url_filtering": url_filtering(t)}
    if apps:
        payload["adc"] = adc_section(apps)
    payload.update(copy.deepcopy(t["fi"]))
    return payload


# ===== END OF PART 2/3 =====




# ============================ Scopes / first-match logic ============================
def scope(t):
    prof = None if t["profiles"] is None else {json.dumps(e, sort_keys=True) for e in t["profiles"]}
    return prof, list(t["subnets"])


def scope_covers(outer, inner):
    op, osub = outer
    ip_, isub = inner
    if op is not None and (ip_ is None or not ip_ <= op):
        return False
    if osub and (not isub or not nets_within(isub, osub)):
        return False
    return True


def scope_disjoint(a, b):
    if a[0] is not None and b[0] is not None and not (a[0] & b[0]):
        return True
    return bool(a[1] and b[1] and not nets_overlap(a[1], b[1]))


def is_catch_all(t):
    return t["profiles"] is None and not t["subnets"] and t["all_dst"]


def report_shadowing(translated, rep):
    catch_all = []
    for t in translated:
        for c in catch_all:
            if scope_covers(scope(c), scope(t)):
                rep.review(t["tag"], f"never matches on the WSA - {c['tag']} (all destinations, same "
                                     f"or wider users) matches first",
                           f"an identity mapped to '{DEFAULT_PROFILE}' covers ALL WSA users")
                break
        if t["all_dst"] and t["rule"]["enabled"]:
            catch_all.append(t)


def build_desired(tr, reg, managed, rep):
    """-> {"policies": {name: payload}, "global": payload|None, "keep": set, "stop": bool}"""
    rules = sorted(reg["rules"].items(), key=lambda kv: kv[1]["priority"])
    translated, slots, app_rules = [], [], []
    glob_t, catch, keep, stop, glob_skipped = None, None, set(), False, False
    for rid, r in rules:
       tag = rule_tag(rid, r)
       if catch:
           log.info("SKIP %s: unreachable - %s matches all sources and destinations first", tag, catch)
           continue
       t, errors, reviews = tr.translate(rid, r)
       for msg in reviews:
           rep.review(tag, msg)
       name = wsa_policy_name(rid, r)
       catch_all = r["default"] or is_catch_all(t)
       if errors:
           if not r["enabled"] and not r["default"]:
               rep.review(tag, "(disabled rule, not synced) " + "; ".join(errors))
           else:
               if catch_all:
                   what = "WSA global access policy NOT changed"
                   glob_skipped = True
                   catch = tag                   # later rules stay unreachable (as in CSA)
               elif name in managed:
                   what = f"existing WSA policy '{name}' kept unchanged"
               else:
                   what = "no WSA policy yet - its traffic matches the NEXT WSA policy"
               rep.error(tag, "; ".join(errors) + f" -> rule NOT synced, {what}",
                         "fix the objects (admin_actions_objects.txt), run csa_wsa_sync_objects.py, "
                         "then this script")
               stop = stop or ON_RULE_ERROR == "stop"
           if name in managed and not catch_all:
               keep.add(name)
               slots.append(name)
           continue
       if t["apps"] and r["enabled"]:
           app_rules.append(t)
       if catch_all:
           if not r["enabled"] and not r["default"]:
               rep.review(tag, "disabled catch-all rule not synced (WSA only has the global policy)")
               continue
           glob_t, catch = t, tag
           continue
       if t["all_dst"] or t["pre"] or t["cus"]:
           translated.append(t)
           slots.append(t)
       else:
           rep.review(tag, "application-only rule -> no own WSA policy; its app controls are applied "
                           "to the WSA policies of the same users that follow it")
   

    def apps_for(target_scope, target_prio, target_tag):
        out = {}
        for a in app_rules:
            if a["rule"]["priority"] > target_prio:
                continue
            sa = scope(a)
            if scope_disjoint(sa, target_scope):
                continue
            if not scope_covers(sa, target_scope):
                # Patch C
                if all(act == "monitor" for _, act in a["apps"].values()):
                    continue                      # monitor = WSA default -> nothing lost
                msg = f"app controls of {a['tag']} cover only part of this policy's users"
                if APP_SCOPE_MODE == "broaden":
                    rep.review(target_tag, msg + " -> applied to all of them (APP_SCOPE_MODE=broaden)")
                elif APP_SCOPE_MODE == "skip":
                    rep.review(target_tag, msg + " -> not applied (APP_SCOPE_MODE=skip)")
                    continue
                else:
                    rep.review(target_tag, msg + " -> not applied",
                               "make the CSA scopes match, or set APP_SCOPE_MODE = 'broaden'")
                    continue
            for n, v in a["apps"].items():
                out.setdefault(n, v)              # earlier rule wins
        return out

    report_shadowing(translated, rep)
    policies = {}
    for i, t in enumerate(slots):
        if isinstance(t, str):                    # kept (skipped) policy keeps its slot
            continue
        name = wsa_policy_name(t["rid"], t["rule"])
        if name in policies or name in keep:
            rep.error(t["tag"], f"WSA policy name '{name}' is not unique", "rename the CSA rule")
            continue
        policies[name] = policy_payload(name, t, POLICY_ORDER_START + i,
                                        apps_for(scope(t), t["rule"]["priority"], t["tag"]))

    glob = None
    if glob_t and MANAGE_GLOBAL_POLICY:
        glob = {"policy_name": GLOBAL_POLICY_PUT_NAME, "url_filtering": url_filtering(glob_t, True)}
        apps = apps_for((None, []), float("inf"), "WSA global policy")
        if apps:
            glob["adc"] = adc_section(apps)
        glob.update(copy.deepcopy(glob_t["fi"]))
    elif glob_t:
        rep.review(glob_t["tag"], "default/catch-all rule NOT synced (MANAGE_GLOBAL_POLICY=False)")
    elif not glob_skipped:
        rep.review("WSA global access policy", "no CSA default/catch-all rule -> global policy unchanged")
    return {"policies": policies, "global": glob, "keep": keep, "stop": stop}


def make_plan(acc, desired, hashes, managed, rep):
    """Order: DELETE stale managed policies -> CREATE/UPDATE in policy order -> global policy."""
    steps = []

    def add(action, method, name, payload, params, hkey, h, kind="pol", label="access policy"):
        steps.append({"action": action, "method": method, "name": name, "payload": payload,
                      "params": params, "hkey": hkey, "hash": h, "kind": kind, "label": label})

    # 1) stale managed policies (CSA rule removed); skipped rules keep their policy
    for name in sorted(managed - set(desired["policies"]) - desired["keep"]):
        add("DELETE", "DELETE", name, None, {"policy_names": name}, f"pol:{name}", None)

    # 2) create / update (dict order = WSA policy order)
    for name, payload in desired["policies"].items():
        h = digest(payload)
        if name in acc and name not in managed:
            rep.error(f"access policy '{name}'", "exists on the WSA but is NOT managed by this script",
                      "rename or delete it on the WSA")
            continue
        if name in managed and hashes.get(f"pol:{name}") == h:
            continue
        exists = name in managed
        add("UPDATE" if exists else "CREATE", "PUT" if exists else "POST", name,
            {"access_policies": [payload]}, None, f"pol:{name}", h)

    # 3) global access policy
    if desired["global"]:
        h = digest(desired["global"])
        if hashes.get("glob:global") != h:
            add("UPDATE", "PUT", GLOBAL_POLICY_PUT_NAME, {"access_policies": [desired["global"]]},
                None, "glob:global", h, kind="glob", label="global access policy")

    # forget hashes of policies that no longer exist anywhere
    for k in list(hashes):
        if k.startswith("pol:") and k[4:] not in acc and k[4:] not in desired["policies"]:
            hashes.pop(k)
    return steps


def execute(wsa, steps, hashes, n_pol):
    """n_pol = current number of non-global access policies (WSA limits policy_order)."""
    res = {"ok": 0, "failed": 0}
    for s in steps:
        if s["method"] == "DELETE" and not any((s["params"] or {}).values()):
            log.error("SAFETY: DELETE without policy name refused (would delete ALL access policies)")
            res["failed"] += 1
            continue
        payload, capped = s["payload"], False
        if payload and s["kind"] == "pol":
            pol = payload["access_policies"][0]
            limit = n_pol + 1 if s["action"] == "CREATE" else max(n_pol, 1)
            if pol.get("policy_order", 1) > limit:
                log.warning("WSA %s access policy '%s': policy_order %s > allowed %s -> using %s now, "
                            "corrected on the next run", s["action"], s["name"],
                            pol["policy_order"], limit, limit)
                payload = {"access_policies": [dict(pol, policy_order=limit)]}
                capped = True
        if wsa.change(s["action"], s["label"], s["name"], s["method"], WSA_ACCESS_POLICIES,
                      payload, s["params"]):
            res["ok"] += 1
            if s["action"] == "DELETE":
                n_pol -= 1
                hashes.pop(s["hkey"], None)
            else:
                if s["action"] == "CREATE" and s["kind"] == "pol":
                    n_pol += 1
                if wsa.dry or capped:
                    hashes.pop(s["hkey"], None)
                else:
                    hashes[s["hkey"]] = s["hash"]
        else:
            res["failed"] += 1
            hashes.pop(s["hkey"], None)
    return res


# ============================ Main flow ============================
def sync(args, state):
    reg, _ = load_registry(args.dry_run)
    wsa = WSAClient(dry_run=args.dry_run)
    wsa.login()
    live = wsa.inventory(reg)
    acc = {p.get("policy_name"): p for p in wsa.access_policies() if p.get("policy_name")}
    templates = set(reg.get("templates") or [])
    managed = {n for n, p in acc.items()
               if n not in GLOBAL_POLICY_NAMES and n not in templates and is_managed(p)}

    if not reg["rules"] and managed and not args.force:
        log.error("SAFETY STOP: registry has 0 rules, WSA has %d managed access policy(ies) - "
                  "nothing changed. Use --force if intentional.", len(managed))
        return 1

    rep = AdminReport()
    desired = build_desired(Translator(reg, live), reg, managed, rep)
    if args.force:
        state["objects"] = {}
    hashes = state.setdefault("objects", {})
    steps = make_plan(acc, desired, hashes, managed, rep)

    rep.write(ADMIN_REPORT, args.dry_run)
    rep.log_all()
    log.info("Translation: %d access policy(ies), %d kept (rule errors), global: %s, "
             "%d planned change(s), %d ERROR / %d REVIEW item(s)",
             len(desired["policies"]), len(desired["keep"]), "yes" if desired["global"] else "no",
             len(steps), len(rep.errors), len(rep.items) - len(rep.errors))

    if desired["stop"]:
        log.error("ON_RULE_ERROR=stop: WSA NOT changed - fix the items in %s", ADMIN_REPORT)
        return 1
    if not steps:
        log.info("WSA access policies already in sync")
        return 0 if not rep.errors else 1
    if WSA_BACKUP_BEFORE_CHANGE and not args.dry_run and not wsa.save_config():
        log.error("ABORT: WSA configuration backup failed - no WSA changes were made")
        return 1
    n_pol = len([n for n in acc if n not in GLOBAL_POLICY_NAMES])
    res = execute(wsa, steps, hashes, n_pol)
    log.info("WSA RESULT%s: %d OK, %d FAILED", " (SIMULATED, nothing changed)" if args.dry_run else "",
             res["ok"], res["failed"])
    return 0 if res["failed"] == 0 and not rep.errors else 1


def dump_wsa(name):
    """Diagnostics: raw JSON of WSA access policies (verify membership / amw_reputation format)."""
    wsa = WSAClient(dry_run=True)
    wsa.login()
    pols = wsa.access_policies(name or None)
    if not name:
        print("# WSA access policies (use --dump-wsa \"<name>\" for the full JSON)")
        for p in pols:
            print(f"  '{p.get('policy_name')}'  status={p.get('policy_status')}  "
                  f"{'(managed)' if is_managed(p) else ''}")
        return 0
    if not pols:
        print(f"Access policy '{name}' not found")
        return 1
    print(json.dumps(pols, indent=2, ensure_ascii=False))
    return 0


def main():
    ap = argparse.ArgumentParser(description="CSA -> WSA sync 2/3: access policies")
    ap.add_argument("--force", action="store_true",
                    help="re-push all managed access policies / override the 0-rule safety stop")
    ap.add_argument("--dry-run", action="store_true",
                    help="log planned WSA changes only (uses csa_wsa_objects.dryrun.json if present)")
    ap.add_argument("--dump-wsa", nargs="?", const="", metavar="POLICY",
                    help="print WSA access policy names, or the raw JSON of one policy")
    ap.add_argument("-v", "--verbose", action="store_true", help="debug logging (payloads)")
    args = ap.parse_args()

    setup_logging(args.verbose)
    check_credentials_file()
    if args.dump_wsa is not None:
        return dump_wsa(args.dump_wsa)

    lock = acquire_lock()
    if lock is None:
        log.error("Another sync script is still running after %ds - exiting", LOCK_WAIT)
        return 1
    log.info("===== CSA -> WSA sync [%s] start (%s)%s =====", SCRIPT_TAG, SCRIPT_VERSION,
             " (DRY-RUN)" if args.dry_run else "")
    state = load_json(STATE_FILE, {})
    rc = 1
    try:
        rc = sync(args, state)
    except Exception as e:
        log.error("Access sync FAILED: %s", http_detail(e),
                  exc_info=not isinstance(e, (requests.RequestException, RuntimeError)))
    finally:
        if not args.dry_run:
            state["last_run"] = now_iso()
            try:
                write_json(STATE_FILE, state)
            except OSError as e:
                log.error("Could not write state file %s: %s", STATE_FILE, e)
        log.info("===== CSA -> WSA sync [%s] end (rc=%s) =====", SCRIPT_TAG, rc)
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    return rc


if __name__ == "__main__":
    sys.exit(main())
