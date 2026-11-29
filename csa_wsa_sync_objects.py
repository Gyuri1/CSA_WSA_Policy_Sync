#!/usr/bin/env python3
"""
csa_wsa_sync_objects.py  (v11 - script 1/3: CSA objects -> WSA)

Run order:  1. csa_wsa_sync_objects.py      (this script)
            2. csa_wsa_sync_access.py
            3. csa_wsa_sync_decryption.py

This script:
  1. reads the CSA Internet Access policy (rules + every referenced object), logs CSA changes
  2. resolves every object for the WSA:
       identities / AD groups / users -> WSA identification profiles (+ realm, groups, users)
       network objects, source IPs    -> auto identification profiles CSANO<id> / CSASIP<rule>
       categories, category settings  -> WSA predefined URL categories
       destination lists, dest IPs    -> WSA custom URL categories (content in exports/)
       applications                   -> WSA ADC applications
       security profiles              -> decryption settings + file inspection (WSA templates)
  3. creates / updates / deletes the auto identification profiles on the WSA
  4. writes csa_wsa_objects.json (read by scripts 2 and 3) and admin_actions_objects.txt

Exit codes: 0 = OK, 1 = failure or unresolved objects (see admin_actions_objects.txt)



python3 -m py_compile csa_wsa_sync_objects.py
./csa_wsa_sync_objects.py --show-mappings      # every object with OK / ERROR + "used by"
./csa_wsa_sync_objects.py --dry-run -v         # -> csa_wsa_objects.dryrun.json
./csa_wsa_sync_objects.py                      # -> csa_wsa_objects.json + admin_actions_objects.txt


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
from logging.handlers import RotatingFileHandler, SysLogHandler
from urllib.parse import urljoin, urlparse

import difflib


import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    import sync_api_credentials as cred
except ImportError:
    sys.stderr.write("FATAL: sync_api_credentials.py not found next to this script")
    sys.exit(2)

SCRIPT_VERSION = "v11"
SCRIPT_TAG = "objects"
AD_SEP = chr(92)                # backslash for DOMAIN\group

# ============================ Files (shared by the 3 scripts) ============================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OBJECTS_FILE = os.path.join(BASE_DIR, "csa_wsa_objects.json")              # read by scripts 2 + 3
OBJECTS_DRYRUN_FILE = os.path.join(BASE_DIR, "csa_wsa_objects.dryrun.json")
LOCK_FILE = os.path.join(BASE_DIR, ".csa_wsa_sync.lock")
LOCK_WAIT = 900                 # seconds to wait for another sync script
LOG_FILE = os.path.join(BASE_DIR, "logs", "csa_wsa_sync.log")


A_APP_CATS = "umbrella.destination.application_category_ids"
 

# own files
ADMIN_REPORT = os.path.join(BASE_DIR, "admin_actions_objects.txt")
STATE_FILE = os.path.join(BASE_DIR, "sync_state_objects.json")
SNAPSHOT_FILE = os.path.join(BASE_DIR, "csa_internet_policy.json")
HISTORY_DIR = os.path.join(BASE_DIR, "history")
HISTORY_KEEP = 50
EXPORT_DIR = os.path.join(BASE_DIR, "exports")             # custom category contents for the WSA GUI
DUMP_FILE = os.path.join(BASE_DIR, "csa_rules_dump.json")
PROFILE_DUMP_FILE = os.path.join(BASE_DIR, "csa_security_profiles_dump.json")

# ============================ Settings ============================
SYSLOG_HOST = None              # e.g. "10.0.0.50"
SYSLOG_PORT = 514
HTTP_TIMEOUT = 30
MAX_DIFF_LINES = 300
DIFF_ITEMS_SHOWN = 20
WSA_BACKUP_BEFORE_CHANGE = True
MANAGED_MARKER = "managed by csa->wsa sync"   # description of every managed WSA object
DEFAULT_PROFILE = "global_identification_profile"

# --- auto identification profiles (no authentication) ---
AUTO_PROFILE_PREFIX_IDENTITY = "CSAID"        # CSAID<identityId>
AUTO_PROFILE_PREFIX_NETOBJ = "CSANO"          # CSANO<networkObjectId>
AUTO_PROFILE_PREFIX_SRCIP = "CSASIP"          # CSASIP<ruleId>
ID_PROFILE_PROTOCOLS = ["http", "https", "ftp"]
ID_PROFILE_IP_AS_STRING = True                # members.ip is a String
ID_PROFILE_NO_AUTH_METHOD = {}                # identification_method of auto profiles - VERIFY
AUTO_ENABLE_ADC = False                       # True: enable Application Control (ADC) if missing
WSA_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,63}$")   # letter first, letters/digits, max 64

# --- AD groups / users: automatic mapping ---
AD_AUTO = True                  # read WSA realms + auth identification profiles automatically
AD_AUTH_PROFILE = None          # None = auto-detect; set only if several WSA auth profiles exist
AD_REALM = None                 # None = realm referenced by the auth profile
AD_DOMAIN = None                # None = NetBIOS domain read from the WSA AD realm (VERIFY with -v)
AD_AUTO_REVIEW = True           # REVIEW item per auto-mapped group/user (False once verified)
USER_TYPE_MARKERS = ("user", "group")        # CSA identity types that need WSA authentication

# --- CSA Security Profiles: decryption + file inspection ---
SYNC_DECRYPTION = True
SYNC_FILE_INSPECTION = True
PROFILE_SYNC = SYNC_DECRYPTION or SYNC_FILE_INSPECTION
DECRYPT_IGNORE_APP_EXCEPTIONS = False         # True: accept that Do-Not-Decrypt apps ARE decrypted
NODECRYPT_DOMAINS_PREFIX = "CSANDD"           # WSA custom category for Do-Not-Decrypt domains
FILE_INSPECTION_TEMPLATE_ON = "CSATPL FileInspection On"    # WSA template access policy (DISABLED)
FILE_INSPECTION_TEMPLATE_OFF = None           # None: inherit the WSA global anti-malware settings
FILE_INSPECTION_SECTION = "amw_reputation"    # VERIFY: access policy section name (AsyncOS 16)
FILE_TYPE_SECTION = "objects"                 # VERIFY: access policy section name (AsyncOS 16)

SECURITY_PROFILE_SETTING_NAMES = ("umbrella.posture.webProfileId",)
SECURITY_PROFILE_SETTING_RE = re.compile(r"security[._-]?profile|webprofileid", re.I)
CSA_SECURITY_PROFILES = None                  # VERIFY: CSA API path of ONE profile, e.g. ".../{id}"
CSA_SECURITY_PROFILE_CANDIDATES = (
    "/policies/v2/securityProfiles/{id}",
    "/policies/v2/security-profiles/{id}",
    "/policies/v2/profiles/security/{id}",
    "/policies/v2/policies/{id}",
)

# --- CSA endpoints ---
CSA_RULES = "/policies/v2/rules"
CSA_RULES_PAGE_LIMIT = 1000
CSA_CATEGORY_SETTINGS = "/policies/v2/categorySettings"
CSA_CATEGORY_SETTINGS_LIMIT = 100
CSA_CATEGORIES = "/reports/v2/categories"
CSA_APPLICATIONS = "/reports/v2/applications"

CSA_APP_CATEGORY_CANDIDATES = (               # application category names, tried in order
    "/reports/v2/applications",               # data.categories
    "/appDiscovery/v2/applicationCategories", # VERIFY (App Discovery API)
)


CSA_IDENTITIES = "/reports/v2/identities"
CSA_IDENTITIES_BATCH = 100
CSA_DLISTS = "/policies/v2/destinationlists"
CSA_DLIST_PAGE_LIMIT = 100
CSA_TRUSTED_REDIRECT_DOMAINS = ("sse.cisco.com", "umbrella.com")
CSA_MAX_REDIRECTS = 5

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
A_DST_NETOBJ = "umbrella.destination.networkObjectIds"
A_DST_NETGRP = "umbrella.destination.networkObjectGroupIds"
A_DST_IP = "umbrella.destination.ip_address"
PRIVATE_ATTRS = ("umbrella.destination.private_application_ids",
                 "umbrella.destination.private_application_group_ids",
                 "umbrella.destination.private_resource_ids")
                 

                  
APP_CATEGORY_MAP = {
    # CSA application category ID or label -> exact WSA ADC category name (only if names differ)
    # "46": "Collaboration",
    "1":"Application Development and Testing",
    "46:":"Ad Publishing",
    "51":"Anonymizer"
}



# ============================ MAPPINGS ============================
IDENTITY_MAP = {
    # CSA identity ID or label -> EXISTING WSA identification profile (no authentication)
}
IDENTITY_SUBNETS = {
    # CSA identity ID or label -> source subnets; the script CREATES profile CSAID<id>
    # "123456789": ["10.10.0.0/16"],
}
USER_GROUP_MAP = {
    # optional OVERRIDES only - normally filled automatically (AD_AUTO)
    # "812345678": {"profile": "IDAuthAD", "realm": "CorpAD",
    #               "groups": ["CORP" + AD_SEP + "Sales"], "users": []},
}
IDENTITY_TYPE_MAP = {
    # CSA identity TYPE ID -> EXISTING WSA identification profile
    "1": DEFAULT_PROFILE,                    # identity type 1 (rule 'blocklist')
}
NETWORK_OBJECT_SUBNETS = {
    # CSA SOURCE network object / group ID -> IPs / CIDRs / ranges
}
DEST_NETWORK_OBJECT_MAP = {
    # CSA DESTINATION network object / group ID -> existing WSA custom URL category with the IPs
}
DESTLIST_DEFAULT_PREFIX = "CSADL"            # WSA custom category: CSADL<destListId>
DESTIP_PREFIX = "CSAIP"                      # WSA custom category for rule destination IPs
DESTLIST_MAP = {
    # CSA destination list ID -> existing WSA custom URL category name
}
APP_MAP = {
    # CSA application ID or label -> WSA ADC application name (only if names differ)
}
APPLICATION_LIST_MAP = {
    # CSA application list ID -> [WSA ADC application names]
}
RULE_CATEGORY_ID_FIELD = "id"
CATEGORY_AUTO_MATCH = True
CATEGORY_MAP = {
    "Cloud and Data Centers": "Infrastructure and Content Delivery Networks",
}
IGNORED_CATEGORIES = set()
CATEGORY_SETTING_MAP = {
    # "16335173": [...],
}
DECODE_CATEGORY_BITS = False                 # EXPERIMENTAL
CATEGORY_BITS_ID_FIELD = "legacyid"

RULE_SECURITY_PROFILE_MAP = {
    # CSA rule ID -> CSA security profile ID (only if the rule setting cannot be detected)
}
SECURITY_PROFILE_MAP = {
    "15051285": {
        "name": "AI-investigation",
        "decrypt": True,                # Decryption ON?
        "no_decrypt_categories": [],    # Do-Not-Decrypt categories, exact WSA names
        "no_decrypt_destlists": [],     # names or IDs
        "no_decrypt_domains": [],       #  WSA category CSANDD15051285
        "no_decrypt_apps": [],          # no WSA equivalent
        "file_inspection": True,        # CSA File Inspection ON?
        "file_type_block": [],          # CSA File Type Control blocked types (informational)
        "wsa_objects_template": None,   # WSA template access policy whose Objects block these types
    },
}

# --- WSA endpoints (AsyncOS 16.0) ---
WSA_LOGIN = "/v2.0/login"
WSA_ACCESS_POLICIES = "/v3.0/web_security/access_policies"
WSA_DECRYPTION_POLICIES = "/v3.0/web_security/decryption_policies"
WSA_ID_PROFILES = "/v3.0/web_security/identification_profiles"
WSA_URL_CATEGORIES = "/v3.0/generic_resources/url_categories"
WSA_ADC = "/v3.0/web_security/adc"
WSA_AUTH_REALMS = "/v3.0/network/auth_realms"
WSA_HTTPS_PROXY = "/v2.0/configure/security_services/proxy/https"
WSA_ACCEPTABLE_USE = "/v3.0/security_services/acceptable_use_control"
WSA_CONFIG_FILE = "/v3.0/system_admin/configuration_file"
GLOBAL_POLICY_NAME = "global_policy"

WSA_AMW = "/v3.0/security_services/anti_malware_and_reputation"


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
    """Shared lock of the 3 sync scripts; waits up to LOCK_WAIT seconds."""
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


def sanitize(value, maxlen=60):
    return re.sub(r"[^A-Za-z0-9_-]+", "_", str(value)).strip("_")[:maxlen]


def as_list(v):
    return [] if v is None else (v if isinstance(v, list) else [v])


def is_true(v):
    return v is True or str(v).lower() == "true"


def is_ip(value):
    try:
        ipaddress.ip_network(str(value).strip(), strict=False)
        return True
    except ValueError:
        return False


_RANGE_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})$")


def valid_subnet(value):
    v = str(value).strip()
    if is_ip(v):
        return True
    m = _RANGE_RE.match(v)
    return bool(m) and is_ip(m.group(1))


def ip_values(v):
    """CSA ip_address condition values -> flat list of IP / CIDR strings."""
    out = []
    for x in as_list(v):
        if isinstance(x, dict):
            x = x.get("ip") or x.get("value") or x.get("address") or x.get("ipAddress") or ""
        out += [p.strip() for p in str(x).split(",") if p.strip()]
    return out


def decode_bits(hexstr):
    try:
        n = int(str(hexstr or "0"), 16)
    except ValueError:
        return set()
    return {i for i in range(n.bit_length()) if (n >> i) & 1}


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


def lookup(table, key, label=None):
    """Map lookup by ID first, then by label."""
    return table.get(str(key)) or (table.get(label) if label else None)


def valid_wsa_name(name):
    return bool(WSA_NAME_RE.match(str(name)))


def destlist_wsa_name(dl_id):
    return DESTLIST_MAP.get(str(dl_id)) or f"{DESTLIST_DEFAULT_PREFIX}{dl_id}"


def destip_wsa_name(rid):
    return f"{DESTIP_PREFIX}{rid}"


def nodecrypt_domains_wsa_name(pid):
    return f"{NODECRYPT_DOMAINS_PREFIX}{pid}"


def is_managed(p, field="policy_description"):
    return MANAGED_MARKER in str(p.get(field) or "").lower()


def is_profile_setting(name):
    return name in SECURITY_PROFILE_SETTING_NAMES or bool(SECURITY_PROFILE_SETTING_RE.search(name))


def rule_security_profile(rid, rule):
    """-> (security profile ID, source) or (None, None). rule = normalized rule."""
    if str(rid) in RULE_SECURITY_PROFILE_MAP:
        return str(RULE_SECURITY_PROFILE_MAP[str(rid)]), "RULE_SECURITY_PROFILE_MAP"
    for name, val in sorted((rule.get("settings") or {}).items()):
        if is_profile_setting(name) and val not in (None, "", 0, False):
            return str(val), f"rule setting '{name}'"
    return None, None


def profile_destlist_refs():
    if not SYNC_DECRYPTION:
        return set()
    return {str(d) for p in SECURITY_PROFILE_MAP.values()
            for d in as_list(p.get("no_decrypt_destlists"))}


class AdminReport:
    """ERROR = object not resolved (rules using it are skipped by scripts 2 + 3), REVIEW = check."""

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
                 f"# {len(self.errors)} ERROR (rules using these objects are NOT synced), "
                 f"{len(self.items) - len(self.errors)} REVIEW", ""]
        if not self.items:
            lines.append("No admin action required.")
        for n, (level, scope, msg, fix) in enumerate(self.items, 1):
            lines += [f"{n:>3}. [{level}] {scope}", f"     problem: {msg}"]
            if fix:
                lines.append(f"     fix:     {fix}")
            lines.append("")
        with open(path, "w") as f:
            f.write("".join(lines) + "")


# ============================ CSA client ============================
class CSAClient:
    """Read-only CSA client. All reads are strict: any failure raises (no partial snapshots)."""

    def __init__(self):
        self.base = cred.CSA_BASE_URL.rstrip("/")
        self.s = make_session(("GET", "POST"))
        self.token, self.expiry = None, 0.0

    def _authenticate(self, force=False):
        if not force and self.token and time.time() < self.expiry - 60:
            return
        r = self.s.post(cred.CSA_TOKEN_URL, auth=(cred.CSA_API_KEY, cred.CSA_API_SECRET),
                        data={"grant_type": "client_credentials"}, timeout=HTTP_TIMEOUT)
        r.raise_for_status()
        j = r.json()
        self.token = j["access_token"]
        self.expiry = time.time() + int(j.get("expires_in", 3600))
        log.debug("CSA: access token acquired")

    def _send(self, method, url, params=None, body=None):
        """Follow redirects manually and keep the Bearer token (trusted HTTPS hosts only)."""
        for _ in range(CSA_MAX_REDIRECTS + 1):
            r = self.s.request(method, url, params=params, json=body, timeout=HTTP_TIMEOUT,
                               allow_redirects=False,
                               headers={"Authorization": f"Bearer {self.token}",
                                        "Accept": "application/json"})
            if r.status_code not in (301, 302, 303, 307, 308) or not r.headers.get("Location"):
                return r
            new_url = urljoin(url, r.headers["Location"])
            p = urlparse(new_url)
            host = (p.hostname or "").lower()
            if p.scheme != "https" or not any(host == d or host.endswith("." + d)
                                              for d in CSA_TRUSTED_REDIRECT_DOMAINS):
                raise RuntimeError(f"CSA redirect to untrusted location refused: {new_url}")
            url, params = new_url, None
        raise RuntimeError(f"CSA: too many redirects for {url}")

    def call(self, method, path, params=None, body=None):
        self._authenticate()
        for attempt in (1, 2):
            r = self._send(method, self.base + path, params, body)
            if r.status_code == 401 and attempt == 1:
                self._authenticate(force=True)
                continue
            r.raise_for_status()
            return r.json() if r.content else {}

    def get(self, path, params=None):
        return self.call("GET", path, params)

    @staticmethod
    def items(j):
        if isinstance(j, list):
            return j
        if isinstance(j, dict):
            for key in ("result", "results", "data", "items", "rules"):
                v = j.get(key)
                if isinstance(v, list):
                    return v
                if isinstance(v, dict):
                    inner = CSAClient.items(v)
                    if inner:
                        return inner
        return []

    @staticmethod
    def unwrap(d, key_field):
        for key in ("result", "data"):
            if isinstance(d, dict) and key_field not in d and isinstance(d.get(key), dict):
                d = d[key]
        return d if isinstance(d, dict) else {}

    def get_all(self, path, mode="offset", limit=100, max_pages=1000):
        out, last = [], None
        for i in range(max_pages):
            params = ({"limit": limit, "offset": i * limit} if mode == "offset"
                      else {"limit": limit, "page": i + 1})
            j = self.get(path, params)
            chunk = self.items(j)
            if chunk and chunk == last:              # API ignores paging -> stop
                break
            out.extend(chunk)
            last = chunk
            total = j.get("count") if isinstance(j, dict) else None
            if len(chunk) < limit or (isinstance(total, int) and len(out) >= total):
                break
        return out

    def list_rules(self):
        return self.get_all(CSA_RULES, limit=CSA_RULES_PAGE_LIMIT)

    def rule(self, rule_id):
        d = self.unwrap(self.get(f"{CSA_RULES}/{rule_id}"), "ruleId")
        if "ruleId" not in d:
            raise RuntimeError(f"CSA rule {rule_id}: unexpected response format")
        return d

    def destination_list_index(self):
        return {str(d.get("name") or "").strip().lower(): str(d.get("id"))
                for d in self.get_all(CSA_DLISTS, mode="page", limit=CSA_DLIST_PAGE_LIMIT)
                if d.get("id") is not None}

    def destination_list(self, dl_id):
        meta = self.unwrap(self.get(f"{CSA_DLISTS}/{dl_id}"), "id")
        dests = self.get_all(f"{CSA_DLISTS}/{dl_id}/destinations", mode="page",
                             limit=CSA_DLIST_PAGE_LIMIT)
        return meta, dests

    def category_catalog(self):
        cats = self.items(self.get(CSA_CATEGORIES))
        if not cats:
            raise RuntimeError("CSA category catalogue is empty")
        return {str(c["id"]): {"label": c.get("label"), "legacyid": c.get("legacyid"),
                               "type": str(c.get("type") or "content").lower(),
                               "deprecated": bool(c.get("deprecated"))}
                for c in cats if c.get("id") is not None}

    def application_catalog(self):
        j = self.get(CSA_APPLICATIONS)
        data = j.get("data") if isinstance(j, dict) else None
        apps = data.get("applications") if isinstance(data, dict) else self.items(j)
        return {str(a["id"]): {"label": a.get("label"),
                               "category": (a.get("category") or {}).get("label")}
                for a in as_list(apps) if isinstance(a, dict) and a.get("id") is not None}
                

    def application_categories(self, wanted=()):
        """{id: {"label": ...}} merged from CSA_APP_CATEGORY_CANDIDATES (non-strict: names only)."""
        out, wanted = {}, {str(w) for w in wanted}
        for path in CSA_APP_CATEGORY_CANDIDATES:
            try:
                j = self.get(path)
            except (requests.RequestException, ValueError) as e:
                log.debug("CSA %s not usable: %s", path, http_detail(e))
                continue
            data = j.get("data") if isinstance(j, dict) else None
            cats = data.get("categories") if isinstance(data, dict) else None
            if cats is None:
                cats = self.items(j)
            found = {str(c["id"]): {"label": c.get("label") or c.get("name")}
                     for c in as_list(cats) if isinstance(c, dict) and c.get("id") is not None}
            log.debug("CSA %s: %d application categories", path, len(found))
            for k, v in found.items():
                if v["label"] and not (out.get(k) or {}).get("label"):
                    out[k] = v
            if wanted and all((out.get(w) or {}).get("label") for w in wanted):
                break
        return out



                

    def category_settings(self):
        return {str(s.get("id")): s for s in
                self.get_all(CSA_CATEGORY_SETTINGS, mode="page", limit=CSA_CATEGORY_SETTINGS_LIMIT)}

    def identity_info(self, ids):
        """-> {id: {"label": ..., "type": ...}} (type e.g. directory_user, directory_group)."""
        out = {}
        ids = sorted({int(i) for i in ids if str(i).isdigit()})
        for i in range(0, len(ids), CSA_IDENTITIES_BATCH):
            chunk = ids[i:i + CSA_IDENTITIES_BATCH]
            j = self.call("POST", CSA_IDENTITIES, params={"limit": len(chunk)},
                          body={"identityids": chunk})
            for it in self.items(j):
                t = it.get("type") or {}
                out[str(it.get("id"))] = {"label": it.get("label"),
                                          "type": (t.get("type") or t.get("label") or "")
                                          if isinstance(t, dict) else str(t)}
        for i in ids:
            out.setdefault(str(i), {"label": None, "type": ""})
        return out

    def security_profile(self, pid, path=None):
        return self.get((path or CSA_SECURITY_PROFILES).format(id=pid))


# ============================ CSA snapshot ============================
def classify_rule(rule):
    """('internet' | 'private' | 'unknown', reason) - the 'Access' column in the CSA UI."""
    access = str(rule.get("ruleAccess") or "").strip().lower()
    if access in ("internet", "public_internet"):
        return "internet", f"ruleAccess={access}"
    if access in ("private", "private_network"):
        return "private", f"ruleAccess={access}"
    for st in rule.get("ruleSettings") or []:
        if st.get("settingName") == "umbrella.default.traffic":
            v = str(st.get("settingValue")).upper()
            if v == "PUBLIC_INTERNET":
                return "internet", "umbrella.default.traffic=PUBLIC_INTERNET"
            if v == "PRIVATE_NETWORK":
                return "private", "umbrella.default.traffic=PRIVATE_NETWORK"
    attrs = {c.get("attributeName") for c in rule.get("ruleConditions") or []}
    if attrs & set(PRIVATE_ATTRS):
        return "private", "private destination condition"
    if attrs & set(INTERNET_ATTRS):
        return "internet", "internet destination condition"
    return "unknown", f"ruleAccess={access or '-'}, conditions={sorted(attrs)}"


def normalize_rule(d):
    conds = {}
    for c in d.get("ruleConditions") or []:
        v = c.get("attributeValue")
        if isinstance(v, list):
            v = sorted(v, key=lambda x: json.dumps(x, sort_keys=True))
        conds[str(c.get("attributeName"))] = {"op": c.get("attributeOperator"), "value": v}
    return {"name": d.get("ruleName"), "description": d.get("ruleDescription"),
            "priority": int(d.get("rulePriority") or 0),
            "action": str(d.get("ruleAction") or "").lower(),
            "enabled": bool(d.get("ruleIsEnabled", True)), "default": bool(d.get("ruleIsDefault")),
            "access": str(d.get("ruleAccess") or "").lower(), "conditions": conds,
            "settings": {str(s.get("settingName")): s.get("settingValue")
                         for s in d.get("ruleSettings") or []}}


_VOLATILE_KEYS = {"createdAt", "modifiedAt", "modifiedBy", "createdBy", "lastModified"}


def _strip_volatile(o):
    if isinstance(o, dict):
        return {k: _strip_volatile(v) for k, v in o.items() if k not in _VOLATILE_KEYS}
    if isinstance(o, list):
        return [_strip_volatile(x) for x in o]
    return o


def read_security_profiles(csa, rules):
    out = {}
    if not PROFILE_SYNC:
        return out
    for rid, r in rules.items():
        pid, src = rule_security_profile(rid, r)
        if pid:
            e = out.setdefault(pid, {"rules": [], "source": src})
            e["rules"] = sorted(set(e["rules"]) | {rid})
    if CSA_SECURITY_PROFILES:
        for pid, e in out.items():
            raw = csa.unwrap(csa.security_profile(pid), "id")
            e["name"] = raw.get("name") or raw.get("profileName")
            e["content"] = _strip_volatile(raw)
    log.info("CSA: %d security profile(s) referenced", len(out))
    return out



        
def read_csa_policy(csa):
    """-> (policy, meta). 'policy' is compared between runs; 'meta' (who/when) is informational."""
    rules, meta = {}, {}
    stats = {"internet": 0, "private": 0, "unknown": 0}
    summaries = csa.list_rules()
    log.info("CSA: %d access rule(s) listed", len(summaries))
    for s in summaries:
        rid = s.get("ruleId")
        if rid is None:
            continue
        tag = f"'{s.get('ruleName')}' (id={rid}, prio={s.get('rulePriority')})"
        if str(s.get("ruleAccess") or "").lower() in ("private", "private_network"):
            stats["private"] += 1
            continue
        d = csa.rule(rid)
        d["ruleAccess"] = d.get("ruleAccess") or s.get("ruleAccess")
        kind, why = classify_rule(d)
        stats[kind] += 1
        if kind == "unknown":
            log.warning("CSA rule %s: access type unknown (%s) -> NOT synced", tag, why)
        if kind != "internet":
            continue
        rid = str(d.get("ruleId"))
        rules[rid] = normalize_rule(d)
        meta[rid] = {"modifiedBy": d.get("modifiedBy") or s.get("modifiedBy"),
                     "modifiedAt": d.get("modifiedAt") or s.get("modifiedAt")}
    log.info("CSA: %d Internet / %d Private / %d unknown access rule(s)",
             stats["internet"], stats["private"], stats["unknown"])

    def refs(attr):
        return sorted({str(v) for r in rules.values()
                       for v in as_list((r["conditions"].get(attr) or {}).get("value"))})

    # Do-Not-Decrypt destination lists may be given by NAME -> resolve to ID
    aliases, prof_refs = {}, profile_destlist_refs()
    names = sorted(x for x in prof_refs if not x.isdigit())
    if names:
        index = csa.destination_list_index()
        for n in names:
            aliases[n] = index.get(n.strip().lower())
            if aliases[n]:
                log.info("CSA destination list '%s' -> id %s", n, aliases[n])
            else:
                close = difflib.get_close_matches(n.strip().lower(), list(index), n=3, cutoff=0.5)
                log.error("CSA destination list '%s' (SECURITY_PROFILE_MAP) not found among %d CSA "
                          "destination lists%s", n, len(index),
                          f" - similar: {close}" if close else "")
                log.info("CSA destination lists: %s", sorted(index)[:50])
                

    wanted = (set(refs(A_DLIST)) | {x for x in prof_refs if x.isdigit()}
              | {v for v in aliases.values() if v})
    dlists = {}
    for dl_id in sorted(wanted):
        dmeta, dests = csa.destination_list(dl_id)                 # strict: failure raises
        dlists[dl_id] = {"name": dmeta.get("name"), "access": dmeta.get("access"),
                         "destinations": sorted({str(x.get("destination")).strip() for x in dests
                                                 if isinstance(x, dict) and x.get("destination")})}
    log.info("CSA: %d destination list(s) read", len(dlists))

    settings, sids = {}, refs(A_CAT_LISTS)
    if sids:
        all_settings = csa.category_settings()
        for sid in sids:
            st = all_settings.get(sid)
            settings[sid] = ({"name": st.get("name"), "categoryBits": st.get("categoryBits"),
                              "warnCategoryBits": st.get("warnCategoryBits")}
                             if st else {"missing": True})

    apps, app_ids = {}, refs(A_APPS)
    if app_ids:        
        catalog = csa.application_categories(acat_ids)
        apps = {a: catalog.get(a, {"label": None, "category": None}) for a in app_ids}
        
    app_cats, acat_ids = {}, refs(A_APP_CATS)
    if acat_ids:
        catalog = csa.application_categories()
        app_cats = {c: catalog.get(c, {"label": None}) for c in acat_ids}
        log.info("CSA: %d application category(ies) referenced", len(app_cats))
        

    policy = {"rules": rules, "destinationLists": dlists, "destlistAliases": aliases,
              "categorySettings": settings, "identities": csa.identity_info(refs(A_SRC_IDS)),
              "applications": apps, "applicationCategories": app_cats,
              "securityProfiles": read_security_profiles(csa, rules),
              "categoryCatalog": csa.category_catalog()}
    return policy, meta


# ============================ Snapshot + diff (CSA change log) ============================
def _short(v):
    if isinstance(v, list) and len(v) > DIFF_ITEMS_SHOWN:
        v = v[:DIFF_ITEMS_SHOWN] + [f"... +{len(v) - DIFF_ITEMS_SHOWN} more"]
    s = json.dumps(v, default=str, ensure_ascii=False)
    return s if len(s) <= 400 else s[:400] + "..."


def _scalar(x):
    return not isinstance(x, (dict, list))


def diff_values(old, new, path, out):
    if isinstance(old, dict) and isinstance(new, dict):
        for k in sorted(set(old) | set(new), key=str):
            p = f"{path}.{k}" if path else str(k)
            if k not in old:
                out.append(f"{p} added: {_short(new[k])}")
            elif k not in new:
                out.append(f"{p} removed (was {_short(old[k])})")
            else:
                diff_values(old[k], new[k], p, out)
    elif isinstance(old, list) and isinstance(new, list) and all(map(_scalar, old + new)):
        o, n = {json.dumps(x) for x in old}, {json.dumps(x) for x in new}
        added, removed = sorted(n - o), sorted(o - n)
        if added:
            out.append(f"{path} +{len(added)}: {_short([json.loads(x) for x in added])}")
        if removed:
            out.append(f"{path} -{len(removed)}: {_short([json.loads(x) for x in removed])}")
    elif old != new:
        out.append(f"{path}: {_short(old)} -> {_short(new)}")


def _label(o):
    return f"'{o.get('label')}'" if isinstance(o, dict) else f"'{o}'"


DIFF_SECTIONS = (
    ("rule", "rules",
     lambda o: f"'{o.get('name')}' (prio={o.get('priority')}, action={o.get('action')})"),
    ("destination list", "destinationLists", lambda o: f"'{o.get('name')}'"),
    ("destination list alias", "destlistAliases", lambda o: f"-> id {o}"),
    ("content category setting", "categorySettings", lambda o: f"'{o.get('name')}'"),
    ("security profile", "securityProfiles",
     lambda o: f"'{o.get('name') or '?'}' (rules {o.get('rules')})"),
    ("identity", "identities", _label),
    ("application", "applications", _label),
    ("CSA category", "categoryCatalog", _label),
)


def diff_policies(old, new, meta):
    lines = []
    for label, key, name in DIFF_SECTIONS:
        o, n = old.get(key) or {}, new.get(key) or {}
        for k in sorted(set(o) | set(n), key=str):
            by = ""
            if key == "rules" and (meta.get(k) or {}).get("modifiedBy"):
                by = f"  [by {meta[k]['modifiedBy']} at {meta[k].get('modifiedAt')}]"
            if k not in o:
                lines.append(f"ADDED    {label} {name(n[k])} id={k}{by}")
            elif k not in n:
                lines.append(f"REMOVED  {label} {name(o[k])} id={k}")
            elif o[k] != n[k]:
                sub = []
                diff_values(o[k], n[k], "" if isinstance(n[k], dict) else "value", sub)
                lines += [f"MODIFIED {label} {name(n[k])} id={k}: {s}{by}" for s in sub]
    return lines


def store_snapshot(policy, meta, previous, diffs):
    os.makedirs(HISTORY_DIR, exist_ok=True)
    ts = time.strftime("%Y%m%dT%H%M%S")
    if previous:
        write_json(os.path.join(HISTORY_DIR, f"csa_internet_policy_{ts}_previous.json"), previous)
    if diffs:
        with open(os.path.join(HISTORY_DIR, f"diff_{ts}.txt"), "w") as f:
            f.write("".join(diffs) + "")
    write_json(SNAPSHOT_FILE, {"capturedAt": now_iso(), "policy": policy, "meta": meta})
    for prefix in ("csa_internet_policy_", "diff_"):
        files = sorted(f for f in os.listdir(HISTORY_DIR) if f.startswith(prefix))
        for old in files[:-HISTORY_KEEP]:
            os.remove(os.path.join(HISTORY_DIR, old))


def track_changes(policy, meta, dry):
    """Log every CSA change against the stored snapshot (informational - the sync is stateless)."""
    stored = load_json(SNAPSHOT_FILE, None)
    if not isinstance(stored, dict) or not isinstance(stored.get("policy"), dict):
        log.info("INITIAL IMPORT: %d Internet Access rule(s) -> baseline", len(policy["rules"]))
        if not dry:
            store_snapshot(policy, meta, None, [])
        return
    if digest(stored["policy"]) == digest(policy):
        log.info("No CSA change (stored version from %s)", stored.get("capturedAt"))
        return
    diffs = diff_policies(stored["policy"], policy, meta)
    log.warning("CSA policy changed: %d difference(s) (stored version from %s)",
                len(diffs), stored.get("capturedAt"))
    for line in diffs[:MAX_DIFF_LINES]:
        log.info("DIFF %s", line)
    if len(diffs) > MAX_DIFF_LINES:
        log.info("DIFF ... %d more line(s) - full diff in %s", len(diffs) - MAX_DIFF_LINES, HISTORY_DIR)
    if not dry:
        store_snapshot(policy, meta, stored, diffs)


# ============================ Exports (custom category contents) ============================
def convert_destinations(dests):
    """CSA destinations -> WSA custom category 'sites' + 'regex' (domain + subdomains)."""
    sites, regex = set(), set()
    for raw in dests:
        v = re.sub(r"^[a-z]+://", "", str(raw).strip().lower())
        if not v:
            continue
        if is_ip(v):
            sites.add(v)
        elif "/" in v.strip("/"):
            regex.add(re.escape(v.rstrip("/")) + ".*")
        else:
            dom = v.strip("/").lstrip("*").lstrip(".")
            sites.update({dom, "." + dom})
    return sorted(sites), sorted(regex)


def export_category(name, entries, source):
    os.makedirs(EXPORT_DIR, exist_ok=True)
    sites, regex = convert_destinations(entries)
    with open(os.path.join(EXPORT_DIR, f"{sanitize(name)}.txt"), "w") as f:
        f.write(f"# WSA custom URL category '{name}'  <-  {source}")
        f.write("# Web Security Manager > Custom and External URL Categories > Sites:")
        f.write(", ".join(sites) + "")
        if regex:
            f.write("# Advanced > Regular Expressions (one per line):" + "".join(regex) + "")
    return digest([sites, regex])


def write_exports(policy):
    out = {}
    for dl_id, dl in policy["destinationLists"].items():
        name = destlist_wsa_name(dl_id)
        src = f"CSA destination list '{dl.get('name')}' (id {dl_id})"
        out[name] = {"digest": export_category(name, dl["destinations"], src), "source": src}
    for rid, r in policy["rules"].items():
        ips = ip_values((r["conditions"].get(A_DST_IP) or {}).get("value"))
        if ips:
            name = destip_wsa_name(rid)
            src = f"destination IPs of CSA rule '{r['name']}' (id {rid})"
            out[name] = {"digest": export_category(name, ips, src), "source": src}
    if SYNC_DECRYPTION:
        for pid, sp in SECURITY_PROFILE_MAP.items():
            doms = as_list(sp.get("no_decrypt_domains"))
            if doms:
                name = nodecrypt_domains_wsa_name(pid)
                src = f"Do-Not-Decrypt domains of CSA security profile '{sp.get('name', pid)}' ({pid})"
                out[name] = {"digest": export_category(name, doms, src), "source": src}
    return out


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
        self._https = "unread"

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

    def access_policies(self):
        return self.get_json(WSA_ACCESS_POLICIES).get("access_policies", [])

    def decryption_policies(self):
        return self.get_json(WSA_DECRYPTION_POLICIES).get("decryption_policies", [])

    def global_policy_categories(self):
        """Fallback: category names from the global policy URL filtering section."""
        pre, cus = set(), set()

        def collect(section, out):
            for k, v in (section or {}).items():
                if isinstance(v, list):
                    out.update(x for x in v if isinstance(x, str))
                elif isinstance(v, dict) and k in ("quota_based", "time_based", "redirect"):
                    out.update(v.keys())

        j = self.get_json(WSA_ACCESS_POLICIES, {"policy_names": GLOBAL_POLICY_NAME})
        for p in j.get("access_policies") or []:
            uf = p.get("url_filtering") or {}
            collect(uf.get("predefined_cats"), pre)
            collect(uf.get("custom_cats"), cus)
        return pre, cus

    def inventory(self):
        raw_p = self.get_json(WSA_ID_PROFILES)
        objs = {p.get("profile_name"): p for p in (raw_p.get("identification_profiles") or [])
                if p.get("profile_name")}
        raw_c = self.get_json(WSA_URL_CATEGORIES)
        predefined = set(raw_c.get("predefined") or []) if isinstance(raw_c, dict) else set()
        custom = set(raw_c.get("custom") or []) if isinstance(raw_c, dict) else set()
        if not predefined:
            log.warning("WSA %s returned no predefined categories -> reading the global policy",
                        WSA_URL_CATEGORIES)
            gp, gc = self.global_policy_categories()
            predefined |= gp
            custom |= gc
        if not predefined:
            raise RuntimeError("WSA reports NO predefined URL categories - enable Acceptable Use "
                               "Controls, check the license and the API user role")
        log.info("WSA inventory: %d profile(s), %d predefined / %d custom URL categories",
                 len(objs) + 1, len(predefined), len(custom))
        return {"profiles": set(objs) | {DEFAULT_PROFILE}, "profile_objs": objs,
                "predefined": predefined, "predefined_ci": {c.lower(): c for c in predefined},
                "custom": custom}

    def adc_info(self):
        try:
            j = self.get_json(WSA_ADC)
        except requests.RequestException as e:
            return {"ok": False, "apps": {}, "error": http_detail(e)}
        apps = {}
        for a in (j.get("adc_apps") or {}).values():
            if isinstance(a, dict) and a.get("name"):
                apps[a["name"].lower()] = {"name": a["name"], "category": a.get("cat_name"),
                                           "actions": a.get("possible_action") or []}
        return {"ok": bool(apps), "apps": apps,
                "error": "" if apps else "ADC returned no applications (Application Control disabled)"}

    def enable_adc(self):
        payload = {"acceptable_use_control": [{"Cisco Web Usage Controls": "Enable",
                                               "Application Control": "ADC"}]}
        return self.change("ENABLE", "acceptable use controls", "ADC", "POST",
                           WSA_ACCEPTABLE_USE, payload)

    def auth_realms(self):
        """-> {realm: {"kind": "ad"|"ldap", "domain": NetBIOS or None, "raw": {...}}} or None."""
        try:
            j = self.get_json(WSA_AUTH_REALMS)
        except requests.RequestException as e:
            log.debug("WSA auth realms not readable: %s", http_detail(e))
            return None
        log.debug("WSA %s raw response: %s", WSA_AUTH_REALMS, str(j)[:2000])
        items = j.get("auth_realms") if isinstance(j, dict) else j
        if isinstance(items, dict):
            items = [dict(v, name=k) if isinstance(v, dict) else {"name": k} for k, v in items.items()]
        out = {}
        for r in as_list(items):
            name = isinstance(r, dict) and (r.get("name") or r.get("realm_name"))
            if name:
                out[name] = {"kind": realm_kind(r), "domain": realm_domain(r), "raw": r}
        return out

    def https_enabled(self):
        if self._https == "unread":
            try:
                v = (self.get_json(WSA_HTTPS_PROXY).get("res_data") or {}).get("https_enabled")
                self._https = None if v is None else bool(v)
            except requests.RequestException:
                self._https = None
        return self._https

    def amp_enabled(self):
        """-> True / False (File Reputation filtering), or None if unknown (cached)."""
        if not hasattr(self, "_amp"):
            try:
                v = _find_key(self.get_json(WSA_AMW), ("file_reputation_filtering",))
                self._amp = None if v is None else v.lower() == "enable"
            except requests.RequestException as e:
                log.debug("WSA anti-malware settings not readable: %s", http_detail(e))
                self._amp = None
        return self._amp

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


# ============================ AD groups / users ============================
_DOMAIN_KEYS = ("netbios_domain", "netbios_domain_name", "netbios", "ad_domain",
                "domain", "domain_name", "workgroup")           # VERIFY with -v


def _find_key(o, keys):
    if isinstance(o, dict):
        for k in keys:
            v = o.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
        o = list(o.values())
    if isinstance(o, list):
        for v in o:
            if isinstance(v, (dict, list)):
                f = _find_key(v, keys)
                if f:
                    return f
    return None



def realm_kind(r):
    t = str(r.get("type") or r.get("realm_type") or "").lower()
    if t:
        return "ldap" if "ldap" in t else "ad"
    s = json.dumps(r, default=str).lower()
    return "ldap" if "ldap" in s and not ("active directory" in s or "ntlm" in s) else "ad"



def realm_domain(r):
    v = _find_key(r, _DOMAIN_KEYS)
    return (v.split(".")[0] if v else "").upper() or None    # corp.example.com -> CORP



        
class ADResolver:
    """CSA AD group / user identity -> WSA auth profile + realm + group/user name (from the WSA)."""
    fix = ("set AD_AUTH_PROFILE / AD_REALM / AD_DOMAIN, or map the identity in USER_GROUP_MAP "
           "(check with --show-mappings)")

    def __init__(self, inv, realms):
        self.realms, self.error = realms or {}, None
        self.candidates = {}                         # auth profile -> [realms it references]
        for pname, p in inv["profile_objs"].items():
            if is_managed(p, "description"):
                continue
            text = json.dumps(p, default=str)
            hits = sorted(r for r in self.realms if json.dumps(r) in text)
            if hits:
                self.candidates[pname] = hits
        self.profile, self.realm = AD_AUTH_PROFILE, AD_REALM
        if realms is None:
            self.error = "WSA authentication realms cannot be read via API"
        elif not self.realms:
            self.error = "no authentication realm on the WSA (Network > Authentication)"
        elif self.profile:
            if self.profile not in inv["profiles"]:
                self.error = f"AD_AUTH_PROFILE '{self.profile}' does not exist on the WSA"
            elif not self.realm:
                hits = self.candidates.get(self.profile) or []
                self.realm = hits[0] if len(hits) == 1 else None
        else:
            cands = [p for p, h in self.candidates.items() if not self.realm or self.realm in h]
            if len(cands) == 1:
                self.profile = cands[0]
                hits = self.candidates[self.profile]
                self.realm = self.realm or (hits[0] if len(hits) == 1 else None)
            elif not cands:
                self.error = "no WSA identification profile with authentication found"
            else:
                self.error = f"several WSA auth identification profiles {sorted(cands)}"
        if not self.error and not self.realm:
            self.realm = next(iter(self.realms)) if len(self.realms) == 1 else None
            if not self.realm:
                self.error = f"realm of auth profile '{self.profile}' not detectable"
        if not self.error and self.realm not in self.realms:
            self.error = f"AD_REALM '{self.realm}' does not exist on the WSA"
        info = self.realms.get(self.realm) or {}
        self.kind = info.get("kind", "ad")
        self.domain = AD_DOMAIN or info.get("domain")
        raw = info.get("raw") or {}
        self.group_attr = (_find_key(raw, ("group_name_attribute",)) or "cn").lower()
        self.user_attr = (_find_key(raw, ("username_attribute",)) or "samaccountname").lower()
        
    def summary(self):
        return (f"ERROR: {self.error}" if self.error else
                f"profile '{self.profile}', realm '{self.realm}' ({self.kind}), "
                f"domain {self.domain or '-'}, group attr {self.group_attr}, user attr {self.user_attr}")

    _PAREN_RE = re.compile(r"^(.*?)\s*\(([^()]+)\)\s*$")
    _DISPLAY_ATTRS = ("cn", "name", "displayname")

    def _name(self, label, is_user):
        """CSA labels: 'engineers', 'John Doe (jdoe@corp.com)', DN, plain."""
        s = str(label or "").strip()
        m = self._PAREN_RE.match(s)
        display, inner = (m.group(1).strip(), m.group(2).strip()) if m else (s, "")
        ref = inner or display
        if "@" in ref:
            login = ref.split("@", 1)[0]
        elif AD_SEP in ref:
            login = ref.rsplit(AD_SEP, 1)[1]
        else:
            dn = re.match(r"(?i)^cn=([^,]+)", ref)
            login = dn.group(1) if dn else ref
            if dn and not inner:
                display = login
        login, display = login.strip(), (display or login).strip()
        if self.kind == "ldap":
            attr = self.user_attr if is_user else self.group_attr
            if attr in self._DISPLAY_ATTRS:
                name = display
            elif attr == "userprincipalname" and "@" in ref:
                name = ref
            else:
                name = login
            return (name, None) if name else (None, f"no name in CSA label '{label}'")
        if is_user and not ("@" in ref or AD_SEP in ref):
            return None, f"user login not found in CSA label '{label}'"
        dom = self.domain or (ref.rsplit(AD_SEP, 1)[0].split(".")[0].upper() if AD_SEP in ref else None)
        if not dom:
            return None, "NetBIOS domain not found in the WSA AD realm -> set AD_DOMAIN"
        return dom + AD_SEP + login, None


    def map(self, label, itype):
        """-> (USER_GROUP_MAP-style entry, None) or (None, error)."""
        if self.error:
            return None, self.error
        if not label:
            return None, "CSA returned no label for the identity"
        is_user = "group" not in itype
        name, err = self._name(label, is_user)
        if err:
            return None, err
        return {"profile": self.profile, "realm": self.realm, "auto": True,
                "groups": [] if is_user else [name], "users": [name] if is_user else []}, None


# ============================ Object resolution ============================
CAT_FIX = "Web Security Manager > Custom and External URL Categories (content in exports/)"


def refs(policy, attr):
    return sorted({str(v) for r in policy["rules"].values()
                   for v in as_list((r["conditions"].get(attr) or {}).get("value"))})


def used_by(policy, attr, value):
    v = str(value)
    return [f"'{r['name']}' ({rid})" for rid, r in sorted(policy["rules"].items())
            if v in map(str, as_list((r["conditions"].get(attr) or {}).get("value")))]


def cond_values(r):
    return {k: v.get("value") for k, v in r["conditions"].items()}


def template_names():
    names = {FILE_INSPECTION_TEMPLATE_ON, FILE_INSPECTION_TEMPLATE_OFF}
    names |= {sp.get("wsa_objects_template") for sp in SECURITY_PROFILE_MAP.values()}
    return sorted(n for n in names if n) if SYNC_FILE_INSPECTION else []



def _all_keys(o):
    if isinstance(o, dict):
        for k, v in o.items():
            yield str(k)
            yield from _all_keys(v)
    elif isinstance(o, list):
        for v in o:
            yield from _all_keys(v)


class Resolver:
    """Resolves every CSA object for the WSA. Each entry carries its own 'error' (None = OK)."""

    def __init__(self, policy, wsa, inv, rep, state, exports):
        self.policy, self.wsa, self.inv, self.rep = policy, wsa, inv, rep
        self.state, self.exports = state, exports
        self.auto = {}                               # auto profile name -> (subnets, description)
        self.realms = wsa.auth_realms() if (AD_AUTO or USER_GROUP_MAP) else None
        self.ad = ADResolver(inv, self.realms) if AD_AUTO else None
        self._adc, self._acc = None, None

    def fail(self, e, scope, msg, fix=""):
        e["error"] = f"{e['error']}; {msg}" if e.get("error") else msg
        users = e.get("usedBy")
        self.rep.error(scope, msg + (f" (used by {', '.join(users)})" if users else ""), fix)
        return e

    def adc(self):
        if self._adc is None:
            self._adc = self.wsa.adc_info()
            if not self._adc["ok"] and AUTO_ENABLE_ADC and not self.wsa.dry:
                log.warning("WSA ADC not available (%s) -> enabling Application Control",
                            self._adc["error"])
                if self.wsa.enable_adc():
                    self._adc = self.wsa.adc_info()
        return self._adc

    def access_policy(self, name):
        if self._acc is None:
            self._acc = {p.get("policy_name"): p for p in self.wsa.access_policies()
                         if p.get("policy_name")}
        return self._acc.get(name)

    def custom_category(self, name, what, exported=False):
        """-> error text or None. REVIEW if the exported content is not confirmed yet."""
        if not valid_wsa_name(name):
            return (f"WSA custom category name '{name}' for {what} is invalid "
                    f"(letter first, letters/digits only, max 64)")
        if name not in self.inv["custom"]:
            hint = f" - create it with {EXPORT_DIR}/{sanitize(name)}.txt" if exported else ""
            return f"WSA custom URL category '{name}' for {what} does not exist{hint}"
        e = self.exports.get(name) if exported else None
        confirmed = self.state.get("exports_confirmed") or {}
        if e and confirmed.get(name) != e["digest"]:
            self.rep.review(f"custom URL category '{name}'",
                            f"content of {e['source']} "
                            f"{'changed' if name in confirmed else 'not yet confirmed'}",
                            f"update the WSA category with {EXPORT_DIR}/{sanitize(name)}.txt, "
                            f"then run --confirm-destlists")
        return None

    # ---- sources
    def identities(self):
        out, inv = {}, self.inv
        for iid, info in sorted(self.policy["identities"].items()):
            if not isinstance(info, dict):
                info = {"label": info, "type": ""}
            label, itype = info.get("label"), str(info.get("type") or "").lower()
            scope = f"CSA identity {iid} ('{label}', type {itype or '?'})"
            e = out[iid] = {"label": label, "type": itype, "kind": None,
                            "usedBy": used_by(self.policy, A_SRC_IDS, iid), "error": None}
            is_user = any(m in itype for m in USER_TYPE_MARKERS)
            ug = lookup(USER_GROUP_MAP, iid, label)
            prof = lookup(IDENTITY_MAP, iid, label)
            nets = lookup(IDENTITY_SUBNETS, iid, label)
            if not (ug or prof or nets) and self.ad and is_user:
                ug, err = self.ad.map(label, itype)
                if err:
                    self.fail(e, scope, err, ADResolver.fix)
                    continue
                if AD_AUTO_REVIEW:
                    self.rep.review(scope, f"auto-mapped to {(ug['groups'] or ug['users'])[0]} "
                                           f"(profile '{ug['profile']}', realm '{ug['realm']}')",
                                    "verify the name in the WSA realm, then set AD_AUTO_REVIEW = False")
            if ug:
                p, realm = ug.get("profile"), ug.get("realm")
                if p not in inv["profiles"]:
                    self.fail(e, scope, f"WSA auth identification profile '{p}' does not exist",
                              f"create it on the WSA with authentication (realm '{realm}')")
                elif self.realms is not None and realm and realm not in self.realms:
                    self.fail(e, scope, f"WSA authentication realm '{realm}' does not exist",
                              "Network > Authentication, or fix USER_GROUP_MAP")
                else:
                    e.update(kind="auth", profile=p, realm=realm,
                             groups=sorted(set(as_list(ug.get("groups")))),
                             users=sorted(set(as_list(ug.get("users")))), auto=bool(ug.get("auto")))
            elif prof:
                if prof not in inv["profiles"]:
                    self.fail(e, scope, f"WSA identification profile '{prof}' (IDENTITY_MAP) "
                                        f"does not exist", "create it on the WSA or fix IDENTITY_MAP")
                else:
                    e.update(kind="profile", profile=prof)
            elif nets:
                bad = [n for n in as_list(nets) if not valid_subnet(n)]
                if bad:
                    self.fail(e, scope, f"IDENTITY_SUBNETS has invalid entries {bad}",
                              "use IP / CIDR / range")
                else:
                    pname = f"{AUTO_PROFILE_PREFIX_IDENTITY}{iid}"
                    self.auto[pname] = (list(as_list(nets)), f"CSA identity {iid} '{label}'")
                    e.update(kind="profile", profile=pname, subnets=list(as_list(nets)))
            elif is_user:
                self.fail(e, scope, "user/group identity needs WSA authentication",
                          "create a WSA auth identification profile (AD/LDAP realm) - AD_AUTO maps it")
            else:
                self.fail(e, scope, "not mapped",
                          "map it in IDENTITY_MAP, or give its subnets in IDENTITY_SUBNETS")
        return out

    def identity_types(self):
        out = {}
        for tid in refs(self.policy, A_SRC_TYPES):
            e = out[tid] = {"profile": None, "usedBy": used_by(self.policy, A_SRC_TYPES, tid),
                            "error": None}
            prof, scope = IDENTITY_TYPE_MAP.get(tid), f"CSA identity type {tid}"
            if not prof:
                self.fail(e, scope, "not mapped", "map it in IDENTITY_TYPE_MAP")
            elif prof not in self.inv["profiles"]:
                self.fail(e, scope, f"WSA identification profile '{prof}' does not exist",
                          "create it on the WSA or fix IDENTITY_TYPE_MAP")
            else:
                e["profile"] = prof
        return out

    def network_sources(self):
        """Source network objects / IPs. An auto profile is only created where the rule ALSO has
        identities (CSA ORs them); otherwise script 2 uses membership subnets."""
        nos, sips = {}, {}
        for rid, r in sorted(self.policy["rules"].items()):
            c = cond_values(r)
            with_ids = bool(as_list(c.get(A_SRC_IDS)) or as_list(c.get(A_SRC_TYPES)))
            tag = f"'{r['name']}' ({rid})"
            for v in map(str, as_list(c.get(A_SRC_NETOBJ)) + as_list(c.get(A_SRC_NETGRP))):
                e = nos.setdefault(v, {"subnets": [], "profile": None, "usedBy": [],
                                       "error": None, "_p": False})
                e["usedBy"].append(tag)
                e["_p"] = e["_p"] or with_ids
            ips = ip_values(c.get(A_SRC_IP))
            if ips:
                sips[rid] = {"subnets": ips, "profile": None, "usedBy": [tag], "error": None,
                             "_p": with_ids}
        for v, e in nos.items():
            nets = [str(n).strip() for n in as_list(NETWORK_OBJECT_SUBNETS.get(v))]
            bad = [n for n in nets if not valid_subnet(n)]
            scope = f"CSA source network object {v}"
            if not nets:
                self.fail(e, scope, "not mapped", "add its IPs/CIDRs to NETWORK_OBJECT_SUBNETS "
                                                  "(CSA > Resources > Network Objects)")
            elif bad:
                self.fail(e, scope, f"NETWORK_OBJECT_SUBNETS has invalid entries {bad}",
                          "use IP, CIDR or range (e.g. 10.0.0.0/8, 10.1.1.1-50)")
            else:
                e["subnets"] = nets
                if e["_p"]:
                    e["profile"] = f"{AUTO_PROFILE_PREFIX_NETOBJ}{v}"
                    self.auto[e["profile"]] = (nets, f"CSA network object {v}")
        for rid, e in sips.items():
            bad = [n for n in e["subnets"] if not valid_subnet(n)]
            if bad:
                self.fail(e, f"source IPs of CSA rule {rid}", f"unsupported values {bad}",
                          "use IP / CIDR values in CSA")
            elif e["_p"]:
                e["profile"] = f"{AUTO_PROFILE_PREFIX_SRCIP}{rid}"
                self.auto[e["profile"]] = (e["subnets"], f"source IPs of CSA rule {rid}")
        for e in list(nos.values()) + list(sips.values()):
            e.pop("_p")
        return nos, sips

    # ---- categories
    def map_category(self, cat):
        """-> (wsa_name, problem). (None, None) = intentionally not synced."""
        label = cat.get("label")
        if cat.get("type", "content") != "content":
            return None, None                       # security category -> WSA WBRS/AMP
        if label in IGNORED_CATEGORIES or str(cat.get("id")) in IGNORED_CATEGORIES:
            return None, None
        wsa = CATEGORY_MAP.get(label) or CATEGORY_MAP.get(str(cat.get("id")))
        if not wsa and CATEGORY_AUTO_MATCH and label:
            wsa = self.inv["predefined_ci"].get(label.lower())
        if not wsa:
            return None, f"CSA category '{label}' (id={cat.get('id')}) has no WSA match"
        if wsa not in self.inv["predefined"]:
            return None, f"'{wsa}' is not a WSA predefined category"
        return wsa, None

    def category_index(self):
        idx = {"id": {}, "legacyid": {}}
        for cid, c in self.policy["categoryCatalog"].items():
            rec = dict(c, id=cid)
            idx["id"][cid] = rec
            if c.get("legacyid") is not None:
                idx["legacyid"][str(c["legacyid"])] = rec
        return idx

    def categories(self):
        idx, out = self.category_index(), {}
        for cid in refs(self.policy, A_CATS):
            cat = idx[RULE_CATEGORY_ID_FIELD].get(cid)
            e = out[cid] = {"label": (cat or {}).get("label"), "wsa": None, "skip": False,
                            "usedBy": used_by(self.policy, A_CATS, cid), "error": None}
            scope = f"CSA category {cid} ('{e['label']}')"
            if not cat:
                self.fail(e, scope, f"unknown ({RULE_CATEGORY_ID_FIELD})", "check RULE_CATEGORY_ID_FIELD")
                continue
            wsa, err = self.map_category(cat)
            if err:
                self.fail(e, scope, err, "map it in CATEGORY_MAP or accept dropping it in "
                                         "IGNORED_CATEGORIES")
            elif wsa:
                e["wsa"] = wsa
            else:
                e["skip"] = True                    # security category / IGNORED_CATEGORIES
        return out

    def category_settings(self):
        idx, out = self.category_index(), {}
        for sid, st in sorted(self.policy["categorySettings"].items()):
            e = out[sid] = {"name": st.get("name"), "wsa": [], "warn": [],
                            "usedBy": used_by(self.policy, A_CAT_LISTS, sid), "error": None}
            scope = f"CSA content category setting {sid} ('{st.get('name', '?')}')"
            if sid in CATEGORY_SETTING_MAP:
                for name in CATEGORY_SETTING_MAP[sid]:
                    if name in self.inv["predefined"]:
                        e["wsa"].append(name)
                    else:
                        self.fail(e, scope, f"'{name}' (CATEGORY_SETTING_MAP) is not a WSA "
                                            f"predefined category", "use the exact WSA names")
            elif DECODE_CATEGORY_BITS and not st.get("missing"):
                warn = decode_bits(st.get("warnCategoryBits"))
                for bit in sorted(decode_bits(st.get("categoryBits"))):
                    cat = idx[CATEGORY_BITS_ID_FIELD].get(str(bit))
                    name, err = self.map_category(cat) if cat else (None, None)
                    if err:
                        self.fail(e, scope, err, "map it in CATEGORY_MAP or IGNORED_CATEGORIES")
                    elif name:
                        (e["warn"] if bit in warn else e["wsa"]).append(name)
            else:
                self.fail(e, scope, "not mapped", "list its WSA categories in CATEGORY_SETTING_MAP "
                                                  "(or DECODE_CATEGORY_BITS = True)")
        return out

    # ---- destinations
    def destinations(self):
        dls, dips, dnos = {}, {}, {}
        for dl_id, dl in sorted(self.policy["destinationLists"].items()):
            name, scope = destlist_wsa_name(dl_id), f"CSA destination list {dl_id} ('{dl.get('name')}')"
            e = dls[dl_id] = {"name": dl.get("name"), "wsa": name, "entries": len(dl["destinations"]),
                              "usedBy": used_by(self.policy, A_DLIST, dl_id), "error": None}
            err = self.custom_category(name, scope, True)
            if err:
                self.fail(e, scope, err, CAT_FIX)
        for rid, r in sorted(self.policy["rules"].items()):
            if ip_values((r["conditions"].get(A_DST_IP) or {}).get("value")):
                name, scope = destip_wsa_name(rid), f"destination IPs of CSA rule {rid}"
                e = dips[rid] = {"wsa": name, "usedBy": [f"'{r['name']}' ({rid})"], "error": None}
                err = self.custom_category(name, scope, True)
                if err:
                    self.fail(e, scope, err, CAT_FIX)
        for v in sorted(set(refs(self.policy, A_DST_NETOBJ)) | set(refs(self.policy, A_DST_NETGRP))):
            name, scope = DEST_NETWORK_OBJECT_MAP.get(v), f"CSA destination network object {v}"
            e = dnos[v] = {"wsa": name, "error": None,
                           "usedBy": used_by(self.policy, A_DST_NETOBJ, v)
                           + used_by(self.policy, A_DST_NETGRP, v)}
            if not name:
                self.fail(e, scope, "not mapped", "create a WSA custom URL category with its IPs and "
                                                  "map it in DEST_NETWORK_OBJECT_MAP")
            else:
                err = self.custom_category(name, scope)
                if err:
                    self.fail(e, scope, err, CAT_FIX)
        return dls, dips, dnos


    def applications(self):
        apps, lists, cats = {}, {}, {}
        app_ids, list_ids = refs(self.policy, A_APPS), refs(self.policy, A_APP_LISTS)
        cat_ids = refs(self.policy, A_APP_CATS)
        if not (app_ids or list_ids or cat_ids):
            return apps, lists, cats
        adc = self.adc()
        fix = ("map it to the exact WSA ADC name in APP_MAP / APPLICATION_LIST_MAP / APP_CATEGORY_MAP; "
               "ADC: Security Services > Acceptable Use Controls > Application Control")

        def find(name):
            if not adc["ok"]:
                return None, f"WSA Application Control (ADC) not available: {adc['error']}"
            a = adc["apps"].get(str(name).lower())
            if not a:
                return None, f"WSA ADC application '{name}' not found"
            return {"wsa": a["name"], "category": a["category"], "actions": a["actions"]}, None

        for aid in app_ids:
            info = self.policy["applications"].get(aid) or {}
            name = lookup(APP_MAP, aid, info.get("label")) or info.get("label")
            e = apps[aid] = {"label": info.get("label"), "wsa": None, "category": None, "actions": [],
                             "usedBy": used_by(self.policy, A_APPS, aid), "error": None}
            scope = f"CSA application {aid} ('{info.get('label')}')"
            if not name:
                self.fail(e, scope, "unknown", "map it in APP_MAP")
                continue
            m, err = find(name)
            if err:
                self.fail(e, scope, err, fix)
            else:
                e.update(m)
        for lid in list_ids:
            e = lists[lid] = {"apps": [], "usedBy": used_by(self.policy, A_APP_LISTS, lid),
                              "error": None}
            scope = f"CSA application list {lid}"
            names = as_list(APPLICATION_LIST_MAP.get(lid))
            if not names:
                self.fail(e, scope, "not mapped", "list its WSA ADC application names in "
                                                  "APPLICATION_LIST_MAP (no CSA list API)")
            for n in names:
                m, err = find(n)
                if err:
                    self.fail(e, scope, err, fix)
                else:
                    e["apps"].append(m)

        adc_cats = {}
        for a in adc["apps"].values():
            if a.get("category"):
                adc_cats.setdefault(a["category"].lower(), {"name": a["category"], "apps": []})[
                    "apps"].append({"wsa": a["name"], "category": a["category"], "actions": a["actions"]})
        for cid in cat_ids:
            label = ((self.policy.get("applicationCategories") or {}).get(cid) or {}).get("label")
            e = cats[cid] = {"label": label, "wsa": None, "apps": [],
                             "usedBy": used_by(self.policy, A_APP_CATS, cid), "error": None}
            scope = f"CSA application category {cid} ('{label}')"
            if not adc["ok"]:
                self.fail(e, scope, f"WSA Application Control (ADC) not available: {adc['error']}", fix)
                continue
                
                
            name = lookup(APP_CATEGORY_MAP, cid, label) or label
            known = sorted(c["name"] for c in adc_cats.values())
            if not name:
                self.fail(e, scope, "CSA returned no name for this application category",
                          f"look up its name in the CSA rule (Destinations > Application Categories) "
                          f"and map the ID in APP_CATEGORY_MAP to one of {known}")
                continue
            m = adc_cats.get(str(name).lower())
            if not m:
                self.fail(e, scope, f"no WSA ADC application category '{name}'",
                          f"map it in APP_CATEGORY_MAP to one of {known}")
                continue
            
                
            
                
                
            e.update(wsa=m["name"], apps=sorted(m["apps"], key=lambda x: x["wsa"]))

        if self.wsa.https_enabled() is False:
            self.rep.review("WSA HTTPS proxy", "disabled - application controls only work for HTTP",
                            "enable Security Services > HTTPS Proxy")
        return apps, lists, cats



    # ---- security profiles
    def security_profiles(self):
        rsp = ({rid: rule_security_profile(rid, r)[0] for rid, r in sorted(self.policy["rules"].items())}
               if PROFILE_SYNC else {})
        out, confirmed = {}, self.state.get("profiles_confirmed") or {}
        for pid, snap in sorted((self.policy.get("securityProfiles") or {}).items()):
            sp = SECURITY_PROFILE_MAP.get(pid)
            pname = (sp or {}).get("name") or snap.get("name") or pid
            used = [f"rule {r}" for r in snap.get("rules", [])]
            e = out[pid] = {"name": pname, "rules": snap.get("rules", []), "decryption": None,
                            "fileInspection": None, "usedBy": used, "error": None}
            scope = f"CSA security profile '{pname}' ({pid})"
            if sp is None:
                self.fail(e, scope, "not in SECURITY_PROFILE_MAP", "copy its decryption / file "
                          "inspection settings from CSA > Secure > Security Profiles")
                continue
            if "content" in snap and confirmed.get(pid) != digest(snap["content"]):
                self.rep.review(scope, "profile content " + ("changed in CSA" if pid in confirmed
                                                              else "not yet confirmed"),
                                "verify SECURITY_PROFILE_MAP, then run --confirm-destlists")
            if SYNC_DECRYPTION:
                e["decryption"] = self.decryption(pid, sp, pname, used)
            if SYNC_FILE_INSPECTION:
                e["fileInspection"] = self.file_inspection(pid, sp, pname, used)
        for rid, pid in rsp.items():
            if not pid:
                self.rep.review(f"rule '{self.policy['rules'][rid]['name']}' ({rid})",
                                "no CSA security profile detected -> WSA global decryption / "
                                "anti-malware settings apply",
                                "set SECURITY_PROFILE_SETTING_NAMES or RULE_SECURITY_PROFILE_MAP")
        return out, rsp

    def decryption(self, pid, sp, pname, used):
        d = {"decrypt": is_true(sp.get("decrypt")), "noDecryptPredefined": [],
             "noDecryptCustom": [], "usedBy": used, "error": None}
        if not d["decrypt"]:
            return d                                  # nothing decrypted -> no exceptions
        scope = f"CSA security profile '{pname}' ({pid}) Do-Not-Decrypt"
        for c in as_list(sp.get("no_decrypt_categories")):
            if c in self.inv["predefined"]:
                d["noDecryptPredefined"].append(c)
            else:
                self.fail(d, scope, f"'{c}' is not a WSA predefined category",
                          "use the exact WSA category name")
        aliases = self.policy.get("destlistAliases") or {}
        for ref in map(str, as_list(sp.get("no_decrypt_destlists"))):
            dl_id = ref if ref.isdigit() else aliases.get(ref)
            if not dl_id:
                self.fail(d, scope, f"CSA destination list '{ref}' not found in CSA",
                          "use the exact list name or its numeric ID (CSA URL)")
                continue
            name = destlist_wsa_name(dl_id)
            err = self.custom_category(name, f"CSA destination list {dl_id} ('{ref}')", True)
            if err:
                self.fail(d, scope, err, CAT_FIX)
            else:
                d["noDecryptCustom"].append(name)
        if as_list(sp.get("no_decrypt_domains")):
            name = nodecrypt_domains_wsa_name(pid)
            err = self.custom_category(name, f"Do-Not-Decrypt domains of profile {pid}", True)
            if err:
                self.fail(d, scope, err, CAT_FIX)
            else:
                d["noDecryptCustom"].append(name)
        if as_list(sp.get("no_decrypt_apps")):
            msg = (f"applications {as_list(sp.get('no_decrypt_apps'))} have no WSA equivalent "
                   f"(decryption policies match URL categories only)")
            if DECRYPT_IGNORE_APP_EXCEPTIONS:
                self.rep.review(scope, msg + " -> these apps ARE decrypted on the WSA")
            else:
                self.fail(d, scope, msg, "put the app domains into no_decrypt_domains, or set "
                                         "DECRYPT_IGNORE_APP_EXCEPTIONS = True")
        d["noDecryptPredefined"] = sorted(set(d["noDecryptPredefined"]))
        d["noDecryptCustom"] = sorted(set(d["noDecryptCustom"]))
        return d

    def file_inspection(self, pid, sp, pname, used):
        fi = {"enabled": is_true(sp.get("file_inspection")),
              "fileTypes": as_list(sp.get("file_type_block")), "sections": {},
              "usedBy": used, "error": None}
        scope = f"CSA security profile '{pname}' ({pid}) file inspection"

        def copy_from(tpl, section, what):
            pol = self.access_policy(tpl)
            if pol is None:
                return self.fail(fi, scope, f"WSA template access policy '{tpl}' not found",
                                 f"create it in the WSA GUI (Access Policies), DISABLED, without "
                                 f"'{MANAGED_MARKER}' in the description, and configure {what}")
            if is_managed(pol):
                return self.fail(fi, scope, f"WSA template '{tpl}' carries the managed marker",
                                 "remove the marker from its description")
            if str(pol.get("policy_status")).lower() == "enable":
                self.rep.review(f"WSA template '{tpl}'", "template is ENABLED - it matches traffic",
                                "disable it in the WSA GUI")
            sec = pol.get(section)
            if not isinstance(sec, dict) or not sec:
                return self.fail(fi, scope, f"WSA template '{tpl}' has no '{section}' section",
                                 f"configure {what} in the template, or fix FILE_INSPECTION_SECTION "
                                 f"/ FILE_TYPE_SECTION (check the GET payload with -v)")
            fi["sections"][section] = copy.deepcopy(sec)
            if section == FILE_INSPECTION_SECTION and fi["enabled"]:
                keys = " ".join(_all_keys(sec)).lower()
                if not re.search(r"amp|file_rep|file_analysis|adv_malware", keys):
                    self.rep.review(f"WSA template '{tpl}'",
                                    "Anti-Malware section has no AMP File Reputation / File Analysis "
                                    "settings -> CSA File Inspection is NOT reproduced",
                                    "Security Services > Anti-Malware and Reputation: enable AMP "
                                    "(license); then enable File Reputation + File Analysis in the "
                                    "template and check with: csa_wsa_sync_access.py --dump-wsa "
                                    f"\"{tpl}\"")
            

        if fi["enabled"]:
            if FILE_INSPECTION_TEMPLATE_ON:
                copy_from(FILE_INSPECTION_TEMPLATE_ON, FILE_INSPECTION_SECTION,
                          "Anti-Malware and Reputation (AMP File Reputation + File Analysis ON)")
            else:
                self.fail(fi, scope, "File Inspection is ON but no WSA template is set",
                          "set FILE_INSPECTION_TEMPLATE_ON")
        elif FILE_INSPECTION_TEMPLATE_OFF:
            copy_from(FILE_INSPECTION_TEMPLATE_OFF, FILE_INSPECTION_SECTION,
                      "Anti-Malware and Reputation (File Analysis OFF)")
        tpl = sp.get("wsa_objects_template")
        
        if fi["enabled"] and self.wsa.amp_enabled() is False:
            self.fail(fi, scope, "WSA File Reputation (AMP) is disabled globally",
                      "Security Services > Anti-Malware and Reputation > Malware Analytics: enable "
                      "File Reputation Filtering + File Analysis, Commit")
        
        
        if tpl:
            copy_from(tpl, FILE_TYPE_SECTION, f"Objects (blocked file types {fi['fileTypes'] or '?'})")
        elif fi["fileTypes"]:
            self.fail(fi, scope, f"File Type Control blocks {fi['fileTypes']} but no WSA objects "
                                 f"template is set",
                      "create a WSA template access policy whose Objects block these types and set "
                      "'wsa_objects_template' in SECURITY_PROFILE_MAP")
        return fi

    def resolve(self):
        nos, sips = self.network_sources()
        dls, dips, dnos = self.destinations()
        apps, alists, acats = self.applications()
        sps, rsp = self.security_profiles()
        return {"identities": self.identities(), "identityTypes": self.identity_types(),
                "networkObjects": nos, "sourceIps": sips, "categories": self.categories(),
                "categorySettings": self.category_settings(), "destinationLists": dls,
                "destinationIps": dips, "destinationNetworkObjects": dnos,
                "applications": apps, "applicationLists": alists, "applicationCategories": acats,
                "securityProfiles": sps, "ruleSecurityProfiles": rsp}




# ============================ WSA auto identification profiles ============================

def auto_profile_payload(name, subnets, description):
    ip = ", ".join(subnets) if ID_PROFILE_IP_AS_STRING else list(subnets)
    p = {"profile_name": name, "status": "enable",
         "description": f"{description} - {MANAGED_MARKER}",
         "members": {"protocols": list(ID_PROFILE_PROTOCOLS), "ip": ip}}
    if ID_PROFILE_NO_AUTH_METHOD:
        p["identification_method"] = dict(ID_PROFILE_NO_AUTH_METHOD)
    return p


def sync_profiles(wsa, inv, auto, state, rep, dry):
    """Create / update managed auto profiles; delete stale ones only if no WSA policy uses them.
    -> (set of auto profile names that are NOT usable, number of failed WSA changes)."""
    hashes = state.setdefault("objects", {})
    pobjs = inv["profile_objs"]
    managed = {n for n, p in pobjs.items() if is_managed(p, "description")}
    n_prof = len([n for n in pobjs if n != DEFAULT_PROFILE])
    desired = {n: auto_profile_payload(n, nets, d) for n, (nets, d) in sorted(auto.items())}
    steps, bad = [], set()

    for name, payload in desired.items():
        h = digest(payload)
        if name in pobjs and name not in managed:
            rep.error(f"identification profile '{name}'",
                      "exists on the WSA but is NOT managed by this script",
                      "rename or delete it on the WSA")
            bad.add(name)
            continue
        if name in managed:
            if hashes.get(f"prof:{name}") != h:
                steps.append(("UPDATE", "PUT", name, payload, h))
        else:
            n_prof += 1
            steps.append(("CREATE", "POST", name, dict(payload, order=n_prof), h))

    stale = sorted(managed - set(desired))
    deletes = []
    if stale:
        text = json.dumps(wsa.access_policies() + wsa.decryption_policies(), default=str)
        for name in stale:
            if json.dumps(name) in text:
                rep.review(f"identification profile '{name}'",
                           "no longer needed, but still referenced by a WSA policy -> deleted on "
                           "the next run (after scripts 2 + 3 updated the policies)")
            else:
                deletes.append(name)

    if not steps and not deletes:
        log.info("WSA auto identification profiles: in sync (%d)", len(desired))
        return bad, 0
    if WSA_BACKUP_BEFORE_CHANGE and not dry and not wsa.save_config():
        rep.error("WSA configuration", "backup failed - no identification profile changes made",
                  "check the WSA (System Administration > Configuration Summary)")
        return bad | {s[2] for s in steps}, 1

    failed = 0
    for action, method, name, payload, h in steps:
        if wsa.change(action, "identification profile", name, method, WSA_ID_PROFILES,
                      {"identification_profiles": [payload]}):
            if dry:
                hashes.pop(f"prof:{name}", None)
            else:
                hashes[f"prof:{name}"] = h
        else:
            failed += 1
            bad.add(name)
            hashes.pop(f"prof:{name}", None)
            rep.error(f"identification profile '{name}'", f"WSA {action} failed (see log)",
                      "check ID_PROFILE_NO_AUTH_METHOD / ID_PROFILE_IP_AS_STRING with -v")
    for name in deletes:
        if not name:
            continue                                    # safety: never DELETE without a name
        if wsa.change("DELETE", "identification profile", name, "DELETE", WSA_ID_PROFILES,
                      params={"profile_names": name}):
            hashes.pop(f"prof:{name}", None)
        else:
            failed += 1
    return bad, failed


def mark_profile_errors(objects, bad):
    """Objects whose auto profile could not be created / updated are not usable."""
    for section in ("identities", "networkObjects", "sourceIps"):
        for e in objects[section].values():
            if e.get("profile") in bad:
                msg = f"WSA identification profile '{e['profile']}' not usable (create/update failed)"
                e["error"] = f"{e['error']}; {msg}" if e.get("error") else msg


# ============================ Registry (interface to scripts 2 + 3) ============================
def build_registry(policy, objects, inv, res, auto, bad, dry):
    adc = res._adc
    return {"version": SCRIPT_VERSION, "generatedAt": now_iso(), "dryRun": dry,
            "csaDigest": digest(policy["rules"]),
            "rules": policy["rules"],
            "objects": objects,
            "templates": template_names(),
            "wsa": {"predefined": sorted(inv["predefined"]),
                    "custom": sorted(inv["custom"]),
                    "profiles": sorted((inv["profiles"] | set(auto)) - bad),
                    "httpsEnabled": res.wsa.https_enabled(),
                    "adcOk": bool(adc and adc["ok"])}}


def count_errors(objects):
    n = 0
    for section in objects.values():
        if not isinstance(section, dict):
            continue
        for e in section.values():
            if not isinstance(e, dict):
                continue
            n += bool(e.get("error"))
            for sub in ("decryption", "fileInspection"):
                n += bool(isinstance(e.get(sub), dict) and e[sub].get("error"))
    return n


# ============================ Diagnostics ============================
def _status(e, subs=()):
    errs = [e.get("error")] + [(e.get(s) or {}).get("error") for s in subs]
    errs = [x for x in errs if x]
    return "OK" if not errs else "ERROR: " + "; ".join(errs)


def _show_identity(e):
    if e.get("kind") == "auth":
        return (f"auth profile '{e.get('profile')}', realm '{e.get('realm')}', groups "
                f"{e.get('groups')}, users {e.get('users')}{' [auto]' if e.get('auto') else ''}")
    return f"profile '{e.get('profile')}'" if e.get("profile") else "-"


def _show_sp(e):
    d, fi = e.get("decryption") or {}, e.get("fileInspection") or {}
    return (f"decrypt={d.get('decrypt')}, no-decrypt predefined {d.get('noDecryptPredefined')}, "
            f"custom {d.get('noDecryptCustom')}; file inspection={fi.get('enabled')}, "
            f"file types {fi.get('fileTypes')}, WSA sections {sorted(fi.get('sections') or {})}")


SHOW_SECTIONS = (
    ("Identities (incl. AD groups / users)", "identities", _show_identity),
    ("Identity types", "identityTypes", lambda e: f"profile '{e.get('profile')}'"),
    ("Source network objects", "networkObjects",
     lambda e: f"{e.get('subnets')} -> {e.get('profile') or 'membership subnets'}"),
    ("Source IPs (per rule)", "sourceIps",
     lambda e: f"{e.get('subnets')} -> {e.get('profile') or 'membership subnets'}"),
    ("Categories", "categories",
     lambda e: f"'{e.get('label')}' -> " + ("(not synced)" if e.get("skip") else f"'{e.get('wsa')}'")),
    ("Content category settings", "categorySettings",
     lambda e: f"'{e.get('name')}' -> {e.get('wsa')} warn {e.get('warn')}"),
    ("Destination lists", "destinationLists",
     lambda e: f"'{e.get('name')}' ({e.get('entries')} entries) -> '{e.get('wsa')}'"),
    ("Destination IPs (per rule)", "destinationIps", lambda e: f"-> '{e.get('wsa')}'"),
    ("Destination network objects", "destinationNetworkObjects", lambda e: f"-> '{e.get('wsa')}'"),
    ("Applications", "applications",
     lambda e: f"'{e.get('label')}' -> ADC '{e.get('wsa')}' ({e.get('category')}, {e.get('actions')})"),
    ("Application lists", "applicationLists",
     lambda e: f"-> {[a.get('wsa') for a in e.get('apps') or []]}"),
    ("Security profiles (decryption + file inspection)", "securityProfiles", _show_sp),
    ("Application categories", "applicationCategories",
     lambda e: f"'{e.get('label')}' -> ADC category '{e.get('wsa')}' ({len(e.get('apps') or [])} apps)"),
    
)


def show_mappings(policy, objects, res, inv):
    print(f"# AD auto-mapping: {res.ad.summary() if res.ad else 'disabled (AD_AUTO = False)'}")
    if res.realms is not None:
        print(f"# WSA authentication realms: "
              f"{ {n: (r['kind'], r['domain']) for n, r in res.realms.items()} or '(none)'}")
    https = res.wsa.https_enabled()
    print(f"# WSA HTTPS proxy: { {True: 'ENABLED', False: 'DISABLED', None: 'UNKNOWN'}[https] }")

    for title, key, fmt in SHOW_SECTIONS:
        sec = objects.get(key) or {}
        if not sec:
            continue
        print(f"# {title}")
        subs = ("decryption", "fileInspection") if key == "securityProfiles" else ()
        for k, e in sorted(sec.items()):
            print(f"  {k}: {fmt(e)}")
            print(f"      {_status(e, subs)}  used by {', '.join(e.get('usedBy') or []) or '-'}")

    print("# Rule -> CSA security profile ('*' = setting checked for the profile ID)")
    for rid, r in sorted(policy["rules"].items(), key=lambda kv: kv[1]["priority"]):
        pid = (objects.get("ruleSecurityProfiles") or {}).get(rid)
        print(f"  rule {rid} '{r['name']}' (prio {r['priority']}): {pid or '-- NOT DETECTED --'}")
        for name, val in sorted(r["settings"].items()):
            print(f"      {'*' if is_profile_setting(name) else ' '} {name} = {val}")

    if SYNC_FILE_INSPECTION:
        print("# WSA file inspection templates (access policies, copied 1:1)")
        for tpl in template_names() or ["(none configured)"]:
            p = res.access_policy(tpl) if tpl != "(none configured)" else None
            if tpl == "(none configured)":
                status = ""
            elif p is None:
                status = "NOT FOUND ON WSA"
            elif is_managed(p):
                status = "INVALID (carries the managed marker)"
            else:
                status = f"EXISTS, status={p.get('policy_status')}, all keys {sorted(p)}"
            print(f"  '{tpl}' {status}")

    print("# CSA content categories -> WSA predefined category")
    for cid, c in sorted(policy["categoryCatalog"].items(), key=lambda kv: str(kv[1].get("label"))):
        if c.get("type") != "content":
            continue
        name, err = res.map_category(dict(c, id=cid))
        print(f"  {cid:>6}  {str(c.get('label')):<45} "
              f"{name or ('-- NO MATCH --' if err else '(ignored)')}")

    adc = res._adc
    if adc and adc["ok"]:
        cats = sorted({a["category"] for a in adc["apps"].values() if a.get("category")})
        print("# WSA ADC application categories (values for APP_CATEGORY_MAP)")
        for c in cats:
            n = sum(1 for a in adc["apps"].values() if a.get("category") == c)
            print(f"  '{c}' ({n} apps)")
    print("# WSA predefined URL categories (values for CATEGORY_MAP)")
    for c in sorted(inv["predefined"]):
        print(f"  '{c}'")


    print("# WSA identification profiles")
    for p in sorted(inv["profiles"]):
        managed = is_managed(inv["profile_objs"].get(p, {}), "description")
        print(f"  {p}{'  (managed)' if managed else ''}")
    print("# WSA custom URL categories (exact names)")
    for c in sorted(inv["custom"]) or ["(none)"]:
        print(f"  '{c}'")


def dump_rules(csa):
    raw_list = csa.get(CSA_RULES, {"limit": CSA_RULES_PAGE_LIMIT, "offset": 0})
    summaries = csa.items(raw_list)
    print(f"# GET {CSA_RULES}: {len(summaries)} rule(s) parsed")
    print(f"{'ruleId':>10} {'prio':>5} {'access':<16} {'action':<8} {'dflt':<5} {'on':<5} "
          f"{'RESULT':<9} name  /  reason")
    details = {}
    for s in summaries:
        rid = s.get("ruleId")
        raw = csa.get(f"{CSA_RULES}/{rid}")
        details[str(rid)] = raw
        d = csa.unwrap(raw, "ruleId")
        d["ruleAccess"] = d.get("ruleAccess") or s.get("ruleAccess")
        kind, why = classify_rule(d) if "ruleId" in d else ("ERROR", "unexpected format")
        print(f"{str(rid):>10} {str(s.get('rulePriority')):>5} {str(s.get('ruleAccess')):<16} "
              f"{str(s.get('ruleAction')):<8} {str(s.get('ruleIsDefault')):<5} "
              f"{str(s.get('ruleIsEnabled')):<5} {kind:<9} {s.get('ruleName')}  /  {why}")
    write_json(DUMP_FILE, {"list": raw_list, "details": details})
    print(f"\nRaw responses written to {DUMP_FILE}")


def dump_security_profiles(csa):
    pids, settings = {}, {}
    for s in csa.list_rules():
        rid = s.get("ruleId")
        if rid is None or str(s.get("ruleAccess") or "").lower() in ("private", "private_network"):
            continue
        r = normalize_rule(csa.rule(rid))
        settings[str(rid)] = r["settings"]
        pid, src = rule_security_profile(rid, r)
        print(f"rule {rid} '{r['name']}': security profile -> "
              f"{pid + ' (' + src + ')' if pid else 'NOT DETECTED'}")
        for name, val in sorted(r["settings"].items()):
            print(f"    {'*' if is_profile_setting(name) else ' '} {name} = {val}")
        if pid:
            pids.setdefault(pid, []).append(str(rid))

    paths = ([CSA_SECURITY_PROFILES] if CSA_SECURITY_PROFILES else []) + \
        [p for p in CSA_SECURITY_PROFILE_CANDIDATES if p != CSA_SECURITY_PROFILES]
    probes = {}
    csa._authenticate()
    for path in paths:
        for pid in list(pids) or [None]:
            p = path.format(id=pid) if pid else path.replace("/{id}", "")
            try:
                r = csa._send("GET", csa.base + p)
                body = (r.json() if r.content and "json" in r.headers.get("Content-Type", "")
                        else r.text[:500])
            except Exception as e:
                probes[p] = {"error": str(e)}
                print(f"  probe {p}: ERROR {e}")
                continue
            probes[p] = {"status": r.status_code, "body": body}
            keys = list(body) if isinstance(body, dict) else type(body).__name__
            print(f"  probe {p}: HTTP {r.status_code} keys={keys}")
    write_json(PROFILE_DUMP_FILE, {"profiles": pids, "rule_settings": settings, "probes": probes})
    print(f"\nRaw results written to {PROFILE_DUMP_FILE}")
    print("If a probe returns HTTP 200 with the profile, set CSA_SECURITY_PROFILES to that path "
          "(with {id}). Fill SECURITY_PROFILE_MAP from the CSA GUI either way.")


# ============================ Main flow ============================
def run(args, state):
    csa = CSAClient()
    if args.dump_rules:
        dump_rules(csa)
        return 0
    if args.dump_security_profiles:
        dump_security_profiles(csa)
        return 0

    try:
        policy, meta = read_csa_policy(csa)
    except Exception as e:
        log.error("CSA policy read FAILED (%s) -> registry kept, WSA not touched",
                  http_detail(e), exc_info=not isinstance(e, requests.RequestException))
        return 1

    previous = load_json(OBJECTS_FILE, {})
    if not policy["rules"] and previous.get("rules") and not args.force:
        log.error("SAFETY STOP: CSA returned 0 Internet Access rules, the registry has %d. Registry "
                  "NOT overwritten (scripts 2 + 3 would delete all managed policies). Use --force "
                  "if intentional.", len(previous["rules"]))
        return 1

    if not args.show_mappings:
        track_changes(policy, meta, args.dry_run)
    exports = write_exports(policy)
    if args.confirm_destlists:
        state["exports_confirmed"] = {n: e["digest"] for n, e in exports.items()}
        state["profiles_confirmed"] = {pid: digest(e["content"])
                                       for pid, e in (policy.get("securityProfiles") or {}).items()
                                       if "content" in e}
        log.info("Confirmed as applied on the WSA: custom categories %s%s",
                 ", ".join(sorted(exports)) or "-",
                 "  (DRY-RUN: confirmation NOT stored)" if args.dry_run else "")

    wsa = WSAClient(dry_run=args.dry_run or args.show_mappings)
    wsa.login()
    inv = wsa.inventory()
    rep = AdminReport()
    res = Resolver(policy, wsa, inv, rep, state, exports)
    objects = res.resolve()

    if args.show_mappings:
        show_mappings(policy, objects, res, inv)
        return 0

    if args.force:
        state["objects"] = {}
    bad, failed = sync_profiles(wsa, inv, res.auto, state, rep, args.dry_run)
    mark_profile_errors(objects, bad)

    registry = build_registry(policy, objects, inv, res, res.auto, bad, args.dry_run)
    path = OBJECTS_DRYRUN_FILE if args.dry_run else OBJECTS_FILE
    write_json(path, registry)
    rep.write(ADMIN_REPORT, args.dry_run)
    rep.log_all()

    n_err = count_errors(objects)
    log.info("Objects: %d rule(s), %d unresolved object(s), %d auto profile(s), %d WSA change "
             "failure(s), %d REVIEW item(s) -> registry %s, report %s",
             len(policy["rules"]), n_err, len(res.auto), failed,
             len(rep.items) - len(rep.errors), os.path.basename(path), os.path.basename(ADMIN_REPORT))
    if n_err:
        log.error("%d object(s) unresolved - scripts 2 + 3 skip the rules using them", n_err)
    state["last_run"] = now_iso()
    return 0 if not (n_err or failed) else 1


def main():
    ap = argparse.ArgumentParser(description="CSA -> WSA sync 1/3: objects (AD groups, categories, "
                                             "identification profiles, security profiles)")
    ap.add_argument("--force", action="store_true",
                    help="re-push all auto profiles / override the 0-rule safety stop")
    ap.add_argument("--dry-run", action="store_true",
                    help="no WSA change, nothing stored; writes " + os.path.basename(OBJECTS_DRYRUN_FILE))
    ap.add_argument("--show-mappings", action="store_true",
                    help="print every resolved object with its status (no WSA change)")
    ap.add_argument("--dump-rules", action="store_true",
                    help="diagnostics: raw CSA rules and their Internet/Private classification")
    ap.add_argument("--dump-security-profiles", action="store_true",
                    help="diagnostics: find the security profile setting and probe the profile API")
    ap.add_argument("--confirm-destlists", action="store_true",
                    help="confirm that WSA custom categories / SECURITY_PROFILE_MAP match CSA")
    ap.add_argument("-v", "--verbose", action="store_true", help="debug logging (payloads)")
    args = ap.parse_args()

    setup_logging(args.verbose)
    check_credentials_file()
    lock = acquire_lock()
    if lock is None:
        log.error("Another sync script is still running after %ds - exiting", LOCK_WAIT)
        return 1

    log.info("===== CSA -> WSA sync [%s] start (%s)%s =====", SCRIPT_TAG, SCRIPT_VERSION,
             " (DRY-RUN)" if args.dry_run else "")
    state = load_json(STATE_FILE, {})
    rc = 1
    try:
        rc = run(args, state)
    except Exception:
        log.exception("Unexpected error")
    finally:
        if not (args.dry_run or args.show_mappings or args.dump_rules
                or args.dump_security_profiles):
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





