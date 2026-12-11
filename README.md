# CSA → WSA Policy Sync

Synchronize **Cisco Secure Access (CSA)** Internet Access policy to a **Cisco Secure Web Appliance (WSA / SWA)** running **AsyncOS 16.0**: identities and AD groups, URL categories, destination lists, applications, file inspection, access rules and decryption rules.

The project consists of **three Python scripts** that run in sequence. They share one credentials file and one object registry.

| # | Script | Purpose |
|---|--------|---------|
| 1 | `csa_wsa_sync_objects.py` | Reads the CSA policy and resolves every referenced object for the WSA (AD groups, categories, destination lists, applications, security profiles). Creates the auto identification profiles and writes the object registry. |
| 2 | `csa_wsa_sync_access.py` | CSA Internet Access rules → WSA **access policies** and the global access policy |
| 3 | `csa_wsa_sync_decryption.py` | CSA security profiles → WSA **decryption policies** and the global decryption policy |

> **Disclaimer:** This is a community project. It is **not** an official Cisco product and is not supported by Cisco TAC. Always test with `--dry-run` in a lab before you run it against a production WSA.

---

## Table of contents

- [How it works](#how-it-works)
- [What it can do](#what-it-can-do)
- [What it cannot do](#what-it-cannot-do)
- [Requirements](#requirements)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Example run](#example-run)
- [Files written by the scripts](#files-written-by-the-scripts)
- [Troubleshooting](#troubleshooting)
- [Safety features](#safety-features)
- [Contributing](#contributing)
- [License](#license)

---

## How it works

```
             ┌──────────────────────────┐
  CSA API ──►│ 1  csa_wsa_sync_objects  │──► WSA: auto identification profiles
  WSA API ──►│    (resolve all objects) │──► csa_wsa_objects.json  (object registry)
             └────────────┬─────────────┘    admin_actions_objects.txt, exports/
                          │ registry
          ┌───────────────┴────────────────┐
          ▼                                ▼
┌──────────────────────────┐   ┌──────────────────────────────┐
│ 2  csa_wsa_sync_access   │   │ 3  csa_wsa_sync_decryption   │
│    access policies       │──►│    decryption policies       │
│    + global policy       │   │    (same name / order /      │
└──────────────────────────┘   │     membership as script 2)  │
                               └──────────────────────────────┘
```

Key behaviors:

- **The object registry is the interface.** Script 1 stores every resolved object with its own `error` field. Scripts 2 and 3 skip only the rules whose objects have an error. One broken object never stops the whole sync.
- **Consistent policies.** Script 3 imports the translation logic of script 2. Each decryption policy therefore has the same name, order and membership (including AD groups) as its access policy.
- **Managed objects only.** Every object the scripts create carries the marker `managed by csa->wsa sync` in its description. The scripts never modify or delete unmanaged WSA objects.
- **First-match semantics.** The CSA rule priority is preserved as the WSA policy order. A CSA default or catch-all rule becomes the WSA **global policy**, and any rules behind it are reported as unreachable.
- **Change tracking.** Every run compares the CSA policy with the previous snapshot. All differences are logged, and old versions are archived in `history/`.

---

## What it can do

### Objects (script 1)

| CSA object | WSA result |
|------------|------------|
| AD / LDAP **groups and users** (directory identities) | Membership entry in an existing WSA **auth identification profile**, with realm and group/user names. The profile, realm, realm type (AD/LDAP), NetBIOS domain and group/user name attributes are **auto-detected** from the WSA. |
| Other identities (networks, sites, tunnels) | Mapped to an existing WSA identification profile (`IDENTITY_MAP`), or an auto-created `CSAID<id>` profile built from subnets |
| Identity types | Existing WSA identification profile (`IDENTITY_TYPE_MAP`) |
| Source network objects / source IPs | Membership subnets, or auto profiles `CSANO<id>` / `CSASIP<rule>` when they are combined with identities |
| Content categories | WSA predefined URL categories (automatic name match plus `CATEGORY_MAP`) |
| Content category settings | WSA predefined categories (`CATEGORY_SETTING_MAP`, or experimental bit decoding) |
| Destination lists / destination IPs | WSA custom URL categories `CSADL<id>` / `CSAIP<rule>`. Their content is exported to `exports/`. |
| Applications / application lists / application categories | WSA ADC (Application Control) applications and categories |
| Security profile: **decryption** + Do-Not-Decrypt | Decryption settings for script 3 (Do-Not-Decrypt domains go to category `CSANDD<profileId>`) |
| Security profile: **file inspection** / file type control | `amw_reputation` and `objects` sections copied 1:1 from a WSA **template access policy** |

### Access rules (script 2)

- Membership: identification profiles, AD groups and users (merged per auth profile), subnets and URL categories
- URL filtering: CSA `allow` → WSA `monitor` (security scanning is kept), `block` → `block`, `warn` → `warn`
- Application Control (ADC): blocked applications. Allowed applications use the WSA default (`monitor`) and are not listed.
- File inspection: Anti-Malware & Reputation and Objects settings copied from the template
- The CSA default rule → the WSA global access policy
- Creates, updates and deletes managed policies. The CSA priority is kept as the WSA policy order.

### Decryption rules (script 3)

| CSA rule action | Profile: decryption ON | Do-Not-Decrypt entries | Profile: decryption OFF |
|-----------------|------------------------|------------------------|-------------------------|
| allow | `decrypt` | `pass_through` | `pass_through` |
| warn | `decrypt` | `pass_through` | `decrypt` (needed for the warn page) |
| block | `decrypt` | `drop` | `drop` (no block page) |

- The CSA default rule plus its security profile → the WSA global decryption policy
- Checks that the WSA HTTPS proxy is enabled when `decrypt` or `drop` is needed

### Diagnostics

- `--show-mappings`: shows every resolved object with OK / ERROR status and the rules that use it
- `--dump-rules`, `--dump-security-profiles`: raw CSA data
- `--dump-wsa "<policy>"`: raw WSA access or decryption policy JSON
- Per-script admin reports (`admin_actions_*.txt`) with a problem and a fix for every item

---

## What it cannot do

These limitations come from the CSA or WSA APIs, or from feature gaps between the two products.

| Limitation | Reason / workaround |
|------------|---------------------|
| **Writing custom URL category content** | The AsyncOS 16.0 API has no endpoint for it (only `GET /generic_resources/url_categories`, names only). The script exports ready-to-paste content to `exports/`. Create or update the category in the WSA GUI, then run `--confirm-destlists`. An *External Live Feed* category is a possible alternative. |
| **Reading CSA Do Not Decrypt lists** | Not returned by the CSA destination list API. Enter the domains in `SECURITY_PROFILE_MAP` → `no_decrypt_domains`. |
| **Reading CSA security profile content** | No documented API. Enter the decryption and file inspection settings once in `SECURITY_PROFILE_MAP` (from CSA > Secure > Security Profiles). |
| **Creating WSA auth realms / auth profiles** | They must exist on the WSA. The script only references them. |
| **Verifying that an AD group exists** | The WSA API cannot search the directory. Auto-mapped names produce a REVIEW item (`AD_AUTO_REVIEW`). |
| **AMP File Reputation / File Analysis without a license** | If the WSA reports `unavailable`, file inspection falls back to Sophos/Webroot DVS + Web Reputation (REVIEW item). |
| **Remote Browser Isolation (`isolate`)** | No WSA equivalent. Set `ISOLATE_AS` = `block` / `warn` / `allow`, or the rule is skipped. |
| **`warn` on applications** | WSA ADC supports only block/monitor. Set `APP_WARN_AS`. |
| **Decryption by application** | WSA decryption policies match URL categories only. App-only rules get no decryption policy, and Do-Not-Decrypt applications must be given as domains. |
| **Application-only access rules** | WSA policies cannot match by application. Their app controls are applied to the following WSA policies of the same users. |
| **IPS, endpoint posture, tenant controls, geolocation, Private Access rules** | No WSA access-policy equivalent. They are reported, or the rule is skipped (`IGNORED_ATTRS` accepts dropping a condition). |
| **Catch-all rules other than the default** | The WSA allows "all users + all destinations" only in the global policy. |
| **Detecting manual WSA edits** | Change detection uses stored hashes. Run `--force` regularly (e.g. weekly) to re-push all managed objects. |
| **Windows** | Uses `fcntl` file locking, so Linux or macOS is required. |

---

## Requirements

### Software

- Python **3.8+**
- Python packages: `requests`, `urllib3`
- Linux or macOS (cron or a systemd timer for scheduled runs)
- Network access to the CSA API (`api.sse.cisco.com`) and the WSA management API port (default `6443`)

### Cisco Secure Access

- An API key with **read-only** access to **Policies** and **Reports**
- Internet Access rules (Private Access rules are ignored)

### Cisco Secure Web Appliance

- AsyncOS **16.0** with the REST API enabled (Network > IP Interfaces > AsyncOS API HTTPS port)
- An API user with the **Administrator** or **Web Security Administrator** role
- **Acceptable Use Controls** enabled (URL categories), plus **Application Control (ADC)** if CSA rules use applications
- **HTTPS Proxy** enabled, with the root certificate deployed to clients (for decryption policies)
- An authentication realm and an **auth identification profile** (for AD groups / users)
- Optional: **Malware Analytics** (AMP) licenses for full file inspection

---

## Installation

```bash
git clone https://github.com/<your-account>/csa-wsa-sync.git
cd csa-wsa-sync

python3 -m venv myenv
source myenv/bin/activate
pip install requests urllib3

chmod 700 csa_wsa_sync_*.py
```

### Credentials file

Create `sync_api_credentials.py` next to the scripts. **Never commit this file.**

```python
# sync_api_credentials.py  -  chmod 600 !
CSA_BASE_URL   = "https://api.sse.cisco.com"
CSA_TOKEN_URL  = "https://api.sse.cisco.com/auth/v2/token"
CSA_API_KEY    = "<csa-api-key>"
CSA_API_SECRET = "<csa-api-secret>"

WSA_HOST       = "wsa.example.com"
WSA_PORT       = 6443
WSA_USERNAME   = "<wsa-api-user>"
WSA_PASSWORD   = "<wsa-api-password>"
WSA_VERIFY_SSL = True            # or the path to a CA bundle; False only in a lab
```

```bash
chmod 600 sync_api_credentials.py
```

### Recommended `.gitignore`

```gitignore
sync_api_credentials.py
csa_wsa_objects*.json
csa_internet_policy.json
csa_*_dump.json
sync_state_*.json
admin_actions_*.txt
exports/
history/
logs/
.csa_wsa_sync.lock
myenv/
__pycache__/
```

### One-time WSA preparation

1. **File inspection template.** Go to Web Security Manager > Access Policies > Add Policy.
   - Name it `CSATPL FileInspection On`, set it to **Disabled**, and do **not** put "managed by" text in the description.
   - Configure Anti-Malware and Reputation: AMP File Reputation + File Analysis, *Known Malicious and High-Risk Files* = Block.
   - Optional: create a template per CSA file type control profile, with **Objects** set to block those file types.
2. **Custom URL categories.** After the first run of script 1, create `CSADL<id>` / `CSANDD<id>` from the files in `exports/`.
3. **Commit** the changes in the WSA GUI.

---

## Configuration

All settings are constants at the top of each script.

### Script 1: `csa_wsa_sync_objects.py`

| Setting | Purpose |
|---------|---------|
| `AD_AUTO`, `AD_AUTH_PROFILE`, `AD_REALM`, `AD_DOMAIN` | Automatic AD group / user mapping. The overrides are only needed if auto-detection is ambiguous. |
| `AD_AUTO_REVIEW` | One REVIEW item per auto-mapped group. Set it to `False` once the names are verified. |
| `USER_GROUP_MAP` | Optional manual overrides: CSA identity → WSA profile / realm / groups |
| `IDENTITY_MAP`, `IDENTITY_SUBNETS`, `IDENTITY_TYPE_MAP` | Non-user identities |
| `NETWORK_OBJECT_SUBNETS`, `DEST_NETWORK_OBJECT_MAP` | CSA network objects (no CSA API for their content) |
| `CATEGORY_MAP`, `IGNORED_CATEGORIES`, `CATEGORY_SETTING_MAP` | URL category mapping |
| `DESTLIST_MAP` | Use an existing WSA custom category instead of `CSADL<id>` |
| `APP_MAP`, `APPLICATION_LIST_MAP`, `APP_CATEGORY_MAP` | ADC application mapping |
| `SECURITY_PROFILE_MAP` | Decryption and file inspection settings per CSA security profile (see below) |
| `RULE_SECURITY_PROFILE_MAP` | Rule → profile, if it cannot be detected from the rule settings |
| `FILE_INSPECTION_TEMPLATE_ON` / `_OFF` | Names of the WSA template access policies |
| `AMP_UNLICENSED` | `"review"` = sync without AMP, `"error"` = skip the rule |

Example `SECURITY_PROFILE_MAP` entry:

```python
SECURITY_PROFILE_MAP = {
    "15051285": {
        "name": "Default-Web-Profile",
        "decrypt": True,                          # CSA decryption ON?
        "no_decrypt_categories": ["Finance"],     # exact WSA category names
        "no_decrypt_destlists": [],               # CSA destination list names or IDs
        "no_decrypt_domains": ["bank.example.com"],  # -> WSA category CSANDD15051285
        "no_decrypt_apps": [],                    # no WSA equivalent
        "file_inspection": True,                  # CSA File Inspection ON?
        "file_type_block": [],                    # informational
        "wsa_objects_template": None,             # WSA template whose Objects block file types
    },
}
```

### Script 2: `csa_wsa_sync_access.py`

| Setting | Default | Purpose |
|---------|---------|---------|
| `ON_RULE_ERROR` | `"skip"` | `"skip"` syncs the other rules; `"stop"` makes no WSA change at all |
| `MANAGE_GLOBAL_POLICY` | `True` | CSA default rule → WSA global access policy |
| `ISOLATE_AS`, `APP_WARN_AS` | `None` | Translation of unsupported CSA actions |
| `APP_SCOPE_MODE` | `"strict"` | How app controls of narrower rules are applied (`strict` / `broaden` / `skip`) |
| `FILE_INSPECTION_REQUIRED` | `True` | `False` syncs a rule without file inspection if the template has an error |
| `REGISTRY_MAX_AGE` | 6 h | Refuses a stale registry |

### Script 3: `csa_wsa_sync_decryption.py`

| Setting | Default | Purpose |
|---------|---------|---------|
| `DEFAULT_SECURITY_PROFILE` | `None` | Profile for rules without a detected profile |
| `REQUIRE_ACCESS_POLICY` | `True` | Creates a decryption policy only if its access policy exists |
| `DECRYPT_ACTION` / `NO_DECRYPT_ACTION` / `NO_DECRYPT_BLOCK_ACTION` | `decrypt` / `pass_through` / `drop` | Action mapping |
| `SEND_DEFAULT_ACTION` | `True` | Sends `default_action` in the payload |

---

## Usage

### Recommended first run

```bash
# 1. Check what the script resolves
./csa_wsa_sync_objects.py --show-mappings

# 2. Dry run of all three (nothing is changed or stored)
./csa_wsa_sync_objects.py --dry-run
./csa_wsa_sync_access.py --dry-run -v
./csa_wsa_sync_decryption.py --dry-run -v

# 3. Real run
./csa_wsa_sync_objects.py ; ./csa_wsa_sync_access.py ; ./csa_wsa_sync_decryption.py
```

> Separate the scripts with `;`, **not** `&&`. Script 1 exits with `1` whenever any object is unresolved, but scripts 2 and 3 should still sync all error-free rules.

### Command-line options

| Option | Script | Description |
|--------|--------|-------------|
| `--dry-run` | all | Logs the planned changes only. Script 1 writes `csa_wsa_objects.dryrun.json`, which scripts 2 and 3 use in their own dry run. |
| `--force` | all | Re-pushes all managed objects and overrides the 0-rule safety stop |
| `-v`, `--verbose` | all | Debug logging, including the full WSA payloads |
| `--show-mappings` | 1 | Prints every object with its status, the realms, the templates and the category tables |
| `--confirm-destlists` | 1 | Confirms that the WSA custom categories match `exports/` |
| `--dump-rules` | 1 | Raw CSA rules and their Internet / Private classification |
| `--dump-security-profiles` | 1 | Finds the rule setting that holds the profile ID and probes the CSA profile API |
| `--dump-wsa ["<name>"]` | 2, 3 | Lists WSA policies, or prints the raw JSON of one policy |

### Scheduled run (cron)

```cron
# every 15 minutes
*/15 * * * * cd /opt/csa-wsa-sync && ./myenv/bin/python csa_wsa_sync_objects.py ; ./myenv/bin/python csa_wsa_sync_access.py ; ./myenv/bin/python csa_wsa_sync_decryption.py
# weekly full re-push (overwrites manual WSA edits of managed policies)
0 3 * * 0 cd /opt/csa-wsa-sync && ./myenv/bin/python csa_wsa_sync_access.py --force ; ./myenv/bin/python csa_wsa_sync_decryption.py --force
```

All three scripts share a lock file. A script waits up to 15 minutes if another one is still running.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | OK, the WSA is in sync |
| `1` | A failure, or at least one rule / object needs admin action (see `admin_actions_*.txt`) |
| `2` | `sync_api_credentials.py` or `csa_wsa_sync_access.py` is missing |

---

## Example run

Lab with 5 CSA Internet rules: a blocklist, an AD group rule with application categories, a branch rule and a default rule.

```text
$ ./csa_wsa_sync_objects.py
INFO    [objects] ===== CSA -> WSA sync [objects] start (v11) =====
INFO    [objects] CSA: 7 access rule(s) listed
INFO    [objects] CSA: 5 Internet / 2 Private / 0 unknown access rule(s)
INFO    [objects] CSA: 1 destination list(s) read
INFO    [objects] CSA: 3 application category(ies) referenced
INFO    [objects] CSA: 1 security profile(s) referenced
WARNING [objects] CSA policy changed: 2 difference(s) (stored version from 2026-11-24T17:16:57+0100)
INFO    [objects] DIFF MODIFIED rule 'client' (prio=2, action=allow) id=3142081: conditions.umbrella.source.identity_ids added: {"op": "INTERSECT", "value": [1446377087]}
INFO    [objects] WSA inventory: 4 profile(s), 84 predefined / 1 custom URL categories
INFO    [objects] WSA auto identification profiles: in sync (0)
WARNING [objects] REVIEW CSA identity 1446377087 ('engineers (example.com\engineers)', type directory_group): auto-mapped to engineers (profile 'IDAuthLDAP', realm 'example.com')
WARNING [objects] REVIEW CSA security profile 'Default-Web-Profile' (15051285) file inspection: WSA File Reputation / File Analysis (AMP) is NOT LICENSED -> CSA File Inspection only partly reproduced
INFO    [objects] Objects: 5 rule(s), 0 unresolved object(s), 0 auto profile(s), 0 WSA change failure(s), 4 REVIEW item(s)
INFO    [objects] ===== CSA -> WSA sync [objects] end (rc=0) =====

$ ./csa_wsa_sync_access.py
INFO    [access] ===== CSA -> WSA sync [access] start (v11) =====
INFO    [access] Registry csa_wsa_objects.json from 2026-11-29T19:30:02+0100: 5 rule(s)
INFO    [access] SKIP rule 'For all Internet access' (id=1620362, prio=7): unreachable - rule 'internet-default' (id=2403150, prio=5) matches all sources and destinations first
WARNING [access] REVIEW rule 'client' (id=3142081, prio=2): 448 application(s) allowed in CSA -> WSA default (monitor), not listed in the ADC section
INFO    [access] Translation: 3 access policy(ies), 0 kept (rule errors), global: yes, 2 planned change(s), 0 ERROR / 1 REVIEW item(s)
INFO    [access] WSA: saving configuration before changes
INFO    [access] WSA UPDATE access policy 'CSA 3142081 client' OK (HTTP 204)
INFO    [access] WSA UPDATE global access policy 'global policy' OK (HTTP 204)
INFO    [access] WSA RESULT: 2 OK, 0 FAILED
INFO    [access] ===== CSA -> WSA sync [access] end (rc=0) =====

$ ./csa_wsa_sync_decryption.py
INFO    [decryption] ===== CSA -> WSA sync [decryption] start (v11) =====
WARNING [decryption] REVIEW rule 'blocklist' (id=2948473, prio=1): no CSA security profile detected -> no own WSA decryption policy (WSA global decryption policy applies)
INFO    [decryption] Translation: 1 decryption policy(ies), 0 kept (rule errors), global: yes, 2 planned change(s), 0 ERROR / 2 REVIEW item(s)
INFO    [decryption] WSA CREATE decryption policy 'CSA 3142081 client' OK (HTTP 204)
INFO    [decryption] WSA UPDATE global decryption policy 'global policy' OK (HTTP 204)
INFO    [decryption] WSA RESULT: 2 OK, 0 FAILED
INFO    [decryption] ===== CSA -> WSA sync [decryption] end (rc=0) =====
```

Excerpt from `--show-mappings`:

```text
# AD auto-mapping: profile 'IDAuthLDAP', realm 'example.com' (ldap), domain -, group attr cn, user attr cn
# Identities (incl. AD groups / users)
  1446377087: auth profile 'IDAuthLDAP', realm 'example.com', groups ['engineers'], users [] [auto]
      OK  used by 'client' (3142081)
# Categories
  198: 'Cloud and Data Centers' -> 'Infrastructure and Content Delivery Networks'
      OK  used by 'client' (3142081)
# Destination lists
  19055672: 'blocklist' (3 entries) -> 'CSADL19055672'
      OK  used by 'blocklist' (2948473)
```

---

## Files written by the scripts

| File / directory | Written by | Content |
|------------------|-----------|---------|
| `csa_wsa_objects.json` | 1 | Object registry (input for scripts 2 + 3) |
| `csa_wsa_objects.dryrun.json` | 1 (`--dry-run`) | Registry for dry runs |
| `csa_internet_policy.json`, `history/` | 1 | CSA snapshot, previous versions and diffs (last 50) |
| `exports/*.txt` | 1 | Content of the WSA custom URL categories, ready to paste into the GUI |
| `admin_actions_objects.txt`, `admin_actions_access.txt`, `admin_actions_decryption.txt` | 1, 2, 3 | ERROR / REVIEW items with a fix for each |
| `sync_state_*.json` | 1, 2, 3 | Payload hashes, confirmations, last run |
| `logs/csa_wsa_sync.log` | all | Shared rotating log (10 × 10 MB); optional syslog via `SYSLOG_HOST` |

---

## Troubleshooting

Always start with `--show-mappings` (script 1) and the `admin_actions_*.txt` reports. Add `-v` to see the full WSA payloads.

| Symptom | Cause | Fix |
|---------|-------|-----|
| `SyntaxError: unterminated string` / `unexpected character after line continuation character` | Backslashes or `
` were lost while copying the code | Use the files from the repository instead of copy/paste, then run `python3 -m py_compile csa_wsa_sync_*.py` |
| `object registry ... missing or invalid` / `... h old` | Script 1 has not run, or the registry is older than `REGISTRY_MAX_AGE` | Run `csa_wsa_sync_objects.py` first |
| `INITIAL IMPORT ABORTED: 0 Internet Access rules` / `SAFETY STOP` | CSA returned no Internet rules | Check with `--dump-rules`. Use `--force` only if this is intentional. |
| `AD auto-mapping: ERROR: several WSA auth identification profiles` | More than one auth profile references the realm | Set `AD_AUTH_PROFILE` (and `AD_REALM`) |
| `NetBIOS domain not found in the WSA AD realm` | The domain key is not in the realm JSON | Set `AD_DOMAIN`. Check the `auth_realms raw response` line with `-v`. |
| Group mapped to `name (domain\name)` | Wrong realm type detection (older version) | Update to v11; LDAP realms use `group_name_attribute` |
| `WSA custom URL category 'CSADL…' does not exist` | Custom categories cannot be created via the API | Create it in the GUI from `exports/CSADL….txt`, then run `--confirm-destlists` |
| `CSA destination list '…' not found` | It is a **Do Not Decrypt list**, which is not readable via the API | Put its domains into `no_decrypt_domains` and empty `no_decrypt_destlists` |
| `application category … CSA returned no name` | The CSA API returns no label for the category | Map the ID in `APP_CATEGORY_MAP` (valid names are listed by `--show-mappings`) |
| `WSA Application Control (ADC) not available` | ADC is disabled | Security Services > Acceptable Use Controls > Application Control, or `AUTO_ENABLE_ADC = True` |
| `WSA template access policy '…' not found` / `template is ENABLED` | The template is missing, or it is active and matching traffic | Create it, or **disable** it (Access Policies > policy > Enable Policy off) |
| `File Reputation (AMP) is NOT LICENSED` / `"file_reputation_filtering": "unavailable"` | No Malware Analytics license | License it, or accept the REVIEW (DVS + Web Reputation only) |
| `HTTPS proxy is disabled, but … decryption policies need ['decrypt']` | The HTTPS proxy is off | Security Services > HTTPS Proxy > Enable, deploy the root certificate, Commit |
| `policy_order X > allowed Y -> using Y now` | The WSA requires a contiguous policy order | Harmless; corrected automatically on the next run |
| `exists on the WSA but is NOT managed by this script` | A manually created object has the same name | Rename or delete the WSA object |
| `WSA: TLS certificate verification is DISABLED` | `WSA_VERIFY_SSL = False` | Use `True` or a CA bundle path in production |
| `Another sync script is still running` | The shared lock is held for longer than 15 min | Check for a hanging run; remove `.csa_wsa_sync.lock` only if no script is running |
| zsh: `command not found: #` when pasting commands | zsh does not accept interactive comments | Run `setopt interactivecomments` |

Useful diagnostic commands:

```bash
./csa_wsa_sync_objects.py --show-mappings          # all objects + status + "used by"
./csa_wsa_sync_objects.py --dump-rules             # raw CSA rules
./csa_wsa_sync_access.py --dump-wsa                # list WSA access policies
./csa_wsa_sync_access.py --dump-wsa "CSA 3142081 client"
./csa_wsa_sync_decryption.py --dump-wsa            # decryption policies + HTTPS proxy state
grep -E "ERROR|REVIEW" logs/csa_wsa_sync.log | tail -50
```

---

## Safety features

- **Read-only on CSA:** only GET calls, plus the POST identity lookup of the Reports API
- **Config backup:** the WSA configuration is saved before every change (`WSA_BACKUP_BEFORE_CHANGE`)
- **Managed marker:** unmanaged policies, profiles and templates are never modified or deleted
- **DELETE guard:** a DELETE without object names is refused, because the WSA would delete **all** policies
- **0-rule stops:** an empty CSA result never wipes the WSA
- **Stale profile protection:** auto identification profiles are deleted only when no WSA policy references them any more
- **Per-rule isolation:** a rule with an error keeps its existing WSA policy and its slot in the policy order
- **Strict CSA reads:** any CSA read failure aborts the run, so no partial snapshot is written
- **Redirect protection:** the CSA bearer token is only sent to trusted `sse.cisco.com` / `umbrella.com` hosts

---

## Contributing

Issues and pull requests are welcome. Please include:

- the AsyncOS version and the script version (`SCRIPT_VERSION`)
- the relevant lines of `admin_actions_*.txt` and the log output with `-v`
- **anonymized** data only: no credentials, tenant IDs or internal hostnames

Before submitting:

```bash
python3 -m py_compile csa_wsa_sync_*.py
grep -E "^(def|class) " csa_wsa_sync_*.py | sort | uniq -d   # must print nothing
```

---

## License

Released under the [MIT License](LICENSE).

Cisco, Cisco Secure Access and Cisco Secure Web Appliance are trademarks of Cisco Systems, Inc. 

This project is not affiliated with or endorsed by Cisco.

This is just an example project and code, there is NO official support for it! 


