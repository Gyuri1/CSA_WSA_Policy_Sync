#!/usr/bin/env python3
"""
csa_wsa_sync_decryption.py  (v11 - script 3/3: CSA Security Profiles -> WSA decryption policies)

Run order:  1. csa_wsa_sync_objects.py
            2. csa_wsa_sync_access.py
            3. csa_wsa_sync_decryption.py   (this script)

Reads csa_wsa_objects.json (written by script 1) and syncs:
  CSA rule + its security profile -> WSA decryption policy (same name, order and membership
                                     as the access policy of script 2)
  CSA default / catch-all rule    -> WSA global decryption policy
The source / destination translation is imported from csa_wsa_sync_access.py, so the
decryption policy membership is always identical to the access policy membership.

Exit codes: 0 = OK, 1 = failure or skipped rules (see admin_actions_decryption.txt)

TEST:

python3 -m py_compile csa_wsa_sync_decryption.py && echo COMPILE OK
grep -E "^(def|class) " csa_wsa_sync_decryption.py | sort | uniq -d
python3 csa_wsa_sync_decryption.py --dump-wsa
python3 csa_wsa_sync_objects.py --dry-run
python3 csa_wsa_sync_access.py --dry-run
python3 csa_wsa_sync_decryption.py --dry-run -v


Full run (cron)

cd /path/to/CSA-WSA-sync && ./csa_wsa_sync_objects.py ; ./csa_wsa_sync_access.py ; ./csa_wsa_sync_decryption.py


"""
import argparse
import fcntl
import json
import logging
import os
import sys
from logging.handlers import RotatingFileHandler, SysLogHandler

import requests

try:
    import csa_wsa_sync_access as acc          # script 2 (also loads sync_api_credentials.py)
except ImportError as e:
    sys.stderr.write(f"FATAL: csa_wsa_sync_access.py (script 2) must be next to this script: {e}")
    sys.exit(2)

cred = acc.cred                                 # same sync_api_credentials.py

SCRIPT_VERSION = "v11"
SCRIPT_TAG = "decryption"

# ============================ Files ============================
ADMIN_REPORT = os.path.join(acc.BASE_DIR, "admin_actions_decryption.txt")
STATE_FILE = os.path.join(acc.BASE_DIR, "sync_state_decryption.json")

# ============================ Settings ============================
WSA_BACKUP_BEFORE_CHANGE = True
ON_RULE_ERROR = "skip"          # "skip": sync the other rules | "stop": no WSA change at all
MANAGE_GLOBAL_POLICY = True     # CSA default / catch-all rule -> WSA global decryption policy
REQUIRE_ACCESS_POLICY = True    # decryption policy only if script 2 synced the access policy
DEFAULT_SECURITY_PROFILE = None # CSA profile ID for rules without a detected profile
                                # (None = no own decryption policy -> WSA global decryption applies)
DECRYPT_ACTION = "decrypt"
NO_DECRYPT_ACTION = "pass_through"
NO_DECRYPT_BLOCK_ACTION = "drop"   # pass-through would skip the access policy -> block = drop
SEND_DEFAULT_ACTION = True      # VERIFY: set False if the WSA rejects 'default_action'
VALID_ACTIONS = {"monitor", "decrypt", "pass_through", "drop"}

# --- WSA endpoints (AsyncOS 16.0) ---
WSA_DECRYPTION_POLICIES = "/v3.0/web_security/decryption_policies"
WSA_HTTPS_PROXY = "/v2.0/configure/security_services/proxy/https"

log = acc.log
as_list = acc.as_list


# ============================ Helpers ============================
def setup_logging(verbose):
    os.makedirs(os.path.dirname(acc.LOG_FILE), exist_ok=True)
    fmt = logging.Formatter(f"%(asctime)s %(levelname)-7s [{SCRIPT_TAG}] %(message)s")
    fh = RotatingFileHandler(acc.LOG_FILE, maxBytes=10 * 1024 * 1024, backupCount=10)
    fh.setFormatter(fmt)
    log.addHandler(fh)
    if sys.stdout.isatty():
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        log.addHandler(sh)
    if acc.SYSLOG_HOST:
        sy = SysLogHandler(address=(acc.SYSLOG_HOST, acc.SYSLOG_PORT))
        sy.setFormatter(logging.Formatter(f"csa_wsa_sync[{SCRIPT_TAG}]: %(levelname)s %(message)s"))
        log.addHandler(sy)
    log.setLevel(logging.DEBUG if verbose else logging.INFO)


class AdminReport(acc.AdminReport):
    """ERROR = rule not synced, REVIEW = synced, but check."""

    def write(self, path, dry_run=False):
        lines = [f"# CSA -> WSA sync {SCRIPT_VERSION} [{SCRIPT_TAG}] - admin actions - {acc.now_iso()}"
                 f"{'  [DRY-RUN]' if dry_run else ''}",
                 f"# {len(self.errors)} ERROR (decryption NOT synced), "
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


class WSAClient(acc.WSAClient):
    def decryption_policies(self, names=None):
        params = {"policy_names": names} if names else None
        return self.get_json(WSA_DECRYPTION_POLICIES, params).get("decryption_policies", [])

    def https_enabled(self):
        """-> True / False, or None if unknown."""
        try:
            v = (self.get_json(WSA_HTTPS_PROXY).get("res_data") or {}).get("https_enabled")
            return None if v is None else bool(v)
        except requests.RequestException as e:
            log.debug("WSA HTTPS proxy settings not readable: %s", acc.http_detail(e))
            return None


def check_settings():
    bad = {DECRYPT_ACTION, NO_DECRYPT_ACTION, NO_DECRYPT_BLOCK_ACTION} - VALID_ACTIONS
    if bad:
        raise RuntimeError(f"invalid decryption action(s) {sorted(bad)} - use {sorted(VALID_ACTIONS)}")


# ===== END OF PART 1/3 =====
# ============================ Translation (rule + security profile -> decryption) ============================
def profile_of(rid, reg):
    """-> (CSA security profile ID, source) or (None, None)."""
    pid = (reg["objects"].get("ruleSecurityProfiles") or {}).get(str(rid))
    if pid:
        return str(pid), "rule setting"
    if DEFAULT_SECURITY_PROFILE:
        return str(DEFAULT_SECURITY_PROFILE), "DEFAULT_SECURITY_PROFILE"
    return None, None


def translate_decryption(t, reg, live):
    """t = access translation of script 2. -> (settings or None = no profile, errors, reviews)."""
    errors, reviews = [], []
    pid, src = profile_of(t["rid"], reg)
    if not pid:
        return None, errors, reviews
    sp = (reg["objects"].get("securityProfiles") or {}).get(pid)
    if sp is None:
        errors.append(f"security profile {pid} ({src}) not in the object registry - run "
                      f"csa_wsa_sync_objects.py")
        return None, errors, reviews
    pname = sp.get("name") or pid
    d = sp.get("decryption")
    if sp.get("error"):
        errors.append(f"security profile '{pname}' ({pid}): {sp['error']}")
    elif not isinstance(d, dict):
        errors.append(f"security profile '{pname}': no decryption settings in the registry "
                      f"(SYNC_DECRYPTION = False in script 1?)")
    elif d.get("error"):
        errors.append(f"decryption of security profile '{pname}': {d['error']}")
    if errors:
        return None, errors, reviews

    act = t["action"]
    if d.get("decrypt"):
        base = DECRYPT_ACTION
        exc = NO_DECRYPT_BLOCK_ACTION if act == "block" else NO_DECRYPT_ACTION
    else:
        exc = None                                  # nothing decrypted -> no exceptions needed
        if act == "warn":
            base = DECRYPT_ACTION
            reviews.append(f"security profile '{pname}' does not decrypt, but CSA 'warn' needs "
                           f"decryption on the WSA -> decrypt")
        elif act == "block":
            base = NO_DECRYPT_BLOCK_ACTION
            reviews.append(f"security profile '{pname}' does not decrypt -> blocked HTTPS is "
                           f"dropped (users see a connection error, not the block page)")
        else:
            base = NO_DECRYPT_ACTION

    pre = {c: base for c in (live["predefined"] if t["all_dst"] else t["pre"])}
    cus = {c: base for c in t["cus"]}
    nd_pre, nd_cus = as_list(d.get("noDecryptPredefined")), as_list(d.get("noDecryptCustom"))
    if exc:
        for c in nd_pre:
            if c in live["predefined"]:
                pre[c] = exc
            else:
                errors.append(f"Do-Not-Decrypt category '{c}' is not a WSA predefined category")
        for c in nd_cus:
            if c in live["custom"]:
                cus[c] = exc
            else:
                errors.append(f"Do-Not-Decrypt custom category '{c}' does not exist on the WSA "
                              f"(any more)")
        if (nd_pre or nd_cus) and not t["all_dst"]:
            reviews.append(f"Do-Not-Decrypt entries of '{pname}' only apply to this rule's own "
                           f"destinations (WSA membership), not to all traffic")
    return {"pid": pid, "pname": pname, "base": base, "pre": pre, "cus": cus}, errors, reviews


# ============================ Payloads ============================
def _group(d):
    """{category: action} -> {action: [categories]}"""
    g = {}
    for cat, act in sorted(d.items()):
        g.setdefault(act, []).append(cat)
    return g


def decryption_url_filtering(t, d, is_global=False):
    uf = {} if is_global else {"state": "custom"}
    if d["cus"]:
        uf["custom_cats"] = _group(d["cus"])
    if d["pre"]:
        uf["predefined_cats"] = _group(d["pre"])
    if t["all_dst"]:
        uf["uncategorized_url"] = d["base"]
    return uf


def decryption_payload(name, t, d, order):
    r = t["rule"]
    p = {"policy_name": name, "policy_order": order,
         "policy_status": "enable" if r["enabled"] else "disable",
         "policy_description": f"CSA rule '{r['name']}' (id {t['rid']}), security profile "
                               f"'{d['pname']}' ({d['pid']}) - managed by CSA->WSA sync",
         "membership": acc.membership_for(t),       # identical to the access policy (script 2)
         "url_filtering": decryption_url_filtering(t, d)}
    if SEND_DEFAULT_ACTION:
        p["default_action"] = d["base"]
    return p


def global_payload(t, d):
    p = {"policy_name": acc.GLOBAL_POLICY_PUT_NAME,
         "url_filtering": decryption_url_filtering(t, d, True)}
    if SEND_DEFAULT_ACTION:
        p["default_action"] = d["base"]
    return p


def actions_used(p):
    uf = p.get("url_filtering") or {}
    acts = {p.get("default_action"), uf.get("uncategorized_url")}
    for sec in ("custom_cats", "predefined_cats"):
        acts |= set((uf.get(sec) or {}).keys())
    return acts - {None}


# ===== END OF PART 2/3 =====
# ============================ Desired state ============================
def build_desired(reg, live, managed, access_names, rep, dry):
    """Same rule order / first-match logic as script 2.
    -> {"policies": {name: payload}, "global": payload|None, "keep": set, "stop": bool}"""
    acc.SYNC_FILE_INSPECTION = False                # file inspection is not part of decryption
    tr = acc.Translator(reg, live)
    rules = sorted(reg["rules"].items(), key=lambda kv: kv[1]["priority"])
    slots, entries, no_policy, keep = [], [], [], set()
    glob, catch, stop = None, None, False
    fix = ("fix the objects (admin_actions_objects.txt / admin_actions_access.txt), run scripts 1 "
           "and 2, then this script")

    for rid, r in rules:
        tag = acc.rule_tag(rid, r)
        if catch:
            log.info("SKIP %s: unreachable - %s matches all sources and destinations first", tag, catch)
            continue
        t, errors, _ = tr.translate(rid, r)        # access reviews are reported by script 2
        name = acc.wsa_policy_name(rid, r)
        catch_all = r["default"] or (not errors and acc.is_catch_all(t))
        has_dst = t["all_dst"] or t["pre"] or t["cus"]
        d = None
        if not errors and t["action"] and (catch_all or has_dst):
            d, derr, drev = translate_decryption(t, reg, live)
            errors += derr
            for m in drev:
                rep.review(tag, m)

        if errors:
            if not r["enabled"] and not r["default"]:
                rep.review(tag, "(disabled rule, not synced) " + "; ".join(errors))
            else:
                what = ("WSA global decryption policy NOT changed" if catch_all else
                        f"existing WSA decryption policy '{name}' kept unchanged" if name in managed
                        else "no WSA decryption policy yet")
                if catch_all:
                    catch = tag                   # later rules stay unreachable (as in CSA)
                rep.error(tag, "; ".join(errors) + f" -> rule NOT synced, {what}", fix)
                stop = stop or ON_RULE_ERROR == "stop"
            if name in managed and not catch_all:
                keep.add(name)
                slots.append(name)
            continue

        if catch_all:
            if not r["enabled"] and not r["default"]:
                rep.review(tag, "disabled catch-all rule not synced (WSA only has the global policy)")
                continue
            catch = tag
            if d is None:
                rep.review(tag, "no CSA security profile -> WSA global decryption policy unchanged",
                           "set RULE_SECURITY_PROFILE_MAP (script 1) or DEFAULT_SECURITY_PROFILE")
            else:
                glob = (t, d)
            continue
        if not has_dst:
            rep.review(tag, "application-only rule -> no WSA decryption policy (decryption policies "
                            "match URL categories, not applications)")
            continue
        if d is None:
            rep.review(tag, "no CSA security profile detected -> no own WSA decryption policy "
                            "(WSA global decryption policy applies)",
                       "set RULE_SECURITY_PROFILE_MAP (script 1) or DEFAULT_SECURITY_PROFILE")
            no_policy.append(t)
            continue
        if REQUIRE_ACCESS_POLICY and name not in access_names:
            msg = f"WSA access policy '{name}' does not exist (script 2 did not sync this rule)"
            if dry:
                rep.review(tag, msg + " -> in a real run this rule is skipped")
            else:
                rep.error(tag, msg + " -> decryption policy NOT synced",
                          "fix the access sync first (admin_actions_access.txt)")
                if name in managed:
                    keep.add(name)
                    slots.append(name)
                continue
        entries.append((t, d))
        slots.append((t, d))

    # rules without own decryption policy: their HTTPS may hit a LATER decryption policy
    for t in no_policy:
        for t2, _ in entries:
            if t2["rule"]["priority"] > t["rule"]["priority"] and \
                    not acc.scope_disjoint(acc.scope(t), acc.scope(t2)):
                rep.review(t["tag"], f"its HTTPS traffic may match the decryption policy of "
                                     f"{t2['tag']} (WSA evaluates decryption policies separately)",
                           "give the rule a CSA security profile, or set DEFAULT_SECURITY_PROFILE")
                break

    policies = {}
    for i, s in enumerate(slots):
        if isinstance(s, str):                     # kept (skipped) policy keeps its slot
            continue
        t, d = s
        name = acc.wsa_policy_name(t["rid"], t["rule"])
        if name in policies or name in keep:
            rep.error(t["tag"], f"WSA policy name '{name}' is not unique", "rename the CSA rule")
            continue
        policies[name] = decryption_payload(name, t, d, acc.POLICY_ORDER_START + i)

    gpay = None
    if glob and MANAGE_GLOBAL_POLICY:
        gpay = global_payload(*glob)
    elif glob:
        rep.review(glob[0]["tag"], "default/catch-all rule NOT synced (MANAGE_GLOBAL_POLICY=False)")
    return {"policies": policies, "global": gpay, "keep": keep, "stop": stop}


def check_https(wsa, reg, desired, managed, rep):
    pols = list(desired["policies"].values()) + ([desired["global"]] if desired["global"] else [])
    if not pols:
        return
    needs = set().union(*(actions_used(p) for p in pols)) & {"decrypt", "drop"}
    https = wsa.https_enabled()
    if https is None:
        https = (reg.get("wsa") or {}).get("httpsEnabled")
    if https is False:
        if needs:
            rep.error("WSA HTTPS proxy", f"disabled, but {len(pols)} decryption policy(ies) need "
                                         f"{sorted(needs)} -> WSA NOT changed",
                      "Security Services > HTTPS Proxy > Enable: accept the license, generate/upload "
                      "the root certificate, distribute it to the clients, Commit")
            desired["stop"] = True
        else:
            rep.review("WSA HTTPS proxy", "disabled and all policies only pass through -> "
                                          "decryption policies not synced")
            desired["policies"], desired["global"], desired["keep"] = {}, None, set(managed)
    elif https is None:
        rep.review("WSA HTTPS proxy", "state could not be read - decryption policies are pushed anyway",
                   "check Security Services > HTTPS Proxy")


# ============================ Plan + execute ============================
def make_plan(dec, desired, hashes, managed, rep):
    """Order: DELETE stale managed policies -> CREATE/UPDATE in policy order -> global policy."""
    steps = []

    def add(action, method, name, payload, params, hkey, h, kind="dec", label="decryption policy"):
        steps.append({"action": action, "method": method, "name": name, "payload": payload,
                      "params": params, "hkey": hkey, "hash": h, "kind": kind, "label": label})

    for name in sorted(managed - set(desired["policies"]) - desired["keep"]):
        add("DELETE", "DELETE", name, None, {"policy_names": name}, f"dec:{name}", None)
    for name, payload in desired["policies"].items():
        h = acc.digest(payload)
        if name in dec and name not in managed:
            rep.error(f"decryption policy '{name}'", "exists on the WSA but is NOT managed by this "
                                                     "script", "rename or delete it on the WSA")
            continue
        if name in managed and hashes.get(f"dec:{name}") == h:
            continue
        exists = name in managed
        add("UPDATE" if exists else "CREATE", "PUT" if exists else "POST", name,
            {"decryption_policies": [payload]}, None, f"dec:{name}", h)
    if desired["global"]:
        h = acc.digest(desired["global"])
        if hashes.get("dglob:global") != h:
            add("UPDATE", "PUT", acc.GLOBAL_POLICY_PUT_NAME,
                {"decryption_policies": [desired["global"]]}, None, "dglob:global", h,
                kind="dglob", label="global decryption policy")
    for k in list(hashes):
        if k.startswith("dec:") and k[4:] not in dec and k[4:] not in desired["policies"]:
            hashes.pop(k)
    return steps


def execute(wsa, steps, hashes, n_pol):
    """n_pol = current number of non-global decryption policies (WSA limits policy_order)."""
    res = {"ok": 0, "failed": 0}
    for s in steps:
        if s["method"] == "DELETE" and not any((s["params"] or {}).values()):
            log.error("SAFETY: DELETE without policy name refused (would delete ALL decryption policies)")
            res["failed"] += 1
            continue
        payload, capped = s["payload"], False
        if payload and s["kind"] == "dec":
            pol = payload["decryption_policies"][0]
            limit = n_pol + 1 if s["action"] == "CREATE" else max(n_pol, 1)
            if pol.get("policy_order", 1) > limit:
                log.warning("WSA %s decryption policy '%s': policy_order %s > allowed %s -> using %s "
                            "now, corrected on the next run", s["action"], s["name"],
                            pol["policy_order"], limit, limit)
                payload = {"decryption_policies": [dict(pol, policy_order=limit)]}
                capped = True
        if wsa.change(s["action"], s["label"], s["name"], s["method"], WSA_DECRYPTION_POLICIES,
                      payload, s["params"]):
            res["ok"] += 1
            if s["action"] == "DELETE":
                n_pol -= 1
                hashes.pop(s["hkey"], None)
            else:
                if s["action"] == "CREATE" and s["kind"] == "dec":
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
    check_settings()
    reg, _ = acc.load_registry(args.dry_run)
    wsa = WSAClient(dry_run=args.dry_run)
    wsa.login()
    live = wsa.inventory(reg)
    access_names = {p.get("policy_name") for p in wsa.access_policies() if p.get("policy_name")}
    dec = {p.get("policy_name"): p for p in wsa.decryption_policies() if p.get("policy_name")}
    managed = {n for n, p in dec.items() if n not in acc.GLOBAL_POLICY_NAMES and acc.is_managed(p)}

    if not reg["rules"] and managed and not args.force:
        log.error("SAFETY STOP: registry has 0 rules, WSA has %d managed decryption policy(ies) - "
                  "nothing changed. Use --force if intentional.", len(managed))
        return 1

    rep = AdminReport()
    desired = build_desired(reg, live, managed, access_names, rep, args.dry_run)
    check_https(wsa, reg, desired, managed, rep)
    if args.force:
        state["objects"] = {}
    hashes = state.setdefault("objects", {})
    steps = make_plan(dec, desired, hashes, managed, rep)

    rep.write(ADMIN_REPORT, args.dry_run)
    rep.log_all()
    log.info("Translation: %d decryption policy(ies), %d kept (rule errors), global: %s, "
             "%d planned change(s), %d ERROR / %d REVIEW item(s)",
             len(desired["policies"]), len(desired["keep"]), "yes" if desired["global"] else "no",
             len(steps), len(rep.errors), len(rep.items) - len(rep.errors))

    if desired["stop"]:
        log.error("WSA NOT changed - fix the items in %s", ADMIN_REPORT)
        return 1
    if not steps:
        log.info("WSA decryption policies already in sync")
        return 0 if not rep.errors else 1
    if WSA_BACKUP_BEFORE_CHANGE and not args.dry_run and not wsa.save_config():
        log.error("ABORT: WSA configuration backup failed - no WSA changes were made")
        return 1
    n_pol = len([n for n in dec if n not in acc.GLOBAL_POLICY_NAMES])
    res = execute(wsa, steps, hashes, n_pol)
    log.info("WSA RESULT%s: %d OK, %d FAILED", " (SIMULATED, nothing changed)" if args.dry_run else "",
             res["ok"], res["failed"])
    return 0 if res["failed"] == 0 and not rep.errors else 1


def dump_wsa(name):
    """Diagnostics: WSA decryption policy names, or the raw JSON of one policy."""
    wsa = WSAClient(dry_run=True)
    wsa.login()
    pols = wsa.decryption_policies(name or None)
    if not name:
        print("# WSA decryption policies (use --dump-wsa \"<name>\" for the full JSON)")
        for p in pols:
            print(f"  '{p.get('policy_name')}'  status={p.get('policy_status')}  "
                  f"{'(managed)' if acc.is_managed(p) else ''}")
        print(f"# WSA HTTPS proxy: { {True: 'ENABLED', False: 'DISABLED', None: 'UNKNOWN'}[wsa.https_enabled()] }")
        return 0
    if not pols:
        print(f"Decryption policy '{name}' not found")
        return 1
    print(json.dumps(pols, indent=2, ensure_ascii=False))
    return 0


def main():
    ap = argparse.ArgumentParser(description="CSA -> WSA sync 3/3: decryption policies")
    ap.add_argument("--force", action="store_true",
                    help="re-push all managed decryption policies / override the 0-rule safety stop")
    ap.add_argument("--dry-run", action="store_true",
                    help="log planned WSA changes only (uses csa_wsa_objects.dryrun.json if present)")
    ap.add_argument("--dump-wsa", nargs="?", const="", metavar="POLICY",
                    help="print WSA decryption policy names, or the raw JSON of one policy")
    ap.add_argument("-v", "--verbose", action="store_true", help="debug logging (payloads)")
    args = ap.parse_args()

    setup_logging(args.verbose)
    acc.check_credentials_file()
    if args.dump_wsa is not None:
        return dump_wsa(args.dump_wsa)

    lock = acc.acquire_lock()
    if lock is None:
        log.error("Another sync script is still running after %ds - exiting", acc.LOCK_WAIT)
        return 1
    log.info("===== CSA -> WSA sync [%s] start (%s)%s =====", SCRIPT_TAG, SCRIPT_VERSION,
             " (DRY-RUN)" if args.dry_run else "")
    state = acc.load_json(STATE_FILE, {})
    rc = 1
    try:
        rc = sync(args, state)
    except Exception as e:
        log.error("Decryption sync FAILED: %s", acc.http_detail(e),
                  exc_info=not isinstance(e, (requests.RequestException, RuntimeError)))
    finally:
        if not args.dry_run:
            state["last_run"] = acc.now_iso()
            try:
                acc.write_json(STATE_FILE, state)
            except OSError as e:
                log.error("Could not write state file %s: %s", STATE_FILE, e)
        log.info("===== CSA -> WSA sync [%s] end (rc=%s) =====", SCRIPT_TAG, rc)
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    return rc


if __name__ == "__main__":
    sys.exit(main())
