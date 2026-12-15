# End-to-end scenarios for OpenID Connect login; run via e2e.sh
import json, os, re, subprocess, sys, time
import requests

PROJECT = os.environ["PROJECT"]
IDENT = os.environ["IDENT"]
DB = os.environ["DB"]
MYSQL = os.environ["MYSQL"].split()
BASE = "http://127.0.0.1:8080/"
failures = 0
web = None


def check(name, cond, extra=""):
    global failures
    print(("PASS" if cond else "FAIL") + "  " + name + ("" if cond else "  " + extra))
    if not cond:
        failures += 1


def sql(q):
    out = subprocess.run(MYSQL + ["-N", "-B", DB, "-e", q],
                         capture_output=True, text=True, check=True).stdout
    return [line.split("\t") for line in out.rstrip("\n").split("\n") if line]


def start_web(env_extra={}):
    global web
    if web:
        web.terminate()
        web.wait()
    env = dict(os.environ, **env_extra)
    web = subprocess.Popen(
        ["php", "-S", "127.0.0.1:8080", "-t", PROJECT + "/html/user"],
        env=env, stdout=subprocess.DEVNULL, stderr=open(PROJECT + "/web.log", "a"))
    open(os.environ["WEBPID"], "w").write(str(web.pid))
    for _ in range(50):
        try:
            requests.get(BASE + "index.php", timeout=1)
            return
        except requests.ConnectionError:
            time.sleep(0.1)


def oidc_login(ident, teamid=None):
    """Log in at the mock provider as ident; return (session, last response)."""
    json.dump(ident, open(IDENT, "w"))
    s = requests.Session()
    url = BASE + "oidc_login.php?provider=mock&stay_logged_in=1"
    if teamid:
        url += "&teamid=%d" % teamid
    r = s.get(url)
    return s, r


def logged_in(s):
    return bool(s.cookies.get("auth"))


def page_error(r):
    m = re.search(r'<div class="alert alert-danger"[^>]*>(.*?)</div>', r.text, re.S)
    return m.group(1).strip() if m else None


def register(s, **fields):
    data = {"next_url": "", "new_name": "x"}
    data.update(fields)
    return s.post(BASE + "oidc_register_action.php", data=data)


def nusers():
    return int(sql("select count(*) from user")[0][0])


start_web()

# 1. new user: must go through the registration form
alice = {"sub": "alice-1", "email": "Alice@Example.org", "email_verified": True, "name": "Alice"}
s, r = oidc_login(alice)
check("new user is sent to oidc_register.php", "oidc_register.php" in r.url, r.url)
check("form shows verified email, no password field",
      "alice@example.org" in r.text and 'name="passwd"' not in r.text)
check("screen name prefilled", 'name="new_name" value="Alice"' in r.text)
check("terms of use shown", "agree_to_terms_of_use" in r.text)
check("not logged in yet", not logged_in(s))

r = register(s, new_name="Alice")
check("terms of use required", "not agreed to our terms of use" in r.text)
check("no account created without consent", nusers() == 0)

r = register(s, new_name="Alice", agree_to_terms_of_use="on")
check("account created and logged in", logged_in(s), r.text[:300])
rows = sql("select id, email_addr, email_validated from user")
check("user row", len(rows) == 1 and rows[0][1] == "alice@example.org" and rows[0][2] == "1", str(rows))
alice_id = rows[0][0]
check("identity linked", sql("select userid, pending_token from user_oidc where sub='alice-1'") == [[alice_id, ""]])
check("consent recorded", sql("select count(*) from consent where userid=%s and source='Webreg'" % alice_id) == [["1"]])

# 2. double submit of the form must not create a second account
r = register(s, new_name="Alice2", agree_to_terms_of_use="on")
check("second submit rejected", "expired" in r.text and nusers() == 1)

# 3. returning user logs in directly
s, r = oidc_login(alice)
check("returning user logged in directly", logged_in(s) and nusers() == 1)
check("auth cookie is Alice's",
      sql("select authenticator from user where id=%s" % alice_id)[0][0] == s.cookies.get("auth"))

# 4. match by (issuer, sub), not email: email changed at provider
s, r = oidc_login(dict(alice, email="alice.new@example.org"))
check("same sub, new email -> same account", logged_in(s) and nusers() == 1
      and sql("select authenticator from user where id=%s" % alice_id)[0][0] == s.cookies.get("auth"))

# 5. existing password account (via the normal form, which was refactored)
s = requests.Session()
r = s.post(BASE + "create_account_action.php", data={
    "new_name": "Bob", "new_email_addr": "bob@example.org", "passwd": "secret123",
    "agree_to_terms_of_use": "on", "next_url": ""})
check("normal account creation still works", logged_in(s) and nusers() == 2, page_error(r) or "")
bob_id = sql("select id from user where email_addr='bob@example.org'")[0][0]
r = s.post(BASE + "create_account_action.php", data={
    "new_name": "Bobby", "new_email_addr": "bob@example.org", "passwd": "secret123",
    "agree_to_terms_of_use": "on", "next_url": ""})
check("normal form: duplicate email still rejected", "already an account" in r.text and nusers() == 2)

s, r = oidc_login({"sub": "bob-1", "email": "BOB@example.org", "email_verified": True, "name": "Bob"})
check("verified email of existing account -> linked and logged in",
      logged_in(s) and sql("select userid from user_oidc where sub='bob-1'") == [[bob_id]])

# 6. unverified email
s, r = oidc_login({"sub": "carol-1", "email": "carol@example.org", "email_verified": False, "name": "Carol"})
check("unverified email rejected", not logged_in(s) and "no verified email" in r.text and nusers() == 2)
s, r = oidc_login({"sub": "carol-2", "email": "bob@example.org", "email_verified": False, "name": "Mallory"})
check("unverified email can't take over existing account",
      not logged_in(s) and sql("select count(*) from user_oidc where sub='carol-2'") == [["0"]])

# 7. forged / missing pending token
s = requests.Session()
s.cookies.set("oidc_pending", "0" * 32)
r = register(s, new_name="Eve", agree_to_terms_of_use="on")
check("forged pending token rejected", "expired" in r.text and nusers() == 2)
r = requests.get(BASE + "oidc_register.php")
check("register form without login rejected", "expired" in r.text)

# 8. disabled account
sql("update user set authenticator=concat('x', authenticator) where id=%s" % bob_id)
s, r = oidc_login({"sub": "bob-1", "email": "bob@example.org", "email_verified": True, "name": "Bob"})
check("disabled account rejected", not logged_in(s) and "disabled" in r.text)
sql("update user set authenticator=substring(authenticator, 2) where id=%s" % bob_id)

# 9. team pre-enrollment
sql("insert into team (userid, name, name_lc, url, type, name_html, description, create_time, nusers, country, total_credit, expavg_credit, expavg_time, seti_id, ping_user, ping_time, joinable, mod_time) "
    "values (%s, 'BobTeam', 'bobteam', '', 1, '', '', 0, 1, '', 0, 0, 0, 0, 0, 0, 1, now())" % bob_id)
team_id = int(sql("select id from team")[0][0])
s, r = oidc_login({"sub": "dan-1", "email": "dan@example.org", "email_verified": True, "name": "Dan"}, teamid=team_id)
check("team shown in registration form", "BobTeam" in r.text and 'name="teamid"' in r.text)
r = register(s, new_name="Dan", agree_to_terms_of_use="on", teamid=str(team_id))
check("new account pre-enrolled in team",
      logged_in(s) and sql("select teamid from user where email_addr='dan@example.org'") == [[str(team_id)]])

# 10. unique user names: suggestion avoids a taken name
s, r = oidc_login({"sub": "alice-2", "email": "alice2@example.org", "email_verified": True, "name": "Alice"})
check("suggested name made unique", 'name="new_name" value="Alice2"' in r.text)
r = register(s, new_name="Alice", agree_to_terms_of_use="on")
check("taken name rejected", "name is in use" in r.text and not logged_in(s))

# 11. invitation codes
start_web({"TEST_INVITE": "1"})
s, r = oidc_login({"sub": "erin-1", "email": "erin@example.org", "email_verified": True, "name": "Erin"})
check("invitation code field shown", 'name="invite_code"' in r.text)
n = nusers()
r = register(s, new_name="Erin", agree_to_terms_of_use="on", invite_code="")
check("missing invitation code rejected", "must supply an invitation code" in r.text and nusers() == n)
r = register(s, new_name="Erin", agree_to_terms_of_use="on", invite_code="BAD")
check("wrong invitation code rejected", "not valid" in r.text and nusers() == n)
r = register(s, new_name="Erin", agree_to_terms_of_use="on", invite_code="GOOD")
check("right invitation code accepted", logged_in(s) and nusers() == n + 1)
s, r = oidc_login({"sub": "alice-1", "email": "alice@example.org", "email_verified": True, "name": "Alice"})
check("existing users can still log in with invite codes on", logged_in(s))

# 12. account creation disabled
cfg = PROJECT + "/config.xml"
orig = open(cfg).read()
open(cfg, "w").write(orig.replace("</config>", "<disable_account_creation/></config>"))
s, r = oidc_login({"sub": "frank-1", "email": "frank@example.org", "email_verified": True, "name": "Frank"})
check("no registration when creation disabled", not logged_in(s) and "creation is disabled" in r.text)
s, r = oidc_login({"sub": "alice-1", "email": "alice@example.org", "email_verified": True, "name": "Alice"})
check("login still works when creation disabled", logged_in(s))
open(cfg, "w").write(orig)

# 13. deleting a user removes its identities
out = subprocess.run(["php", "-r", 'chdir("html/user"); require_once("../inc/boinc_db.inc"); '
                      'require_once("../inc/util.inc"); require_once("../inc/user_util.inc"); '
                      'delete_user(BoincUser::lookup_id(%s));' % alice_id],
                     cwd=PROJECT, capture_output=True, text=True)
check("delete_user removes identities",
      sql("select count(*) from user_oidc where userid=%s" % alice_id) == [["0"]], out.stdout + out.stderr)

web.terminate()
log = open(PROJECT + "/web.log").read()
php_errors = [l for l in log.splitlines() if re.search(r"PHP (Fatal|Warning|Parse|Deprecated|Notice)", l)]
check("no PHP errors/warnings in web server log", not php_errors, "\n".join(php_errors[:10]))
print("\n%d FAILED" % failures if failures else "\nALL PASSED")
sys.exit(1 if failures else 0)
