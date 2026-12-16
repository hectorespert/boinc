# End-to-end scenarios for web sessions (html/inc/session.inc); run via e2e.sh
import hashlib, os, re, subprocess, time
import requests

PROJECT = os.environ["PROJECT"]
DB = os.environ["DB"]
MYSQL = os.environ["MYSQL"].split()
BASE = "http://127.0.0.1:8080/"
SC, RC = "boinc_session", "boinc_remember"
failures = 0
web = None


def check(name, cond, extra=""):
    global failures
    print(("PASS" if cond else "FAIL") + "  " + name + ("" if cond else "  " + str(extra)))
    if not cond:
        failures += 1


def sql(q):
    out = subprocess.run(MYSQL + ["-N", "-B", DB, "-e", q],
                         capture_output=True, text=True, check=True).stdout
    return [line.split("\t") for line in out.rstrip("\n").split("\n") if line]


def count(q):
    return int(sql("select count(*) from " + q)[0][0])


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


def make_user(email, name, passwd="secret123"):
    h = hashlib.md5((passwd + email.lower()).encode()).hexdigest()
    r = requests.get(BASE + "create_account.php",
                     params={"email_addr": email, "passwd_hash": h, "user_name": name})
    auth = re.search(r"<authenticator>(\w+)</authenticator>", r.text).group(1)
    uid = sql("select id from user where authenticator='%s'" % auth)[0][0]
    return {"email": email, "passwd": passwd, "auth": auth, "id": uid}


def set_cookies(r):
    """Set-Cookie headers of a response, as {name: raw header}"""
    out = {}
    for h in r.raw.headers.getlist("Set-Cookie"):
        out[h.split("=", 1)[0]] = h
    return out


def login(u, perm=False, s=None, passwd=None):
    s = s or requests.Session()
    data = {"email_addr": u["email"], "passwd": passwd or u["passwd"]}
    if perm:
        data["stay_logged_in"] = "1"
    r = s.post(BASE + "login_action.php", data=data, allow_redirects=False)
    return s, r


def logged_in_as(s):
    """user id shown by sessions.php, or None if redirected to login"""
    r = s.get(BASE + "sessions.php", allow_redirects=False)
    if r.status_code != 200:
        return None
    return r


def is_logged_in(s):
    return logged_in_as(s) is not None


def tokens(u):
    now = str(int(time.time()))
    return {"tnow": now, "ttok": hashlib.md5((now + u["auth"]).encode()).hexdigest()}


def hidden(text):
    return dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', text))


def sha(x):
    return hashlib.sha256(x.encode()).hexdigest()


start_web()
alice = make_user("alice@example.org", "Alice")
bob = make_user("bob@example.org", "Bob")
sql("delete from user_session")

# 1. anonymous visitors
r = requests.get(BASE + "index.php")
check("anonymous: no cookies set", not set_cookies(r), set_cookies(r))
check("anonymous: no session rows", count("user_session") == 0)
check("anonymous: no session cache headers",
      "no-store" not in r.headers.get("Cache-Control", "")
      and "Pragma" not in r.headers, dict(r.headers))
s = requests.Session()
check("anonymous: home.php redirects to login", not is_logged_in(s))
check("still no session rows", count("user_session") == 0)

# 2. login
s, r = login(alice)
c = set_cookies(r)
check("login: redirect", r.status_code in (302, 303), r.status_code)
check("login: session cookie set, no auth cookie", SC in c and "auth" not in c, c)
h = c.get(SC, "").lower()
check("session cookie: HttpOnly, SameSite=Lax, path=/, no Expires",
      "httponly" in h and "samesite=lax" in h and "path=/" in h and "expires" not in h, h)
check("no remember cookie without 'stay logged in'", RC not in c)
sid = s.cookies.get(SC)
check("id is stored only as SHA-256",
      count("user_session where id_hash='%s' and userid=%s" % (sha(sid), alice["id"])) == 1
      and count("user_session where id_hash='%s'" % sid) == 0)
check("login: logged in", is_logged_in(s))
row = sql("select ip_addr, user_agent from user_session where id_hash='%s'" % sha(sid))[0]
check("session row has IP and user agent", row[0] == "127.0.0.1" and "python-requests" in row[1], row)

r = requests.post(BASE + "login_action.php",
                  data={"email_addr": alice["email"], "passwd": "wrong"}, allow_redirects=False)
check("wrong password: no session", SC not in set_cookies(r) and count("user_session") == 1)

# 3. forged / unknown ids
f = requests.Session()
f.cookies.set(SC, "a" * 32, domain="127.0.0.1", path="/")
check("unknown session id is rejected", not is_logged_in(f))
f.cookies.set(SC, sha(sid)[:32], domain="127.0.0.1", path="/")
check("the stored hash doesn't work as a cookie", not is_logged_in(f))
f = requests.Session()
f.cookies.set(SC, "'; drop table user;--", domain="127.0.0.1", path="/")
check("garbage session id is rejected", not is_logged_in(f))

# 4. session fixation
f = requests.Session()
f.cookies.set(SC, "0123456789abcdef0123456789abcdef", domain="127.0.0.1", path="/")
f, r = login(alice, s=f)
check("fixation: a planted id is not adopted",
      f.cookies.get(SC) != "0123456789abcdef0123456789abcdef"
      and count("user_session where id_hash='%s'" % sha("0123456789abcdef0123456789abcdef")) == 0)
old = f.cookies.get(SC)
f, r = login(alice, s=f)
check("logging in again gives a new id and ends the old session",
      f.cookies.get(SC) != old and count("user_session where id_hash='%s'" % sha(old)) == 0)
check("fixation: logged in with the new id", is_logged_in(f))

# 5. logout
before = s.cookies.get(SC)
r = s.get(BASE + "logout.php", params=tokens(alice), allow_redirects=False)
check("logout: session row deleted", count("user_session where id_hash='%s'" % sha(before)) == 0)
check("logout: cookie cleared", SC in set_cookies(r) and s.cookies.get(SC) is None, set_cookies(r))
replay = requests.Session()
replay.cookies.set(SC, before, domain="127.0.0.1", path="/")
check("logout: the old cookie can't be replayed", not is_logged_in(replay))
check("logout: the other session is still alive", is_logged_in(f))

# 6. idle timeout
s, r = login(alice)
sql("update user_session set last_activity=%d where id_hash='%s'"
    % (time.time() - 3700, sha(s.cookies.get(SC))))
check("idle session (> SESSION_IDLE_TTL) is rejected", not is_logged_in(s))
s, r = login(alice)
sql("update user_session set last_activity=%d where id_hash='%s'"
    % (time.time() - 120, sha(s.cookies.get(SC))))
is_logged_in(s)
la = int(sql("select last_activity from user_session where id_hash='%s'" % sha(s.cookies.get(SC)))[0][0])
check("activity updates last_activity", time.time() - la < 10, la)

# 7. disabled account
sql("update user set authenticator=concat('x', authenticator) where id=%s" % bob["id"])
sb, r = login(bob)  # login is refused
check("disabled account can't log in", not is_logged_in(sb))
sql("update user set authenticator=substr(authenticator, 2) where id=%s" % bob["id"])
sb, r = login(bob)
sql("update user set authenticator=concat('x', authenticator) where id=%s" % bob["id"])
check("disabling an account ends its sessions", not is_logged_in(sb))
sql("update user set authenticator=substr(authenticator, 2) where id=%s" % bob["id"])

# 8. stay logged in
p, r = login(alice, perm=True)
c = set_cookies(r)
check("remember cookie set, with Expires", RC in c and "expires" in c[RC].lower(), c)
rc = p.cookies.get(RC)
series, token = rc.split(".")
check("remember token stored only as hash",
      count("user_remember where series='%s' and token_hash='%s'" % (series, sha(token))) == 1
      and count("user_remember where token_hash='%s'" % token) == 0)
sid_from_login = p.cookies.get(SC)
check("remembered session is linked to its token",
      count("user_session s join user_remember r on s.remember_id=r.id where s.id_hash='%s'"
            % sha(sid_from_login)) == 1)

# browser restarted: session cookie gone, remember cookie kept
p.cookies.clear(domain="127.0.0.1", path="/", name=SC)
r = p.get(BASE + "sessions.php", allow_redirects=False)
check("remember cookie logs in again", r.status_code == 200, r.status_code)
c = set_cookies(r)
new_rc = p.cookies.get(RC)
check("... and starts a new session", SC in c and p.cookies.get(SC))
check("... and replaces the token, same series",
      new_rc != rc and new_rc.split(".")[0] == series, (rc, new_rc))
check("new session linked to the token",
      count("user_session s join user_remember r on s.remember_id=r.id where s.id_hash='%s' and r.series='%s'"
            % (sha(p.cookies.get(SC)), series)) == 1)

# concurrent request still carrying the old token
q = requests.Session()
q.cookies.set(RC, rc, domain="127.0.0.1", path="/")
check("just-replaced token works during the grace period", is_logged_in(q))
check("... without revoking the series", count("user_remember where series='%s'" % series) == 1)

# the old token used later: somebody copied the cookie
sql("update user_remember set prev_valid_until=0 where series='%s'" % series)
thief = requests.Session()
thief.cookies.set(RC, rc, domain="127.0.0.1", path="/")
check("old token after the grace period is rejected", not is_logged_in(thief))
check("theft: series revoked", count("user_remember where series='%s'" % series) == 0)
check("theft: sessions from the series ended", not is_logged_in(p))

bad = requests.Session()
bad.cookies.set(RC, "0" * 32 + "." + "0" * 64, domain="127.0.0.1", path="/")
check("unknown remember series is rejected", not is_logged_in(bad))
p, r = login(alice, perm=True)
series = p.cookies.get(RC).split(".")[0]
sql("update user_remember set expire_time=%d where series='%s'" % (time.time() - 1, series))
p.cookies.clear(domain="127.0.0.1", path="/", name=SC)
check("expired remember token is rejected", not is_logged_in(p))

# logout ends the remember token too
p, r = login(alice, perm=True)
series = p.cookies.get(RC).split(".")[0]
rc = p.cookies.get(RC)
p.get(BASE + "logout.php", params=tokens(alice), allow_redirects=False)
check("logout deletes the remember token", count("user_remember where series='%s'" % series) == 0)
q = requests.Session()
q.cookies.set(RC, rc, domain="127.0.0.1", path="/")
check("... so it can't be replayed", not is_logged_in(q))

# 9. sessions page
sql("delete from user_session; delete from user_remember")
a1, r = login(alice)
a2, r = login(alice, perm=True)
a3, r = login(alice)
r = logged_in_as(a1)
check("sessions page lists 3 sessions",
      r is not None and r.text.count("python-requests") >= 4, r and r.text.count("python-requests"))
check("sessions page marks this session", r is not None and "this session" in r.text)
check("sessions page doesn't show cookie values",
      a2.cookies.get(SC) not in r.text and a2.cookies.get(RC).split(".")[1] not in r.text)
f = hidden(r.text)
f.update(action="session", id=sha(a3.cookies.get(SC)))
a1.post(BASE + "sessions_action.php", data=f)
check("end one session", not is_logged_in(a3) and is_logged_in(a1) and is_logged_in(a2))
f = hidden(r.text)
f.update(action="session", id=sha(a1.cookies.get(SC)))
f2 = dict(f)
sb, r = login(bob)
r = logged_in_as(sb)
f2 = hidden(r.text)
f2.update(action="session", id=sha(a1.cookies.get(SC)))
sb.post(BASE + "sessions_action.php", data=f2)
check("can't end another user's session", is_logged_in(a1))
r = a1.post(BASE + "sessions_action.php", data={"action": "others"})
check("sessions_action needs form tokens", is_logged_in(a2))
f = hidden(logged_in_as(a1).text)
f.update(action="others")
a1.post(BASE + "sessions_action.php", data=f)
check("log out everywhere else", is_logged_in(a1) and not is_logged_in(a2)
      and count("user_remember where userid=%s" % alice["id"]) == 0)
check("... doesn't affect other users", is_logged_in(sb))

# 10. password change ends the other sessions
b1, r = login(bob)
b2, r = login(bob, perm=True)
r = b1.get(BASE + "edit_passwd_form.php")
f = hidden(r.text)
newpw = "newsecret456"
r = b1.post(BASE + "edit_passwd_action.php", data={"token": f.get("token", ""), "passwd": newpw})
check("password changed", "has been changed" in r.text, r.text[-500:])
check("password change keeps this session", is_logged_in(b1))
check("password change ends other sessions and remember tokens",
      not is_logged_in(b2) and not is_logged_in(sb)
      and count("user_remember where userid=%s" % bob["id"]) == 0)
bob["passwd"] = newpw

# 11. account creation logs in
r = requests.post(BASE + "create_account_action.php", data={
    "new_name": "Carol", "new_email_addr": "carol@example.org",
    "passwd": "carolpw123", "passwd2": "carolpw123"}, allow_redirects=False)
c = set_cookies(r)
check("create account: session, no auth cookie", SC in c and "auth" not in c, (c, r.text[-300:]))
carol = sql("select id from user where email_addr='carol@example.org'")
check("create account: session belongs to new user",
      carol and count("user_session where userid=%s" % carol[0][0]) == 1)

# 12. old "auth" cookies
legacy = requests.Session()
legacy.cookies.set("auth", alice["auth"], domain="127.0.0.1", path="/")
r = legacy.get(BASE + "sessions.php", allow_redirects=False)
c = set_cookies(r)
check("legacy auth cookie: accepted", r.status_code == 200, r.status_code)
check("legacy auth cookie: converted to a session and cleared",
      SC in c and RC in c and "auth" in c
      and ("deleted" in c["auth"] or "max-age=0" in c["auth"].lower()), c)
check("legacy: then logged in without it", "auth" not in legacy.cookies and is_logged_in(legacy))
start_web({"TEST_LEGACY_OFF": "1"})
legacy = requests.Session()
legacy.cookies.set("auth", alice["auth"], domain="127.0.0.1", path="/")
check("SESSION_LEGACY_AUTH_COOKIE false: auth cookie no longer logs in", not is_logged_in(legacy))

# 13. terms of use intercept
start_web()
config = open(PROJECT + "/config.xml").read()
open(PROJECT + "/config.xml", "w").write(
    config.replace("<config>", "<config><enable_login_mustagree_termsofuse/>"))
open(PROJECT + "/terms_of_use.txt", "w").write("Be nice.")
sql("update consent_type set enabled=1 where shortname='ENROLL'")
d = make_user("dave@example.org", "Dave")
sql("delete from consent")
s, r = login(d, perm=True)
c = set_cookies(r)
check("terms of use: login is intercepted, no session yet",
      "user_agreetermsofuse.php" in r.headers.get("Location", "") and SC not in c, (r.headers, c))
r = s.get(r.headers.get("Location", BASE + "user_agreetermsofuse.php"), allow_redirects=False)
f = hidden(r.text)
f["agree_to_terms_of_use"] = "agree"
r = s.post(BASE + "user_agreetermsofuse_action.php", data=f, allow_redirects=False)
c = set_cookies(r)
check("terms of use: agreeing logs in (with 'stay logged in')",
      SC in c and RC in c and "auth" not in c and is_logged_in(s), (c, r.text[-300:]))
sql("update consent_type set enabled=0 where shortname='ENROLL'")
open(PROJECT + "/config.xml", "w").write(config)
os.remove(PROJECT + "/terms_of_use.txt")

# 14. deleting the account
e = make_user("erin@example.org", "Erin")
s, r = login(e, perm=True)
php = ("chdir('%s/html/ops'); require_once('../inc/util.inc'); require_once('../inc/user_util.inc');"
       "$u = BoincUser::lookup_id(%s); delete_user($u);") % (PROJECT, e["id"])
subprocess.run(["php", "-r", php], check=True, capture_output=True)
check("delete_user removes sessions and remember tokens",
      count("user_session where userid=%s" % e["id"]) == 0
      and count("user_remember where userid=%s" % e["id"]) == 0)

# 15. ops cleanup task
s, r = login(alice, perm=True)
sql("update user_session set last_activity=%d" % (time.time() - 4000))
sql("update user_remember set expire_time=%d" % (time.time() - 1))
out = subprocess.run(["php", "delete_expired_sessions.php"], cwd=PROJECT + "/html/ops",
                     capture_output=True, text=True)
check("delete_expired_sessions.php", out.returncode == 0
      and count("user_session") == 0 and count("user_remember") == 0, out.stdout + out.stderr)

# 16. no PHP warnings
log = open(PROJECT + "/web.log").read()
bad = [l for l in log.splitlines() if re.search(r"PHP (Warning|Notice|Fatal|Deprecated)", l)]
check("no PHP warnings or errors", not bad, "\n".join(bad[:10]))

web.terminate()
print("\n%s" % ("ALL PASSED" if not failures else "%d FAILED" % failures))
raise SystemExit(1 if failures else 0)
