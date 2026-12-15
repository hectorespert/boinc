# End-to-end scenarios for the OAuth device grant; run via e2e.sh
import hashlib, html, os, re, subprocess, sys, time
import requests

PROJECT = os.environ["PROJECT"]
DB = os.environ["DB"]
MYSQL = os.environ["MYSQL"].split()
BASE = "http://127.0.0.1:8080/"
GRANT = "urn:ietf:params:oauth:grant-type:device_code"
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
    uid, ph = sql("select id, passwd_hash from user where authenticator='%s'" % auth)[0]
    return {"email": email, "passwd": passwd, "auth": auth, "id": uid, "passwd_hash": ph}


def browser(user):
    s = requests.Session()
    s.cookies.set("auth", user["auth"], domain="127.0.0.1", path="/")
    return s


def start(client_id="boinc-client", scope="attach"):
    return requests.post(BASE + "device_authorization.php",
                         data={"client_id": client_id, "scope": scope})


def poll(device_code, client_id="boinc-client", grant=GRANT):
    return requests.post(BASE + "oauth_token.php", data={
        "grant_type": grant, "device_code": device_code, "client_id": client_id})


def err(r):
    try:
        return r.json().get("error")
    except ValueError:
        return "not json: " + r.text[:200]


def page_error(r):
    m = re.search(r'<div class="alert alert-danger"[^>]*>(.*?)</div>', r.text, re.S)
    return m.group(1).strip() if m else None


def form_fields(r):
    """hidden fields of the device_action.php form"""
    return dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', r.text))


def approve(s, user_code, action="approve"):
    r = s.get(BASE + "device.php", params={"user_code": user_code})
    f = form_fields(r)
    f["action"] = action
    return s.post(BASE + "device_action.php", data=f), r


def weak_auth(u):
    return "%s_%s" % (u["id"], hashlib.md5((u["auth"] + u["passwd_hash"]).encode()).hexdigest())


start_web()
alice = make_user("alice@example.org", "Alice")
bob = make_user("bob@example.org", "Bob")

# 1. advertised to clients
r = requests.get(BASE + "get_project_config.php")
check("get_project_config.php advertises <device_auth/>", "<device_auth/>" in r.text)

# 1b. RFC 8414 metadata
r = requests.get(BASE + "oauth_metadata.php")
m = r.json() if r.status_code == 200 else {}
check("metadata: endpoints, grant type, public clients",
      m.get("issuer") == BASE.rstrip("/")
      and m.get("device_authorization_endpoint") == BASE + "device_authorization.php"
      and m.get("token_endpoint") == BASE + "oauth_token.php"
      and m.get("grant_types_supported") == [GRANT]
      and m.get("token_endpoint_auth_methods_supported") == ["none"]
      and m.get("scopes_supported") == ["attach"], r.text)

# 2. request validation
r = requests.get(BASE + "device_authorization.php")
check("GET is refused with 405", r.status_code == 405 and err(r) == "invalid_request", r.status_code)
r = start(client_id="evil")
check("unknown client_id: 401 invalid_client", r.status_code == 401 and err(r) == "invalid_client")
r = start(scope="attach admin")
check("unknown scope: invalid_scope", r.status_code == 400 and err(r) == "invalid_scope")
r = requests.post(BASE + "oauth_token.php", data={"grant_type": "password"})
check("other grant types: unsupported_grant_type", err(r) == "unsupported_grant_type")

# 3. happy path
r = start()
d = r.json() if r.status_code == 200 else {}
check("device authorization: 200 + JSON fields",
      r.status_code == 200 and set(d) >= {"device_code", "user_code", "verification_uri",
                                          "verification_uri_complete", "expires_in", "interval"}, r.text)
check("no-store on responses", r.headers.get("Cache-Control") == "no-store")
check("user_code looks like XXXX-XXXX", re.fullmatch(r"[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}",
                                                     d.get("user_code", "")), d.get("user_code"))
check("verification_uri is device.php", d.get("verification_uri") == BASE + "device.php")
check("device_code stored only as hash",
      sql("select count(*) from oauth_device where device_code_hash='%s'"
          % hashlib.sha256(d["device_code"].encode()).hexdigest()) == [["1"]]
      and sql("select count(*) from oauth_device where device_code_hash='%s'" % d["device_code"]) == [["0"]])

time.sleep(1.1)
r = poll(d["device_code"])
check("before approval: authorization_pending", err(r) == "authorization_pending", r.text)
r = poll(d["device_code"])
check("polling too fast: slow_down", err(r) == "slow_down", r.text)
check("slow_down raises the interval by 5 s",
      sql("select poll_interval from oauth_device where user_code='%s'" % d["user_code"].replace("-", ""))
      == [["6"]])

# not logged in: login first, then back to device.php with the code
s = requests.Session()
r = s.get(d["verification_uri_complete"], allow_redirects=False)
loc = r.headers.get("Location", "")
check("not logged in: redirect to login, keeping the code",
      "login_form.php" in loc and d["user_code"] in requests.utils.unquote(loc), loc)
next_url = requests.utils.unquote(loc.split("next_url=", 1)[1])
r = s.post(BASE + "login_action.php", data={
    "email_addr": alice["email"], "passwd": alice["passwd"], "next_url": next_url})
check("after login the user lands on the confirmation", "device_action.php" in r.text
      and "Alice" in r.text and d["user_code"] in r.text, r.url)

# typed code: lower case, spaces
typed = d["user_code"].lower().replace("-", " ")
r = browser(alice).get(BASE + "device.php", params={"user_code": typed})
check("code typed in lower case with spaces is accepted", "device_action.php" in r.text)
check("confirmation shows client name and IP", "BOINC client" in r.text and "127.0.0.1" in r.text)

r = browser(alice).get(BASE + "device.php", params={"user_code": "BBBB-BBBB"})
check("wrong code: error, back to the form", page_error(r) and "device_action.php" not in r.text)
r = browser(alice).get(BASE + "device.php", params={"user_code": '"><i>pwn</i>'})
check("garbage code is not echoed", "<i>pwn</i>" not in r.text and page_error(r))
r = browser(alice).get(BASE + "device.php?user_code[]=x")
check("array parameter: error, no PHP warning", page_error(r) and "device_action.php" not in r.text)

# CSRF: no form tokens
r = browser(alice).post(BASE + "device_action.php", data={"user_code": d["user_code"], "action": "approve"})
check("approve without form tokens is refused",
      sql("select status from oauth_device where user_code='%s'" % d["user_code"].replace("-", "")) == [["P"]])

r, _ = approve(browser(alice), d["user_code"])
check("approve: confirmation page", "Approved" in r.text, page_error(r) or r.text[:300])
check("approve: stored with the user",
      sql("select status, userid from oauth_device where user_code='%s'" % d["user_code"].replace("-", ""))
      == [["A", alice["id"]]])

r, _ = approve(browser(bob), d["user_code"])
check("second approval (other user) fails", "Approved" not in r.text)
check("...and does not change the owner",
      sql("select userid from oauth_device where user_code='%s'" % d["user_code"].replace("-", "")) == [[alice["id"]]])

r = poll(d["device_code"], client_id="other-client")
check("token with another client_id: invalid_grant", err(r) == "invalid_grant")
r = poll(d["device_code"])
tok = r.json() if r.status_code == 200 else {}
check("token: 200", r.status_code == 200, r.text)
check("token is the weak authenticator", tok.get("access_token") == weak_auth(alice), tok)
check("token is not the full authenticator", tok.get("access_token") != alice["auth"])
check("token response has master_url, user_name, token_type",
      tok.get("master_url") == BASE and tok.get("user_name") == "Alice"
      and tok.get("token_type") == "boinc_weak_auth")
check("device code is single use", err(poll(d["device_code"])) == "invalid_grant")
check("row deleted after use", sql("select count(*) from oauth_device") == [["0"]])

# 4. deny
d = start().json()
r, _ = approve(browser(alice), d["user_code"], action="deny")
check("deny: page says denied", "Denied" in r.text)
check("deny: access_denied", err(poll(d["device_code"])) == "access_denied")
check("deny: row deleted", sql("select count(*) from oauth_device") == [["0"]])

# 5. expiry
d = start().json()
uc = d["user_code"].replace("-", "")
sql("update oauth_device set expire_time=unix_timestamp()-1 where user_code='%s'" % uc)
r = browser(alice).get(BASE + "device.php", params={"user_code": d["user_code"]})
check("expired code can't be approved", "device_action.php" not in r.text and page_error(r))
check("expired: expired_token", err(poll(d["device_code"])) == "expired_token")

# 6. approved, but the user is disabled before the client collects it
d = start().json()
approve(browser(bob), d["user_code"])
sql("update user set authenticator=concat('x', authenticator) where id=%s" % bob["id"])
check("disabled user: access_denied", err(poll(d["device_code"])) == "access_denied")
sql("update user set authenticator=substring(authenticator, 2) where id=%s" % bob["id"])

# 7. flooding: max pending per IP
sql("delete from oauth_device")
codes = [start().status_code for _ in range(6)]
check("max pending per IP (5), then 429", codes == [200] * 5 + [429], codes)
r = start()
check("429 says invalid_request (not slow_down) with Retry-After",
      err(r) == "invalid_request" and r.headers.get("Retry-After") == "60", r.text)
sql("delete from oauth_device")

# 8. the demo client script, against this server
p = subprocess.Popen([sys.executable, os.environ["TESTDIR"] + "/attach.py", BASE],
                     stdout=subprocess.PIPE, text=True)
lines = []
for line in p.stdout:
    lines.append(line)
    if re.search(r"^\s+[A-Z]{4}-[A-Z]{4}$", line):
        break
code = lines[-1].strip()
approve(browser(alice), code)
out = p.stdout.read()
p.wait(timeout=30)
check("attach.py: gets the weak key after approval",
      p.returncode == 0 and weak_auth(alice) in out and "Approved by Alice" in out, "".join(lines) + out)

# 9. delete_user removes the user's requests
d = start().json()
approve(browser(bob), d["user_code"])
out = subprocess.run(["php", "-r", 'chdir("html/user"); require_once("../inc/boinc_db.inc"); '
                      'require_once("../inc/util.inc"); require_once("../inc/user_util.inc"); '
                      'delete_user(BoincUser::lookup_id(%s));' % bob["id"]],
                     cwd=PROJECT, capture_output=True, text=True)
check("delete_user removes device requests",
      sql("select count(*) from oauth_device where userid=%s" % bob["id"]) == [["0"]], out.stdout + out.stderr)

# 11. the real BOINC client: boinccmd --project_attach_device
CLIENTDIR = os.environ.get("CLIENTDIR", "")
CLIENTDATA = os.environ["CLIENTDATA"]
client = None
have_client = all(os.access(os.path.join(CLIENTDIR, x), os.X_OK) for x in ("boinc", "boinccmd"))
RPC_PORT = "31477"


def boinccmd_attach(url, approver=None, action="approve"):
    """run boinccmd --project_attach_device; approve or deny the code it shows.
    Returns (exit code, output)."""
    p = subprocess.Popen([CLIENTDIR + "/boinccmd", "--host", "localhost:" + RPC_PORT,
                          "--passwd", "testpw", "--project_attach_device", url],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = []
    if approver:
        for line in p.stdout:
            lines.append(line)
            m = re.search(r"^\s+([A-Z]{4}-[A-Z]{4})$", line)
            if m:
                approve(browser(approver), m.group(1), action=action)
                break
    try:
        out, _ = p.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
    return p.returncode, "".join(lines) + out


if not have_client:
    print("SKIP  BOINC client tests: no client/boinc + client/boinccmd in %s" % CLIENTDIR)
else:
    os.makedirs(CLIENTDATA)
    open(CLIENTDATA + "/gui_rpc_auth.cfg", "w").write("testpw")
    client = subprocess.Popen(
        [CLIENTDIR + "/boinc", "--dir", CLIENTDATA, "--gui_rpc_port", RPC_PORT,
         "--allow_multiple_clients", "--no_gpus", "--skip_cpu_benchmarks", "--redirectio"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    open(os.environ["CLIENTPID"], "w").write(str(client.pid))
    for _ in range(100):
        r = subprocess.run([CLIENTDIR + "/boinccmd", "--host", "localhost:" + RPC_PORT,
                            "--passwd", "testpw", "--client_version"], capture_output=True, text=True)
        if r.returncode == 0:
            break
        time.sleep(0.2)
    check("client: started", r.returncode == 0, r.stdout + r.stderr)

    rc, out = boinccmd_attach(BASE, alice, "deny")
    check("client: denied code -> not attached", rc != 0 and "Not attached: access_denied" in out, out)

    rc, out = boinccmd_attach(BASE, alice)
    check("client: boinccmd shows the code and the URL",
          "device.php" in out and re.search(r"[A-Z]{4}-[A-Z]{4}", out), out)
    check("client: attached after approval",
          rc == 0 and "Attached to %s as Alice" % BASE in out, out)
    acct = CLIENTDATA + "/account_127.0.0.1_8080.xml"
    content = open(acct).read() if os.path.exists(acct) else ""
    check("client: account file has the weak key, not the account key",
          "<authenticator>%s</authenticator>" % weak_auth(alice) in content and alice["auth"] not in content,
          content)
    st = open(CLIENTDATA + "/client_state.xml").read() if os.path.exists(CLIENTDATA + "/client_state.xml") else ""
    req_left = [f for f in os.listdir(CLIENTDATA) if f.startswith("device_attach")]
    check("client: no request/reply files left (device code is secret)", not req_left, req_left)
    msgs = subprocess.run([CLIENTDIR + "/boinccmd", "--host", "localhost:" + RPC_PORT, "--passwd", "testpw",
                           "--get_messages"], capture_output=True, text=True).stdout
    check("client: device code never in the event log",
          "device_code" not in msgs and "enter the code" in msgs, msgs[-2000:])

    rc, out = boinccmd_attach(BASE, alice)
    check("client: second attach to the same project is refused",
          rc != 0 and "already attached" in out, out)

    rc, out = boinccmd_attach("http://127.0.0.1:1/")
    check("client: unreachable project -> error", rc != 0 and "Not attached" in out, out)

# 10. feature off
start_web({"TEST_DEVICE_OFF": "1"})
check("off: not advertised", "<device_auth/>" not in requests.get(BASE + "get_project_config.php").text)
r = start()
check("off: device_authorization.php 404", r.status_code == 404)
check("off: metadata 404", requests.get(BASE + "oauth_metadata.php").status_code == 404)
r = browser(alice).get(BASE + "device.php")
check("off: device.php says not enabled", "not enabled" in r.text)
if have_client:
    subprocess.run([CLIENTDIR + "/boinccmd", "--host", "localhost:" + RPC_PORT, "--passwd", "testpw",
                    "--project", BASE, "detach"], capture_output=True)
    time.sleep(1)
    rc, out = boinccmd_attach(BASE)
    check("client: project without <device_auth/> -> clear error",
          rc != 0 and "doesn't support attaching with a code" in out, out)
    client.terminate()
    client.wait()

web.terminate()
log = open(PROJECT + "/web.log").read()
php_errors = [l for l in log.splitlines() if re.search(r"PHP (Fatal|Warning|Parse|Deprecated|Notice)", l)]
check("no PHP errors/warnings in web server log", not php_errors, "\n".join(php_errors[:10]))
print("\n%d FAILED" % failures if failures else "\nALL PASSED")
sys.exit(1 if failures else 0)
