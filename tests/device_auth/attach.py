#!/usr/bin/env python3
"""Attach a BOINC client to a project with the OAuth device grant (RFC 8628).

Proof of concept of what the client itself would do (see
html/inc/device_auth.inc).  Python standard library only.

    attach.py PROJECT_URL                 # print the key
    attach.py PROJECT_URL --boinccmd      # and run boinccmd --project_attach

It shows a code and a link; approve it in any browser where you are
logged in to the project.  The result is the account's weak key, which
can get and report work but not log in or change the account.
"""
import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

GRANT = "urn:ietf:params:oauth:grant-type:device_code"


def post(url, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(url, data=data, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        body = e.read()
        try:
            return e.code, json.loads(body)
        except ValueError:
            return e.code, {"error": "http_%d" % e.code}


def rpc_base(project_url):
    """web_rpc_url_base from get_project_config.php, and whether
    the project supports the device grant."""
    url = project_url.rstrip("/") + "/get_project_config.php"
    with urllib.request.urlopen(url, timeout=30) as r:
        cfg = ET.fromstring(r.read())
    base = cfg.findtext("web_rpc_url_base") or project_url
    return base.rstrip("/") + "/", cfg.find("device_auth") is not None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("url", help="project URL")
    ap.add_argument("--client-id", default="boinc-client")
    ap.add_argument("--boinccmd", action="store_true",
                    help="run 'boinccmd --project_attach URL KEY' when done")
    args = ap.parse_args()

    base, supported = rpc_base(args.url)
    if not supported:
        sys.exit("This project does not support attaching with a code (no <device_auth/>).")

    code, dev = post(base + "device_authorization.php",
                     {"client_id": args.client_id, "scope": "attach"})
    if code != 200:
        sys.exit("device authorization failed: %s" % dev)

    print("To attach this computer, open\n\n    %s\n\nand enter the code\n\n    %s\n"
          % (dev["verification_uri"], dev["user_code"]))
    print("(or open %s)\n" % dev["verification_uri_complete"], flush=True)

    interval = dev.get("interval", 5)
    deadline = time.time() + dev.get("expires_in", 600)
    while time.time() < deadline:
        time.sleep(interval)
        code, tok = post(base + "oauth_token.php", {
            "grant_type": GRANT,
            "device_code": dev["device_code"],
            "client_id": args.client_id,
        })
        err = tok.get("error")
        if err == "authorization_pending":
            continue
        if err == "slow_down":
            interval += 5
            continue
        if err:
            sys.exit("not attached: %s" % err)
        break
    else:
        sys.exit("not attached: the code expired")

    url = tok.get("master_url") or args.url
    key = tok["access_token"]
    print("Approved by %s" % tok.get("user_name", "?"))
    if args.boinccmd:
        subprocess.run(["boinccmd", "--project_attach", url, key], check=True)
        print("Attached to %s" % url)
    else:
        print("master_url: %s\nweak key:   %s" % (url, key))


if __name__ == "__main__":
    main()
