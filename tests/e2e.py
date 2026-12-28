#!/usr/bin/env python3
"""Runs the commands against a CertVault test server and checks the result with openssl.

    tests/e2e.py <http://127.0.0.1:port> <admin> <password>

Never use it with a server that is in use: it issues, revokes and deletes certificates.
"""
import json, os, re, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request

URL, USER, PASSWORD = sys.argv[1:4]
BIN = os.path.join(os.path.dirname(__file__), "../target/release/cvcli")
HOME = tempfile.mkdtemp(prefix="cvcli-e2e-")
AGENT = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
failed = 0


def check(name, ok, info=""):
    global failed
    failed += not ok
    print("ok  " if ok else "FAIL", name, "" if ok else info)


def api(method, path, body=None, token=None, base=URL):
    head = {"Content-Type": "application/json", "User-Agent": AGENT}
    if token:
        head["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, json.dumps(body).encode() if body is not None else None, head, method=method)
    try:
        return json.load(urllib.request.urlopen(req))
    except urllib.error.HTTPError as e:
        return json.load(e)


def env(**more):
    clean = {k: v for k, v in os.environ.items() if not k.startswith("CVCLI_")}
    return {**clean, "CVCLI_CONFIG_DIR": HOME, "CVCLI_NO_KEYRING": "1", "CVCLI_LANG": "en", "SSH_TTY": "x", **more}


def cv(*args, stdin="", **more):
    r = subprocess.run([BIN, *args], input=stdin, capture_output=True, text=True, env=env(**more))
    return r.returncode, r.stdout, r.stderr


def js(*args, **kw):
    code, out, err = cv("--json", *args, **kw)
    return json.loads(out) if code == 0 else {"exit": code, "err": err}


def openssl(*args):
    return subprocess.run(["openssl", *args], capture_output=True, text=True).stdout.strip()


def fits(d):
    """The key belongs to the certificate, and only its owner can read it"""
    key = openssl("pkey", "-in", f"{d}/privkey.pem", "-pubout")
    cert = openssl("x509", "-in", f"{d}/fullchain.pem", "-noout", "-pubkey")
    return key != "" and key == cert and os.stat(f"{d}/privkey.pem").st_mode & 0o777 == 0o600


session = api("POST", "/api/v1/auth/login", {"username": USER, "password": PASSWORD})["data"]["accessToken"]


def token(permissions, **more):
    body = {"name": "e2e", "scopes": ["read", "write", "admin"], "permissions": permissions, "expiresInDays": 30, **more}
    return api("POST", "/api/v1/user/token", body, session)["data"]["token"]


def answer(uuid, approve):
    return api("POST", f"/api/v1/user/cli-request/{uuid}/decision", {"approve": approve, "password": PASSWORD}, session)


# Sign-in
check("not signed in", cv("cert", "list")[0] == 3)
p = subprocess.Popen([BIN, "--json", "login", URL, "--device", "--name", "demo"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env())
seen = ""
while not (m := re.search(r"\b([A-Z0-9]{4}-[A-Z0-9]{4})\b", seen)):
    seen += p.stderr.readline()
asked = api("GET", f"/api/v1/user/oauth/device/{m[1]}", None, session)["data"]
api("POST", f"/api/v1/user/oauth/device/{m[1]}", {"approve": True, "scopes": asked["scopes"]}, session)
out, err = p.communicate(timeout=60)
check("device sign-in", p.returncode == 0 and json.loads(out)["username"] == USER, err)
check("credentials are private", os.stat(f"{HOME}/credentials.toml").st_mode & 0o777 == 0o600)
check("status", js("status").get("username") == USER)

# Expired access token: ten processes at once must refresh it only once
text = open(f"{HOME}/credentials.toml").read()
open(f"{HOME}/credentials.toml", "w").write(re.sub(r"expires = \d+", "expires = 1", text))
codes = []
threads = [threading.Thread(target=lambda: codes.append(cv("status")[0])) for _ in range(10)]
[t.start() for t in threads]; [t.join() for t in threads]
check("parallel refresh", codes == [0] * 10, codes)

# Issue
cas = [c for c in js("ca", "list") if c["available"] and c["parentCa"]]
ca = next(c for c in cas if c["comment"].startswith(sys.argv[4]) ) if len(sys.argv) > 4 else cas[0]
d = f"{HOME}/issued"
r = js("cert", "issue", "--cn", "e2e.example.com", "--san", "www.e2e.example.com,10.1.2.3", "--ca", ca["uuid"], "--days", "60", "--out", d)
uuid = r.get("uuid", "")
check("issue", uuid != "" and fits(d), r)
check("names", all(n in openssl("x509", "-in", f"{d}/cert.pem", "-noout", "-ext", "subjectAltName") for n in ["DNS:e2e.example.com", "DNS:www.e2e.example.com", "10.1.2.3"]))
cv("ca", "export", ca["uuid"], "--chain", "--out", f"{HOME}/ca.pem")
check("chain verifies", openssl("verify", "-CAfile", f"{HOME}/ca.pem", "-untrusted", f"{d}/chain.pem", f"{d}/cert.pem").endswith("OK"))
check("find by name and start of the UUID", js("cert", "show", "E2E.example.com").get("uuid") == js("cert", "show", uuid[:8]).get("uuid") == uuid)
check("not found", cv("cert", "show", "nothing-like-this")[0] == 5)

# Export, approved in the web UI
def export(*args, approve=True, **more):
    p = subprocess.Popen([BIN, "--json", "cert", "export", uuid, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env(**more))
    seen = ""
    while not ((m := re.search(r"request=([\w-]+)", seen)) and (c := re.search(r"Code\s+(\S+)", seen))):
        seen += p.stderr.readline()
    same = api("GET", f"/api/v1/user/cli-request/{m[1]}", None, session)["data"]["code"] == c[1]
    answer(m[1], approve)
    out, err = p.communicate(timeout=30)
    return p.returncode, out, err, same

code, out, err, same = export("--out", f"{HOME}/approved")
check("same code in the web UI", same)
check("approved export", code == 0 and fits(f"{HOME}/approved") and "PRIVATE KEY" not in out + err, err)
code, *_ = export("--out", f"{HOME}/rejected", approve=False)
check("rejected export", code == 8 and not os.path.exists(f"{HOME}/rejected/privkey.pem"), code)
r = js("cert", "export", uuid, "--no-wait", "--out", f"{HOME}/later")
answer(r["request"], True)
w = js("request", "wait", r["request"])
check("no-wait, then wait", isinstance(w, list) and fits(f"{HOME}/later"), w)
check("request files are removed", os.listdir(f"{HOME}/requests") == [])
r = js("cert", "export", uuid, "--no-wait")
check("cancel", js("request", "cancel", r["request"]).get("status") == "CANCELLED")
check("password from stdin", cv("cert", "export", uuid, "--password-stdin", "--out", f"{HOME}/pw", stdin=PASSWORD + "\n")[0] == 0 and fits(f"{HOME}/pw"))
check("wrong password", cv("cert", "export", uuid, "--password-stdin", "--out", f"{HOME}/pw2", stdin="no\n")[0] == 4)

# CI
ci = token(["ssl:read", "ca:read", "ssl:issue", "ssl:renew", "ssl:privkey:unattended"], password=PASSWORD)
kw = {"CVCLI_TOKEN": ci, "CVCLI_SERVER": URL, "CVCLI_CONFIG_DIR": tempfile.mkdtemp()}
e = lambda *a: js("cert", "ensure", "--cn", "ci.example.com", "--ca", ca["uuid"], "--days", "60", *a, **kw)
r1 = e("--out", f"{HOME}/ci")
r2 = e("--out", f"{HOME}/ci")
r3 = e("--out", f"{HOME}/ci-new")
r4 = e("--out", f"{HOME}/ci", "--renew-before", "61")
check("ensure issues", r1.get("action") == "issued" and fits(f"{HOME}/ci"), r1)
check("ensure keeps", r2.get("action") == "unchanged" and r2["uuid"] == r1["uuid"], r2)
check("ensure exports to a new machine", r3.get("action") == "unchanged" and fits(f"{HOME}/ci-new"), r3)
check("ensure renews", r4.get("action") == "renewed" and r4["uuid"] == r1["uuid"] and fits(f"{HOME}/ci"), r4)
check("the token is not saved", not os.path.exists(kw["CVCLI_CONFIG_DIR"] + "/credentials.toml"))
check("denied", cv("cert", "delete", uuid, "--yes", **kw)[0] == 4)

# Changes
check("renew", js("cert", "renew", uuid, "--days", "90").get("uuid") == uuid)
check("comment", cv("cert", "comment", uuid, "renamed")[0] == 0 and js("cert", "show", "renamed").get("uuid") == uuid)
check("revoking needs --yes", cv("cert", "revoke", uuid)[0] == 2)
check("revoke", cv("cert", "revoke", uuid, "--reason", "superseded", "--yes")[0] == 0 and js("cert", "show", uuid).get("status") == "revoked")
check("delete", cv("cert", "delete", uuid, "--yes")[0] == 0 and cv("cert", "show", uuid)[0] == 5)
js("cert", "delete", r1.get("uuid", ""), "--yes")
check("activity", any(a["action"] == "SSL_DELETE" for a in js("audit")))
for args in (["cert", "list"], ["ca", "list"], ["ca", "show", ca["uuid"]], ["audit"], ["server", "list"], ["status"]):
    for lang in ("en", "zh"):
        code, out, err = cv(*args, CVCLI_LANG=lang)
        if code or not out:
            check(" ".join(args), False, err)

check("sign out", cv("logout")[0] == 0 and cv("status")[0] == 3)
print("failed:", failed)
sys.exit(failed > 0)
