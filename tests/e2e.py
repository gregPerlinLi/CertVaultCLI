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

# Formats
pw = f"{HOME}/pfx-password"; open(pw, "w").write("Päss wörd1\n")
CIPW = {**kw}
def exp(fmt, *more):
    d = f"{HOME}/f-{fmt}{len(more)}"
    code, out, err = cv("cert", "export", r1["uuid"], "--format", fmt, "--out", d, *more, **CIPW)
    if code:
        print(err)
    return d
cert_key = openssl("x509", "-in", f"{HOME}/ci/cert.pem", "-noout", "-pubkey")
P = ["-passin", "file:" + pw]
for legacy in ([], ["--legacy"]):
    d = exp("pfx", "--password-file", pw, *legacy)
    lib = ["-legacy"] if legacy else []
    key = subprocess.run(["openssl", "pkcs12", *lib, "-in", f"{d}/certificate.pfx", *P, "-nodes", "-nocerts"], capture_output=True, text=True).stdout
    pub = subprocess.run(["openssl", "pkey", "-pubout"], input=key, capture_output=True, text=True).stdout.strip()
    check("pfx " + " ".join(legacy), pub == cert_key)
d = exp("tomcat", "--password-file", pw)
r = subprocess.run(["keytool", "-list", "-keystore", f"{d}/keystore.p12", "-storepass:file", pw], capture_output=True, text=True)
check("java reads the keystore", "PrivateKeyEntry" in r.stdout, r.stdout + r.stderr)
d = exp("pem", "--password-file", pw)
check("encrypted pem", "ENCRYPTED" in open(f"{d}/privkey.pem").read() and openssl("pkey", "-in", f"{d}/privkey.pem", *P, "-pubout") == cert_key)
d = exp("der")
check("der", openssl("pkey", "-inform", "DER", "-in", f"{d}/privkey.der", "-pubout") == cert_key and openssl("x509", "-inform", "DER", "-in", f"{d}/cert.der", "-noout", "-pubkey") == cert_key)
d = exp("p7b")
check("p7b has the chain", openssl("pkcs7", "-in", f"{d}/certificates.p7b", "-print_certs", "-noout").count("subject=") >= 3)
d = exp("haproxy")
check("haproxy", openssl("pkey", "-in", f"{d}/haproxy.pem", "-pubout") == cert_key and oct(os.stat(f"{d}/haproxy.pem").st_mode)[-3:] == "600")
import plistlib, base64
d = exp("apple", "--password-file", pw)
prof = plistlib.load(open(f"{d}/certificate.mobileconfig", "rb"))
types = [p["PayloadType"].split(".")[-1] for p in prof["PayloadContent"]]
open(f"{HOME}/apple.p12", "wb").write(prof["PayloadContent"][-1]["PayloadContent"])
check("apple profile", types[0] == "root" and types[-1] == "pkcs12" and "PRIVATE KEY" in subprocess.run(["openssl", "pkcs12", "-legacy", "-in", f"{HOME}/apple.p12", *P, "-nodes", "-nocerts"], capture_output=True, text=True).stdout, types)
check("password is required", cv("cert", "export", r1["uuid"], "--format", "pfx", "--out", HOME, **CIPW)[0] == 2)

# Tools
t = f"{HOME}/tool"; os.makedirs(t)
ok = lambda *a, **k: cv("tool", *a, **k)[0] == 0
for alg, args in {"rsa": ["RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "ec": ["EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "ed": ["ED25519"]}.items():
    openssl("genpkey", "-algorithm", *args, "-out", f"{t}/{alg}.key")
    openssl("req", "-x509", "-new", "-key", f"{t}/{alg}.key", "-utf8", "-subj", f"/CN={alg} tëst", "-days", "9", "-out", f"{t}/{alg}.pem")
    check(alg + " match", ok("match", f"{t}/{alg}.pem", f"{t}/{alg}.key") and not ok("match", f"{t}/{alg}.pem", f"{HOME}/ci/privkey.pem"))
    check(alg + " convert and read back", ok("convert", f"{t}/{alg}.pem", f"{t}/{alg}.key", "--to", "pfx", "--password-file", pw, "--out", f"{t}/{alg}")
          and js("tool", "inspect", f"{t}/{alg}/certificate.pfx", CVCLI_FILE_PASSWORD="Päss wörd1").get("privateKey", {}).get("matches") is True)
openssl("rsa", "-in", f"{t}/rsa.key", "-traditional", "-out", f"{t}/rsa1.key")
openssl("ec", "-in", f"{t}/ec.key", "-out", f"{t}/ec1.key")
check("old key formats", ok("match", f"{t}/rsa.pem", f"{t}/rsa1.key") and ok("match", f"{t}/ec.pem", f"{t}/ec1.key"))
openssl("pkcs8", "-topk8", "-in", f"{t}/ec.key", "-passout", "pass:x", "-out", f"{t}/enc.key")
check("encrypted key", ok("match", f"{t}/ec.pem", f"{t}/enc.key", CVCLI_FILE_PASSWORD="x") and not ok("match", f"{t}/ec.pem", f"{t}/enc.key", CVCLI_FILE_PASSWORD="y"))
check("chain", js("tool", "chain", f"{HOME}/ca.pem", f"{HOME}/ci/cert.pem").get("status") == "complete"
      and js("tool", "chain", f"{HOME}/ci/cert.pem").get("status") == "incomplete")
check("p7b is read", len(js("tool", "inspect", f"{HOME}/f-p7b0/certificates.p7b").get("certificates", [])) >= 3)

# Managed certificates
state = f"{HOME}/reloads"
good = f"echo x >> {state}"
bad = f"echo x >> {state}; grep -q x {HOME}/broken 2>/dev/null && echo oops >&2 && exit 1; true"
tf = f"{HOME}/token"; open(tf, "w").write(ci + "\n")
R = dict(CVCLI_CONFIG_DIR=tempfile.mkdtemp(), CVCLI_SERVER=URL)
www = f"{HOME}/www"
a = js("renew", "add", r1["uuid"], "--out", www, "--reload", bad, "--token-file", tf, "--name", "web", "--mode", "640", "--days", "60", **R)
check("managed", a.get("name") == "web" and openssl("pkey", "-in", f"{www}/privkey.pem", "-pubout") == cert_key and oct(os.stat(f"{www}/privkey.pem").st_mode)[-3:] == "640", a)
st = lambda *x: js("renew", *x, **R)
s1 = st(); check("deployed state is known", s1[0]["status"] == "unchanged", s1)
check("nothing to do", st()[0]["status"] == "unchanged")
serial = lambda: openssl("x509", "-in", f"{www}/cert.pem", "-noout", "-serial")
before = serial()
check("forced renewal", st("--only", "web", "--force")[0]["status"] == "renewed" and serial() != before)
open(f"{HOME}/broken", "w").write("x"); before = serial()
code, out, err = cv("--json", "renew", "--only", "web", "--force", **R)
check("failed reload puts the old files back", code == 1 and "oops" in out and serial() == before and not [f for f in os.listdir(www) if f.endswith(".old")], out + err)
os.remove(f"{HOME}/broken")
check("the next run catches up", st()[0]["status"] == "deployed" and serial() != before)
cv("renew", "remove", "web", **R)
check("no key is left behind", not [f for f in os.listdir(R["CVCLI_CONFIG_DIR"] + "/certs.d") if f.startswith("web.")] and os.path.exists(f"{www}/privkey.pem"))
rot = js("renew", "add", r1["uuid"], "--out", f"{www}2", "--rotate-key", "--token-file", tf, "--name", "rot", "--format", "haproxy", "--days", "60", **R)
r = st("--only", "rot", "--force")
check("new key", r[0]["status"] == "renewed" and openssl("pkey", "-in", f"{www}2/haproxy.pem", "-pubout") not in ("", cert_key), r)
new = json.loads(cv("--json", "renew", "list", **R)[1])[0]
check("the file follows the new certificate", new["cert"] != r1["uuid"])
js("cert", "delete", new["cert"], "--yes")
check("removed certificate is reported", cv("renew", **R)[0] == 1)

# Changes
check("renew", js("cert", "renew", uuid, "--days", "90").get("uuid") == uuid)
check("comment", cv("cert", "comment", uuid, "renamed")[0] == 0 and js("cert", "show", "renamed").get("uuid") == uuid)
check("revoking needs --yes", cv("cert", "revoke", uuid)[0] == 2)
check("revoke", cv("cert", "revoke", uuid, "--reason", "superseded", "--yes")[0] == 0 and js("cert", "show", uuid).get("status") == "revoked")
check("delete", cv("cert", "delete", uuid, "--yes")[0] == 0 and cv("cert", "show", uuid)[0] == 5)
js("cert", "delete", r1.get("uuid", ""), "--yes")

# CAs
root = js("ca", "create", "--cn", "E2E Root", "--country", "cn", "--province", "GD", "--city", "GZ", "--organization", "E2E", "--unit", "QA", "--days", "3650")
sub = js("ca", "create", "--cn", "E2E Issuing", "--parent", root.get("uuid", "-"))
check("create CAs", "uuid" in root and "uuid" in sub, (root, sub))
check("subject is needed", cv("ca", "create", "--cn", "x")[0] == 2)
check("subject follows the parent", js("ca", "show", sub["uuid"]).get("parentCa") == root["uuid"])
check("disable, enable", js("ca", "disable", sub["uuid"]).get("available") is False and js("ca", "disable", sub["uuid"]).get("available") is False
      and js("ca", "show", sub["uuid"])["available"] is False and js("ca", "enable", sub["uuid"]) and js("ca", "show", sub["uuid"])["available"] is True)
check("renew and comment", js("ca", "renew", sub["uuid"], "--days", "900").get("uuid") == sub["uuid"] and cv("ca", "comment", sub["uuid"], "E2E Renamed")[0] == 0)
other = js("ca", "users", sub["uuid"], "--others")[0]["username"]
names = lambda: [u["username"] for u in js("ca", "users", sub["uuid"])]
check("bind", cv("ca", "bind", sub["uuid"], other)[0] == 0 and other in names())
check("unbind", cv("ca", "unbind", sub["uuid"], other)[0] == 0 and other not in names())
openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", f"{t}/ca.key")
openssl("req", "-x509", "-new", "-key", f"{t}/ca.key", "-subj", "/C=CN/ST=GD/L=GZ/O=E2E/OU=QA/CN=Imported", "-days", "900", "-out", f"{t}/ca.pem")
imp = js("ca", "import", f"{t}/ca.pem", f"{t}/ca.key")
check("import", js("ca", "show", "Imported").get("uuid") == imp.get("uuid"), imp)
check("import refuses the wrong key", cv("ca", "import", f"{t}/ca.pem", f"{t}/rsa.key")[0] == 1)
check("name is needed", cv("ca", "revoke", sub["uuid"])[0] == 2 and cv("ca", "revoke", sub["uuid"], "--yes", "--confirm-name", "Wrong")[0] == 2)
check("roots cannot be revoked", cv("ca", "revoke", root["uuid"], "--yes", "--confirm-name", "E2E Root")[0] == 1)
check("revoke CA", cv("ca", "revoke", sub["uuid"], "--reason", "superseded", "--yes", "--confirm-name", "E2E Renamed")[0] == 0 and cv("ca", "enable", sub["uuid"])[0] == 1)
for c, n in ((sub, "E2E Renamed"), (root, "E2E Root"), (imp, "Imported")):
    check("delete " + n, cv("ca", "delete", c["uuid"], "--yes", "--confirm-name", n)[0] == 0)
check("activity", any(a["action"] == "SSL_DELETE" for a in js("audit")))
for args in (["cert", "list"], ["ca", "list"], ["ca", "show", ca["uuid"]], ["audit"], ["server", "list"], ["status"]):
    for lang in ("en", "zh"):
        code, out, err = cv(*args, CVCLI_LANG=lang)
        if code or not out:
            check(" ".join(args), False, err)

check("sign out", cv("logout")[0] == 0 and cv("status")[0] == 3)
print("failed:", failed)
sys.exit(failed > 0)
