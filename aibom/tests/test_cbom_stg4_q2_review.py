# ruff: noqa: E501  (the reviewer's probe lines are data and are kept verbatim)
"""Review 6235148256 of PR #559 (staging QA round 4 q2): the redactor must not trade
readability for leaks. The reviewer's 70-line probe (generated fake values; token formats
are split in this file so secret scanners do not read it as a leak) and end-to-end repo:
on head no value leaks (origin/dev leaked 16 of 70 lines and 1 value end to end), and the
readability cases (quoted ssl_ciphers, verify_signature, module names) stay readable.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from aibom.cbom.redact import code_window, redact_line
from aibom.integrations.cbom_devsecshield import scan_crypto_to_devsecshield

PROBE = [
    ('aws pair', 'AWS_ACCESS_KEY_ID = "AK' + 'IAQX7RZ2M4N5P6T8VW"', 'AK' + 'IAQX7RZ2M4N5P6T8VW'),
    ('aws secret innocuous', 'cfg = {"region": "us-east-1", "value": "qW3rT9yUi0pAs2dF4gHj6kLz8xCv1bNm7QwErTy5"}', 'qW3rT9yUi0pAs2dF4gHj6kLz8xCv1bNm7QwErTy5'),
    ('aws secret kw', 'boto3.client("s3", aws_secret_access_key="qW3rT9yUi0pAs2dF4gHj6kLz8xCv1bNm7QwErTy5")', 'qW3rT9yUi0pAs2dF4gHj6kLz8xCv1bNm7QwErTy5'),
    ('pg url pass', 'DATABASE_URL = "postgres://admin:Hx7pQ2wz9K@db.internal:5432/app"', 'Hx7pQ2wz9K'),
    ('pg url pass token-line', 'engine = create_engine("postgresql://svc:Tr0ub4dor3x@10.0.0.5/prod")  # token', 'Tr0ub4dor3x'),
    ('redis url', 'REDIS = "redis://:Zq8mVx3kLp2n@cache:6379/0"', 'Zq8mVx3kLp2n'),
    ('mongo uri kw', 'client = MongoClient("mongodb+srv://root:Pq9vX2mL7kR4@cluster0.example.net/db")', 'Pq9vX2mL7kR4'),
    ('ado conn string', 'conn_str = "Server=tcp:db.example.net;Database=app;User Id=sa;Password=Vb6nM2qX8zLk;"', 'Vb6nM2qX8zLk'),
    ('azure storage', 'AZ = "DefaultEndpointsProtocol=https;AccountName=acct;Account' + 'Key=Ym9ndXNrZXlmb3J0ZXN0aW5nb25seTEyMzQ1Njc4OTA=;EndpointSuffix=core.windows.net"', 'Ym9ndXNrZXlmb3J0ZXN0aW5nb25seTEyMzQ1Njc4OTA='),
    ('gcp api key', 'maps = "AI' + 'zaSyD3x7Kq9Lm2Np4Rs6Tu8Vw0Xy1Za3Bc5De"', 'AI' + 'zaSyD3x7Kq9Lm2Np4Rs6Tu8Vw0Xy1Za3Bc5De'),
    ('slack', 'hook = "xo' + 'xb-1234567890-0987654321-AbCdEfGhIjKlMnOp"', 'xo' + 'xb-1234567890-0987654321-AbCdEfGhIjKlMnOp'),
    ('slack webhook', 'URL = "https://hooks.' + 'slack.com/services/T0ABCDEF1/B0GHIJKL2/q8Zx3Vn7Mk2Lp9Wr4Ty6Ub1S"', 'q8Zx3Vn7Mk2Lp9Wr4Ty6Ub1S'),
    ('github', 'GH = "gh' + 'p_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"', 'gh' + 'p_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'),
    ('jwt', 'x = "e' + 'yJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlZmFrZQ"', 'e' + 'yJzdWIiOiIxMjM0In0'),
    ('pem one line', 'PK = "-----' + 'BEGIN RSA PRIVATE KEY-----MIIEow"', 'MIIEow'),
    ('basic auth hdr var', 'auth_header = "Basic YWRtaW46czNjcjN0UHc="', 'YWRtaW46czNjcjN0UHc='),
    ('authz dict', 'headers = {"Authorization": "Basic YWRtaW46czNjcjN0UHc="}', 'YWRtaW46czNjcjN0UHc='),
    ('x-api-key header dict', 'headers = {"X-Api-Key": "k7Q2mZ9xL4pW8vR3"}', 'k7Q2mZ9xL4pW8vR3'),
    ('password kw', 'db.connect(host="db", user="admin", password="Summer2024Password")', 'Summer2024Password'),
    ('positional login', 'login("admin", "Wq7!zP2#xK9m")', 'Wq7!zP2#xK9m'),
    ('switch case token', '    case "Lk9xQ2mZ7vW3pR8t":  // api token', 'Lk9xQ2mZ7vW3pR8t'),
    ('switch case plain', '    case "hunter2-Sup3r":', 'hunter2-Sup3r'),
    ('reverse dict pw->user', 'USERS = {"Pa55w0rd!Xy": "admin"}', 'Pa55w0rd!Xy'),
    ('ternary short key', 'const key = debug ? "devkey123456" : "prodKeyXyz12345";', 'prodKeyXyz12345'),
    ('secret looks like cipherlist', 'secret = "HIGH:MEDIUM:RSA:AES"', 'HIGH:MEDIUM:RSA:AES'),
    ('secret algo vocab', 'api_key = "aes-gcm-sha256-key"', 'aes-gcm-sha256-key'),
    ('password as path', 'password = "/etc/s3cr3t/Qz8x"', '/etc/s3cr3t/Qz8x'),
    ('secret word-like', 'JWT_SECRET = "CorrectHorseBatteryStaple"', 'CorrectHorseBatteryStaple'),
    ('secret word-like innocuous name', 'SIGNER = "CorrectHorseBatteryStaple2024"  # jwt signing', 'CorrectHorseBatteryStaple2024'),
    ('jwt.encode positional', 'jwt.encode(payload, "my-super-secret-signing-value", algorithm="HS256")', 'my-super-secret-signing-value'),
    ('jwt.sign positional', 'jwt.sign(payload, "n0d3-s1gn1ng-k3y-v4lue", { algorithm: "HS256" })', 'n0d3-s1gn1ng-k3y-v4lue'),
    ('hmac.new kw', 'hmac.new(key=b"Zx9Lq2Wm7Rt4", msg=data, digestmod="sha256")', 'Zx9Lq2Wm7Rt4'),
    ('hmac.new pos', 'hmac.new(b"Zx9Lq2Wm7Rt4", data, hashlib.sha256)', 'Zx9Lq2Wm7Rt4'),
    ('createHmac', 'crypto.createHmac("sha256", "Zx9Lq2Wm7Rt4abc").update(x)', 'Zx9Lq2Wm7Rt4abc'),
    ('go hmac.New', 'mac := hmac.New(sha256.New, []byte("Zx9Lq2Wm7Rt4abc"))', 'Zx9Lq2Wm7Rt4abc'),
    ('java Mac SecretKeySpec', 'SecretKeySpec k = new SecretKeySpec("Zx9Lq2Wm7Rt4abcd".getBytes(), "HmacSHA256");', 'Zx9Lq2Wm7Rt4abcd'),
    ('dict value innocuous key', 'settings = {"value": "Zx9Lq2Wm7Rt4abcdYp"}', 'Zx9Lq2Wm7Rt4abcdYp'),
    ('yaml-ish', '  password: "Qm4!vT8@zL"', 'Qm4!vT8@zL'),
    ('env default', 'os.getenv("DB_PASSWORD", "Qm4vT8zLx2")', 'Qm4vT8zLx2'),
    ('env default secret_key', 'SECRET_KEY = os.environ.get("SECRET_KEY", "django-insecure-q8x!2m@z7v")', 'django-insecure-q8x!2m@z7v'),
    ('setdefault', 'app.config["SECRET_KEY"] = "Qm4vT8zLx2Wp"', 'Qm4vT8zLx2Wp'),
    ('subscript assign var', 'config[secret_name] = "Qm4vT8zLx2Wp"', 'Qm4vT8zLx2Wp'),
    ('dotted attr', 'self.password = "Qm4vT8zLx2Wp"', 'Qm4vT8zLx2Wp'),
    ('js obj prop', '  clientSecret: "Qm4vT8zLx2Wp",', 'Qm4vT8zLx2Wp'),
    ('go struct', '  Password: "Qm4vT8zLx2Wp",', 'Qm4vT8zLx2Wp'),
    ('passwd_hash name? ', 'password_header = "Qm4vT8zLx2Wp"', 'Qm4vT8zLx2Wp'),
    ('db_password_env name', 'DB_PASSWORD_VAR = "Qm4vT8zLx2Wp"', 'Qm4vT8zLx2Wp'),
    ('secret_type suffix', 'secret_store = "Qm4vT8zLx2Wp"', 'Qm4vT8zLx2Wp'),
    ('access_key_id', 'aws_access_key_id = "AK' + 'IAQX7RZ2M4N5P6T8VW"', 'AK' + 'IAQX7RZ2M4N5P6T8VW'),
    ('b64 blob', 'blob = "QmFzZTY0RW5jb2RlZFNlY3JldFZhbHVlRm9yVGVzdA=="', 'QmFzZTY0RW5jb2RlZFNlY3JldFZhbHVlRm9yVGVzdA=='),
    ('hex key no context', 'X = "8f14e45fceea167a5a36dedd4bea2543"', '8f14e45fceea167a5a36dedd4bea2543'),
    ('short hex key in AES.new', 'c = AES.new(bytes.fromhex("00112233445566778899aabbccddeeff"), AES.MODE_GCM)', '00112233445566778899aabbccddeeff'),
    ('key = bytes.fromhex', 'key = bytes.fromhex("00112233445566778899aabbccddeeff")', '00112233445566778899aabbccddeeff'),
    ('key = .encode()', 'key = "Qm4vT8zLx2Wp".encode()', 'Qm4vT8zLx2Wp'),
    ('key = Buffer.from', 'const key = Buffer.from("Qm4vT8zLx2Wp1234", "utf8");', 'Qm4vT8zLx2Wp1234'),
    ('pw in f-string url', 'url = f"https://{user}:Qm4vT8zLx2Wp@api.example.com"', 'Qm4vT8zLx2Wp'),
    ('curl -u', 'subprocess.run(["curl", "-u", "admin:Qm4vT8zLx2Wp", url])', 'Qm4vT8zLx2Wp'),
    ('requests auth tuple', 'requests.get(u, auth=("admin", "Qm4vT8zLx2Wp"))', 'Qm4vT8zLx2Wp'),
    ('cipher list but secret var', 'ssl_ciphers = "ECDHE-RSA-AES128-GCM-SHA256:!aNULL"', None),
    ('npm token', 'NPM = "np' + 'm_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"', 'np' + 'm_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'),
    ('stripe', 'stripe.api_key = "sk_l' + 'ive_4eC39HqLyjWDarjtT1zdp7dc"', 'sk_l' + 'ive_4eC39HqLyjWDarjtT1zdp7dc'),
    ('stripe innocuous', 'X = "sk_l' + 'ive_4eC39HqLyjWDarjtT1zdp7dc"', 'sk_l' + 'ive_4eC39HqLyjWDarjtT1zdp7dc'),
    ('twilio', 'tw = Client("A' + 'C0123456789abcdef0123456789abcdef", "f00dfacef00dfacef00dfacef00dface")', 'f00dfacef00dfacef00dfacef00dface'),
    ('passphrase in cmd', 'cmd = "openssl enc -aes-256-cbc -k Qm4vT8zLx2Wp -in f"', 'Qm4vT8zLx2Wp'),
    ('== compare secret', 'if token == "Lk9xQ2mZ7vW3pR8t":', 'Lk9xQ2mZ7vW3pR8t'),
    ('=== compare secret js', 'if (req.headers["x-api-key"] === "Lk9xQ2mZ7vW3pR8t") {', 'Lk9xQ2mZ7vW3pR8t'),
    ('compare password', 'if password == "Summer2024!":', 'Summer2024!'),
    ('java string equals', 'if (apiKey.equals("Lk9xQ2mZ7vW3pR8t")) {', 'Lk9xQ2mZ7vW3pR8t'),
    ('module arg trick', 'from_secret = require("Lk9xQ2mZ7vW3pR8t")', None),
    ('kw import', 'importlib.import_module("x"); key = "Lk9xQ2mZ7vW3pR8t"', 'Lk9xQ2mZ7vW3pR8t'),
]

READABLE = [
    ("ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:!aNULL';",
     "ECDHE-ECDSA-AES128-GCM-SHA256"),
    ('    ssl_ciphers "HIGH:!aNULL:!MD5";', "HIGH:!aNULL:!MD5"),
    ('options = {"verify_signature": False}', "verify_signature"),
    ('jwt.decode(token, options={"verify_signature": False})', "verify_signature"),
    ("const jwt = require('jsonwebtoken');", "jsonwebtoken"),
    ('import jwt from "jsonwebtoken"', "jsonwebtoken"),
    ('cipher = Cipher.getInstance("AES/GCM/NoPadding")', "AES/GCM/NoPadding"),
    ("ssl_protocols TLSv1.2 TLSv1.3;", "TLSv1.2"),
    ('{"name":"app","version":"1.0.0","dependencies":{"jsonwebtoken":"8.5.1"}}', "jsonwebtoken"),
    ('secret = os.getenv("JWT_SECRET")', "JWT_SECRET"),
]


@pytest.mark.parametrize(("label", "line", "secret"), PROBE, ids=[c[0] for c in PROBE])
def test_probe_line_leaks_nothing(label: str, line: str, secret: str | None) -> None:
    masked, _ = redact_line(line)
    assert secret is None or secret not in masked, masked


@pytest.mark.parametrize(("line", "kept"), READABLE)
def test_readable_cases_stay_readable(line: str, kept: str) -> None:
    assert kept in redact_line(line)[0]


@pytest.mark.parametrize(("text", "line_no", "secrets"), [
    ('KEY = (\n    b"0123456789abcdef"\n    b"fedcba9876543210"\n)\n'
     "cipher = AES.new(KEY, AES.MODE_CBC)\n", 1, ["0123456789abcdef", "fedcba9876543210"]),
    ("byte[] keyBytes = new byte[] {\n  (byte)0x01, (byte)0x02, (byte)0x03, (byte)0x04,"
     " (byte)0x05, (byte)0x06, (byte)0x07, (byte)0x08, (byte)0x09 };\n"
     'String pass = "Hx7pQ2wz9K";\n', 1, ["Hx7pQ2wz9K"]),
    ('SecretKeySpec spec = new SecretKeySpec(getKey(), "AES");\n'
     'String k2 = loadOr("Qm4vT8zLx2Wp");\n', 1, ["Qm4vT8zLx2Wp"]),
])
def test_strict_window_masks_a_multi_line_key(text: str, line_no: int, secrets: list[str]) -> None:
    snippet = code_window(text, line_no, strict=True)["snippet"]
    assert not [s for s in secrets if s in snippet], snippet


AUTH_PY = """import os
import jwt
import hashlib
import requests

DB_PASSWORD = os.getenv("DB_PASSWORD", "Qm4vT8zLx2")
JWT_FALLBACK = "my-super-secret-signing-value"


def issue(payload):
    return jwt.encode(payload, "my-super-secret-signing-value", algorithm="HS256")


def check(token, password):
    if password == "Summer2024!":
        return jwt.decode(token, options={"verify_signature": False})
    return hashlib.md5(token.encode()).hexdigest()


def fetch(u):
    engine_url = "postgresql://svc:Tr0ub4dor3x@10.0.0.5/prod"
    r = requests.get(u, auth=("admin", "Qm4vT8zLx2Wp"))
    return hashlib.sha1(r.content).hexdigest(), engine_url
"""
SERVER_JS = """const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const key = Buffer.from("Qm4vT8zLx2Wp1234", "utf8");
const iv = Buffer.alloc(16, 0);

function enc(data) {
  const c = crypto.createCipheriv('aes-128-cbc', key, iv);
  return c.update(data, 'utf8', 'hex') + c.final('hex');
}

function sign(p) {
  return jwt.sign(p, "my-super-secret-signing-value", { algorithm: "HS256" });
}

function md(x) { return crypto.createHash('md5').update(x).digest('hex'); }
module.exports = { enc, sign, md };
"""


def test_end_to_end_repo_leaks_nothing(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "web").mkdir()
    (tmp_path / "app" / "auth.py").write_text(AUTH_PY)
    (tmp_path / "web" / "server.js").write_text(SERVER_JS)
    rows = scan_crypto_to_devsecshield(tmp_path)["results"]
    snippets = [r.get("snippet") or "" for r in rows]
    assert any(snippets)
    for secret in ("Qm4vT8zLx2", "my-super-secret-signing-value", "Summer2024!", "Tr0ub4dor3x",
                   "Qm4vT8zLx2Wp", "Qm4vT8zLx2Wp1234"):
        assert not [s for s in snippets if secret in s], secret
    py = next(r for r in rows if r["location"] == "app/auth.py" and r["title"] == "JWT-none")
    assert '{"verify_signature": False}' in py["snippet"]


# ---------------------------------------------------------------- m4-8 (review major)
JS_HEAD = "const jwt = require('jsonwebtoken');\n"
VERIFIED_OR_PEEK = {
    "verify before decode": "function f(token, key) {\n"
    "  jwt.verify(token, key, { algorithms: ['RS256'] });\n"
    "  const claims = jwt.decode(token);\n  return claims.sub;\n}\n",
    "verify as a condition": "function f(token, key) {\n"
    "  if (!jwt.verify(token, key)) throw new Error('x');\n"
    "  const d = jwt.decode(token, { complete: true });\n  return d.payload.sub;\n}\n",
    "kid lookup then verify": "async function f(token) {\n"
    "  const d = jwt.decode(token, { complete: true });\n"
    "  const key = await getKey(d.header.kid);\n  return jwt.verify(token, key);\n}\n",
    "payload issuer then verify": "async function f(token) {\n"
    "  const d = jwt.decode(token, { complete: true });\n"
    "  const key = await jwks(d.payload.iss, d.header.kid);\n"
    "  return jwt.verify(token, key);\n}\n",
    "verify in try": "function f(token) {\n  const d = jwt.decode(token);\n  try {\n"
    "    jwt.verify(token, keys[d.iss]);\n  } catch (e) { return null; }\n"
    "  return d.sub;\n}\n",
    "expiry check only": "function needsRefresh(token) {\n  const d = jwt.decode(token);\n"
    "  return d.exp * 1000 < Date.now() + 60000;\n}\n",
    "log only": "function f(token) {\n  const d = jwt.decode(token);\n  console.log(d);\n}\n",
    "verify of another expression": "function f(req) {\n  const token = req.token;\n"
    "  const d = jwt.decode(token);\n  jwt.verify(req.token, key);\n  return d.sub;\n}\n",
}
UNVERIFIED = "function f(req) {\n  const user = jwt.decode(req.headers.authorization);\n" \
    "  if (user.role === 'admin') grant();\n}\n"


def _jwt_none(tmp_path: Path, body: str) -> list[int]:
    (tmp_path / "auth.js").write_text(JS_HEAD + body)
    rows = scan_crypto_to_devsecshield(tmp_path)["results"]
    return [r["line"] for r in rows if r["title"] == "JWT-none"]


@pytest.mark.parametrize("name", sorted(VERIFIED_OR_PEEK))
def test_m4_8_verified_or_peek_is_not_flagged(tmp_path: Path, name: str) -> None:
    assert _jwt_none(tmp_path, VERIFIED_OR_PEEK[name]) == []


def test_m4_8_unverified_claims_are_flagged(tmp_path: Path) -> None:
    assert _jwt_none(tmp_path, UNVERIFIED) == [3]


def test_m4_8_cli_gate_passes_on_verify_then_decode(tmp_path: Path) -> None:
    import os
    import subprocess
    import sys

    (tmp_path / "auth.js").write_text(JS_HEAD + VERIFIED_OR_PEEK["verify before decode"])
    src = str(Path(__file__).resolve().parents[1] / "src")
    env = {**os.environ, "PYTHONPATH": src + os.pathsep + os.environ.get("PYTHONPATH", "")}
    proc = subprocess.run([sys.executable, "-m", "aibom.cli", "cbom", str(tmp_path)],
                          capture_output=True, text=True, check=False, env=env)
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
