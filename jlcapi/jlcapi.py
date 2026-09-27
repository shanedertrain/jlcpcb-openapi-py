"""Read-only client for the JLCPCB Open Platform Components API (open.jlcpcb.com).

Credentials: ~/.config/jlcpcb/credentials.env (mode 600; override with env
JLC_CREDENTIALS), lines KEY=VALUE with Accesskey, SecretKey and AppId. They are
read at request time only and never printed, logged or stored on exceptions.
Signing per https://api.jlcpcb.com/docs/api-request-signature (verified against
the documented example signature, see test_jlcapi.py).

Only the four component endpoints are wrapped; nothing here places orders.
Single self-contained module (stdlib only) so other tools can import it by path.
"""
import base64, hashlib, hmac, json, os, secrets, string, time, urllib.request, urllib.error
from pathlib import Path

BASE = "https://open.jlcpcb.com"
DEFAULT_CRED = "~/.config/jlcpcb/credentials.env"

P_DETAIL = "/overseas/openapi/component/getComponentDetailByCode"   # docs + bytecode
P_LIBRARY = "/overseas/openapi/component/getComponentLibraryList"   # docs + bytecode
P_PRIVATE = "/overseas/openapi/component/getPrivateComponentLibrary"  # docs + bytecode
P_INFO = "/overseas/openapi/component/getComponentInfos"            # bytecode only
COMPONENT_PATHS = frozenset((P_DETAIL, P_LIBRARY, P_PRIVATE, P_INFO))

DETAIL_BATCH = 1000
RETRY_STATUS = frozenset((429, 500, 502, 503, 504))


class JlcApiError(Exception):
    """API failure. Carries path, HTTP status, business code/message, J-Trace-ID only."""

    def __init__(self, what, path=None, status=None, code=None, message=None, trace_id=None):
        self.path, self.status, self.code, self.message, self.trace_id = path, status, code, message, trace_id
        parts = [f"{k}={v!r}" if k == "message" else f"{k}={v}"
                 for k, v in (("path", path), ("http", status), ("code", code),
                              ("message", message), ("trace", trace_id)) if v is not None]
        super().__init__(what + (": " + " ".join(parts) if parts else ""))


class CredentialError(JlcApiError):
    """Credential file missing or incomplete (names the key, never a value)."""


def cred_path():
    """Credential file path, resolved at call time."""
    return Path(os.environ.get("JLC_CREDENTIALS", DEFAULT_CRED)).expanduser()


def load_creds(path=None):
    """Return (appid, accesskey, secretkey); keys are matched case-insensitively."""
    p = Path(path) if path else cred_path()
    try:
        text = p.read_text()
    except OSError as e:
        raise CredentialError(f"cannot read credential file {p} ({type(e).__name__})") from None
    kv = {}
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            kv[k.strip().lower()] = v.strip().strip('"').strip("'")
    missing = [k for k in ("appid", "accesskey", "secretkey") if not kv.get(k)]
    if missing:
        raise CredentialError(f"credential file {p} lacks non-empty {', '.join(missing)}")
    return kv["appid"], kv["accesskey"], kv["secretkey"]


def has_appid(path=None):
    """True if the credential file has a non-empty AppId (value never returned)."""
    try:
        load_creds(path)
        return True
    except CredentialError:
        return False


def make_nonce():
    """32-char [A-Za-z0-9] nonce."""
    a = string.ascii_letters + string.digits
    return "".join(secrets.choice(a) for _ in range(32))


def string_to_sign(path, ts, nonce, body):
    """POST\\n<path incl. query>\\n<ts>\\n<nonce>\\n<body>\\n"""
    return f"POST\n{path}\n{ts}\n{nonce}\n{body}\n"


def sign(secret, path, ts, nonce, body):
    """Base64(HMAC-SHA256(secret, string_to_sign))."""
    msg = string_to_sign(path, ts, nonce, body).encode()
    return base64.b64encode(hmac.new(secret.encode(), msg, hashlib.sha256).digest()).decode()


def auth_header(appid, ak, nonce, ts, sig):
    """Single-line JOP Authorization header."""
    return f'JOP appid="{appid}",accesskey="{ak}",nonce="{nonce}",timestamp="{ts}",signature="{sig}"'


def encode_body(payload):
    """Compact JSON; these exact bytes are both signed and sent."""
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def urllib_transport(url, body, headers, timeout):
    """POST bytes; return (status, j_trace_id, text). Never raises on HTTP status."""
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.headers.get("J-Trace-ID"), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("J-Trace-ID"), e.read().decode("utf-8", "replace")


def business_ok(d):
    """successful:true, or (no `successful` key and code == 200)."""
    if not isinstance(d, dict):
        return False
    if "successful" in d:
        return d["successful"] is True
    return str(d.get("code")) == "200"


def sorted_prices(ranges):
    """Price ranges sorted by startQuantity (the API returns them unsorted)."""
    return sorted(ranges or [], key=lambda r: (r.get("startQuantity") is None, r.get("startQuantity") or 0))


def brand(d):
    """Brand name, tolerating the mangled doc key (componentBrandEn_x0005_ etc.)."""
    if d.get("componentBrandEn"):
        return d["componentBrandEn"]
    for k, v in d.items():
        if k.startswith("componentBrandEn") and v:
            return v
    return None


class Client:
    """Signed POST client. All collaborators are injectable for offline tests."""

    def __init__(self, creds=None, transport=None, base=BASE, clock=time.time, nonce=make_nonce,
                 sleep=time.sleep, tries=3, backoff=1.0, timeout=30):
        self._creds = creds          # callable -> (appid, ak, sk); default reads the file per call
        self.transport = transport or urllib_transport
        self.base, self.clock, self.nonce, self.sleep = base, clock, nonce, sleep
        self.tries, self.backoff, self.timeout = tries, backoff, timeout

    def __repr__(self):
        return f"<jlcapi.Client base={self.base}>"

    def post(self, path, payload):
        """Signed POST to a component endpoint; returns the business `data` value."""
        if path.split("?", 1)[0] not in COMPONENT_PATHS:
            raise JlcApiError("refusing non-component endpoint", path=path)
        appid, ak, sk = (self._creds or load_creds)()
        body = encode_body(payload)
        for attempt in range(1, self.tries + 1):
            ts, nonce = str(int(self.clock())), self.nonce()
            headers = {"Authorization": auth_header(appid, ak, nonce, ts, sign(sk, path, ts, nonce, body)),
                       "Content-Type": "application/json", "Accept": "application/json"}
            try:
                status, trace, text = self.transport(self.base + path, body.encode("utf-8"), headers, self.timeout)
            except OSError as e:
                if attempt < self.tries:
                    self.sleep(self.backoff * 2 ** (attempt - 1))
                    continue
                raise JlcApiError(f"transport error ({type(e).__name__})", path=path) from None
            if status in RETRY_STATUS and attempt < self.tries:
                self.sleep(self.backoff * 2 ** (attempt - 1))
                continue
            break
        try:
            d = json.loads(text)
        except (ValueError, TypeError):
            d = None
        code = d.get("code") if isinstance(d, dict) else None
        msg = d.get("message") if isinstance(d, dict) else (text or "")[:200]
        if status != 200:
            raise JlcApiError("HTTP error", path, status, code, msg, trace)
        if not business_ok(d):
            raise JlcApiError("business failure", path, status, code, msg, trace)
        return d.get("data")

    def component_details(self, codes):
        """getComponentDetailByCode in batches of 1000. Returns {code: detail}, prices sorted."""
        out = {}
        codes = list(dict.fromkeys(c.strip() for c in codes if c and c.strip()))
        for i in range(0, len(codes), DETAIL_BATCH):
            for x in self.post(P_DETAIL, {"componentCodes": codes[i:i + DETAIL_BATCH]}) or []:
                x["priceRanges"] = sorted_prices(x.get("priceRanges"))
                out[x.get("componentCode")] = x
        return out

    def _cursor(self, path, list_key, payload, limit):
        seen, key, n = set(), None, 0
        while True:
            body = dict(payload, **({"lastKey": key} if key else {}))
            data = self.post(path, body) or {}
            rows = data.get(list_key) or []
            for r in rows:
                yield r
                n += 1
                if limit and n >= limit:
                    return
            key = data.get("lastKey")
            if not rows or not key or key in seen:
                return
            seen.add(key)

    def iter_component_library(self, page_size=100, limit=None):
        """getComponentLibraryList, following the lastKey cursor."""
        return self._cursor(P_LIBRARY, "componentLibraryInfoVOS", {"pageSize": page_size}, limit)

    def iter_component_info(self, limit=None):
        """getComponentInfos (SDK-only endpoint), following the lastKey cursor."""
        return self._cursor(P_INFO, "componentInfos", {}, limit)

    def private_library(self, page_size=1000):
        """getPrivateComponentLibrary, paging until a short page. Returns a list."""
        out, page = [], 1
        while True:
            rows = self.post(P_PRIVATE, {"currentPage": page, "pageSize": page_size}) or []
            out.extend(rows)
            if len(rows) < page_size:
                return out
            page += 1


_default = None


def client():
    """Shared default Client (reads credentials per request)."""
    global _default
    if _default is None:
        _default = Client()
    return _default


def post(path, payload):
    return client().post(path, payload)


def component_details(codes):
    return client().component_details(codes)


def iter_component_library(page_size=100, limit=None):
    return client().iter_component_library(page_size, limit)


def private_library(page_size=1000):
    return client().private_library(page_size)


def iter_component_info(limit=None):
    return client().iter_component_info(limit)


def first_tier(detail):
    """(startQuantity, unitPrice) of the lowest price break, or (None, None)."""
    p = sorted_prices(detail.get("priceRanges"))
    return (p[0].get("startQuantity"), p[0].get("unitPrice")) if p else (None, None)


def main(argv=None):
    """CLI: python3 -m jlcapi stock C36365 C542293 ..."""
    import argparse, sys
    ap = argparse.ArgumentParser(prog="jlcapi", description="JLCPCB Components API (read-only)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("stock", help="stock + first price tier for C-codes")
    s.add_argument("codes", nargs="+")
    a = ap.parse_args(argv)
    try:
        got = component_details(a.codes)
    except JlcApiError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"{'code':<10} {'mpn':<24} {'library':<8} {'stock':>9}  first tier")
    rc = 0
    for c in a.codes:
        x = got.get(c)
        if x is None:
            print(f"{c:<10} NOT FOUND")
            rc = 1
            continue
        q, p = first_tier(x)
        tier = f"{p} @ {q}+" if p is not None else "-"
        print(f"{c:<10} {str(x.get('componentModel'))[:24]:<24} {str(x.get('libraryType')):<8} "
              f"{str(x.get('stockCount')):>9}  {tier}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
