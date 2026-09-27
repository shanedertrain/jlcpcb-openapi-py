"""Offline tests for jlcapi (stubbed transport), plus an opt-in live smoke test.

Offline tests use fake, distinctive credentials only; the real file is read
solely by the live test (JLC_LIVE=1 and a non-empty AppId).
"""
import base64, hashlib, hmac, importlib.util, json, os, re, unittest
from pathlib import Path

_spec = importlib.util.spec_from_file_location("jlcapi_core", Path(__file__).with_name("jlcapi.py"))
J = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(J)

FAKE = ("FAKEAPPID0000", "FAKEACCESSKEYzzzzXYZ", "FAKESECRETqqqq1234567890abcdefgh")
NONCE = "A" * 32


class Stub:
    """Scripted transport: each reply is (status, trace, obj|str) or an exception."""

    def __init__(self, *replies):
        self.replies, self.calls = list(replies), []

    def __call__(self, url, body, headers, timeout):
        self.calls.append({"url": url, "body": body, "headers": dict(headers)})
        r = self.replies.pop(0)
        if isinstance(r, BaseException):
            raise r
        st, tr, obj = r
        return st, tr, obj if isinstance(obj, str) else json.dumps(obj)

    def payloads(self):
        return [json.loads(c["body"]) for c in self.calls]


def ok(data):
    return 200, "trace-ok", {"code": 200, "message": None, "data": data, "successful": True}


def client(stub, **kw):
    return J.Client(creds=lambda: FAKE, transport=stub, clock=lambda: 1625208260,
                    nonce=lambda: NONCE, sleep=kw.pop("sleep", lambda s: None), **kw)


def parse_auth(h):
    assert h.startswith("JOP ") and "\n" not in h
    return dict(re.findall(r'(\w+)="([^"]*)"', h[4:]))


class SigningTest(unittest.TestCase):
    def test_documented_vector(self):
        sk = "z0BWlikshimuyiwBsH1i2qwnzMb3j3kA"
        body = '{"goodsId":100,"quantity":52,"createdTime":"2024-03-21 10:03:20"}'
        sig = J.sign(sk, "/order/v1/createOrder", "1625208260", "IZHEJYNIHYZIE8S0LLC0VWTPJVRRTO50", body)
        self.assertEqual(sig, "sygwKhKBkLwHVv0c7D+a/A7JTEJjGH/kLugFKh16918=")

    def test_string_to_sign_includes_query(self):
        s = J.string_to_sign("/a/b?x=1&y=2", "10", NONCE, "{}")
        self.assertEqual(s, f"POST\n/a/b?x=1&y=2\n10\n{NONCE}\n{{}}\n")

    def test_header_format(self):
        h = J.auth_header("APP", "AK", NONCE, "10", "SIG=")
        self.assertEqual(h, f'JOP appid="APP",accesskey="AK",nonce="{NONCE}",timestamp="10",signature="SIG="')

    def test_nonce_shape(self):
        n = J.make_nonce()
        self.assertRegex(n, r"^[A-Za-z0-9]{32}$")
        self.assertNotEqual(n, J.make_nonce())


class PostTest(unittest.TestCase):
    def test_body_is_exactly_the_signed_bytes(self):
        st = Stub(ok([]))
        client(st).post(J.P_DETAIL, {"componentCodes": ["C1", "C2"], "note": "Ω±"})
        call = st.calls[0]
        a = parse_auth(call["headers"]["Authorization"])
        self.assertEqual((a["appid"], a["accesskey"], a["nonce"], a["timestamp"]),
                         (FAKE[0], FAKE[1], NONCE, "1625208260"))
        msg = f"POST\n{J.P_DETAIL}\n{a['timestamp']}\n{a['nonce']}\n".encode() + call["body"] + b"\n"
        want = base64.b64encode(hmac.new(FAKE[2].encode(), msg, hashlib.sha256).digest()).decode()
        self.assertEqual(a["signature"], want)
        self.assertEqual(call["url"], J.BASE + J.P_DETAIL)
        self.assertEqual(call["headers"]["Content-Type"], "application/json")
        self.assertEqual(call["headers"]["Accept"], "application/json")

    def test_refuses_non_component_path(self):
        st = Stub()
        with self.assertRaises(J.JlcApiError):
            client(st).post("/order/v1/createOrder", {})
        self.assertEqual(st.calls, [])

    def test_retry_on_429_then_success(self):
        slept = []
        st = Stub((429, "t1", "busy"), (503, "t2", "down"), ok([{"componentCode": "C1"}]))
        self.assertEqual(client(st, sleep=slept.append).post(J.P_DETAIL, {}), [{"componentCode": "C1"}])
        self.assertEqual(slept, [1.0, 2.0])
        sigs = {parse_auth(c["headers"]["Authorization"])["signature"] for c in st.calls}
        self.assertEqual(len(st.calls), 3)
        self.assertEqual(len(sigs), 1)  # same clock/nonce stub -> same signature

    def test_retry_bounded(self):
        st = Stub((500, "t1", "x"), (500, "t2", "x"), (500, "t3", '{"code":500,"message":"inner"}'))
        with self.assertRaises(J.JlcApiError) as cm:
            client(st).post(J.P_DETAIL, {})
        e = cm.exception
        self.assertEqual((e.status, e.code, e.message, e.trace_id), (500, 500, "inner", "t3"))
        self.assertEqual(len(st.calls), 3)

    def test_no_retry_on_400(self):
        st = Stub((400, "tr400", '{"code":400,"message":"appid cannot be empty","successful":false}'))
        with self.assertRaises(J.JlcApiError) as cm:
            client(st).post(J.P_DETAIL, {})
        self.assertEqual((cm.exception.status, cm.exception.message, cm.exception.trace_id),
                         (400, "appid cannot be empty", "tr400"))
        self.assertEqual(len(st.calls), 1)

    def test_http200_business_failure(self):
        st = Stub((200, "trb", {"code": 10001, "message": "bad codes", "data": None, "successful": False}))
        with self.assertRaises(J.JlcApiError) as cm:
            client(st).post(J.P_DETAIL, {})
        e = cm.exception
        self.assertEqual((e.status, e.code, e.message, e.trace_id), (200, 10001, "bad codes", "trb"))
        self.assertIn("trb", str(e))

    def test_success_without_successful_key(self):
        st = Stub((200, "t", {"code": 200, "message": "success", "data": [1]}))
        self.assertEqual(client(st).post(J.P_PRIVATE, {}), [1])
        st = Stub((200, "t", {"code": 500, "message": "x", "data": [1]}))
        with self.assertRaises(J.JlcApiError):
            client(st).post(J.P_PRIVATE, {})

    def test_non_json_200(self):
        with self.assertRaises(J.JlcApiError):
            client(Stub((200, "t", "<html>"))).post(J.P_DETAIL, {})

    def test_transport_error_retried_then_raised(self):
        st = Stub(OSError("boom"), OSError("boom"), OSError("boom"))
        with self.assertRaises(J.JlcApiError):
            client(st).post(J.P_DETAIL, {})
        self.assertEqual(len(st.calls), 3)


class HelpersTest(unittest.TestCase):
    def test_batching_splits_at_1000(self):
        codes = [f"C{i}" for i in range(2501)] + ["C5", " ", ""]
        st = Stub(*[ok([{"componentCode": "C0"}]) for _ in range(3)])
        client(st).component_details(codes)
        sizes = [len(p["componentCodes"]) for p in st.payloads()]
        self.assertEqual(sizes, [1000, 1000, 501])
        self.assertEqual(st.payloads()[2]["componentCodes"][-1], "C2500")

    def test_details_keyed_and_prices_sorted(self):
        pr = [{"startQuantity": 400, "endQuantity": 799, "unitPrice": 0.0229},
              {"startQuantity": 1, "endQuantity": 9, "unitPrice": 0.0454},
              {"startQuantity": 800, "endQuantity": -1, "unitPrice": 0.0228},
              {"startQuantity": 10, "endQuantity": 29, "unitPrice": 0.0241}]
        st = Stub(ok([{"componentCode": "C270296", "priceRanges": pr, "stockCount": 100}]))
        got = client(st).component_details(["C270296"])
        self.assertEqual([r["startQuantity"] for r in got["C270296"]["priceRanges"]], [1, 10, 400, 800])
        self.assertEqual(J.first_tier(got["C270296"]), (1, 0.0454))
        self.assertEqual(J.first_tier({}), (None, None))

    def test_brand_variants(self):
        self.assertEqual(J.brand({"componentBrandEn": "TI"}), "TI")
        self.assertEqual(J.brand({"componentBrandEn_x0005_": "YAGEO"}), "YAGEO")
        self.assertIsNone(J.brand({}))

    def test_library_cursor(self):
        st = Stub(ok({"componentLibraryInfoVOS": [{"componentCode": "C1"}, {"componentCode": "C2"}], "lastKey": "k1"}),
                  ok({"componentLibraryInfoVOS": [{"componentCode": "C3"}], "lastKey": "k2"}),
                  ok({"componentLibraryInfoVOS": [], "lastKey": None}))
        rows = list(client(st).iter_component_library(page_size=2))
        self.assertEqual([r["componentCode"] for r in rows], ["C1", "C2", "C3"])
        self.assertEqual(st.payloads(), [{"pageSize": 2}, {"pageSize": 2, "lastKey": "k1"},
                                         {"pageSize": 2, "lastKey": "k2"}])

    def test_cursor_stops_on_repeated_key_and_limit(self):
        page = ok({"componentLibraryInfoVOS": [{"componentCode": "C1"}], "lastKey": "same"})
        st = Stub(page, page, page)
        self.assertEqual(len(list(client(st).iter_component_library())), 2)
        self.assertEqual(len(st.calls), 2)
        st = Stub(ok({"componentLibraryInfoVOS": [{"componentCode": "C1"}, {"componentCode": "C2"}], "lastKey": "k"}))
        self.assertEqual(len(list(client(st).iter_component_library(limit=1))), 1)

    def test_component_info_cursor(self):
        st = Stub(ok({"componentInfos": [{"lcscPart": "C1"}], "lastKey": "k1"}),
                  ok({"componentInfos": [{"lcscPart": "C2"}], "lastKey": ""}))
        rows = list(client(st).iter_component_info())
        self.assertEqual([r["lcscPart"] for r in rows], ["C1", "C2"])
        self.assertEqual(st.payloads(), [{}, {"lastKey": "k1"}])
        self.assertTrue(st.calls[0]["url"].endswith("/overseas/openapi/component/getComponentInfos"))

    def test_private_library_pages_until_short(self):
        st = Stub(ok([{"componentCode": "C1"}, {"componentCode": "C2"}]),
                  ok([{"componentCode": "C3"}, {"componentCode": "C4"}]),
                  ok([{"componentCode": "C5"}]))
        rows = client(st).private_library(page_size=2)
        self.assertEqual(len(rows), 5)
        self.assertEqual([p["currentPage"] for p in st.payloads()], [1, 2, 3])
        st = Stub(ok([{"componentCode": "C1"}, {"componentCode": "C2"}]), ok([]))
        self.assertEqual(len(client(st).private_library(page_size=2)), 2)


class SecretHygieneTest(unittest.TestCase):
    def _texts(self, e):
        out = []
        while e is not None:
            out += [str(e), repr(e), repr(e.args), repr(vars(e))]
            e = e.__cause__ or e.__context__
        return "\n".join(out)

    def test_no_credential_in_errors(self):
        cases = [Stub((401, "t", '{"code":401,"message":"unauthorized"}')),
                 Stub((200, "t", {"code": 1, "message": "no", "successful": False})),
                 Stub(OSError("x"), OSError("x"), OSError("x")),
                 Stub((200, "t", "not json"))]
        for st in cases:
            with self.assertRaises(J.JlcApiError) as cm:
                client(st).post(J.P_DETAIL, {"componentCodes": ["C1"]})
            text = self._texts(cm.exception)
            for secret in FAKE:
                self.assertNotIn(secret, text)
        c = client(Stub())
        for secret in FAKE:
            self.assertNotIn(secret, repr(c))

    def test_credential_file_errors_name_keys_only(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.env"
            p.write_text(f"Accesskey={FAKE[1]}\nSecretKey={FAKE[2]}\nAppId=\n")
            with self.assertRaises(J.CredentialError) as cm:
                J.load_creds(p)
            text = self._texts(cm.exception)
            self.assertIn("appid", text)
            for secret in FAKE:
                self.assertNotIn(secret, text)
            self.assertFalse(J.has_appid(p))
            p.write_text(f"# c\nAccesskey={FAKE[1]}\nSecretKey=\"{FAKE[2]}\"\nAppId={FAKE[0]}\n")
            self.assertEqual(J.load_creds(p), (FAKE[0], FAKE[1], FAKE[2]))
            self.assertTrue(J.has_appid(p))

    def test_missing_appid_fails_before_network(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.env"
            p.write_text(f"Accesskey={FAKE[1]}\nSecretKey={FAKE[2]}\n")
            st = Stub()
            c = J.Client(creds=lambda: J.load_creds(p), transport=st)
            with self.assertRaises(J.CredentialError):
                c.post(J.P_DETAIL, {})
            self.assertEqual(st.calls, [])


@unittest.skipUnless(os.environ.get("JLC_LIVE") == "1" and J.has_appid(),
                     "live: set JLC_LIVE=1 and add a non-empty AppId to the credential file")
class LiveSmokeTest(unittest.TestCase):
    def test_c36365_stock(self):
        got = J.Client().component_details(["C36365"])
        self.assertIn("C36365", got)
        self.assertIsInstance(got["C36365"].get("stockCount"), (int, float))


if __name__ == "__main__":
    unittest.main()
