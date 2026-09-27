# jlcpcb-openapi-py

Unofficial, read-only Python client for the **JLCPCB Open Platform Components API**
(`https://open.jlcpcb.com`). Look up JLCPCB **assembly stock**, Basic/Extended library type,
price breaks and part metadata for LCSC `C` numbers, e.g. to check a BOM before ordering PCBA.

- Standard library only (Python 3.9+), a single module you can also import by path.
- Implements JLC's `JOP` HMAC-SHA256 request signing (verified against the documented test vector).
- **Read-only by design:** the client refuses any path other than the four component endpoints, so it
  cannot place or modify orders.
- Credentials are read from a local file at request time and never printed, logged or attached to exceptions.

Not affiliated with or endorsed by JLCPCB. You need your own approved JLCPCB API application.

## Install

```
pip install git+https://github.com/shanedertrain/jlcpcb-openapi-py
```

or copy `jlcapi/jlcapi.py` into your project.

## Credentials

Create an application and API key in the JLCPCB API Platform, then write
`~/.config/jlcpcb/credentials.env` (override the path with the `JLC_CREDENTIALS` environment variable):

```
AppId=<app id>
Accesskey=<access key>
SecretKey=<secret key>
```

```
chmod 600 ~/.config/jlcpcb/credentials.env
```

Keys match case-insensitively; values may be quoted; lines starting with `#` are ignored. A missing or empty
key raises `CredentialError` naming the key, and no request is sent. If your application has an IP whitelist,
the calling machine's public IP must be on it. **Never commit this file.**

## Usage

Command line:

```
python3 -m jlcapi stock C36365 C542293 C46550461
```

```
code       mpn                      library      stock  first tier
C36365     SN74AHCT125PWR           expand           0  0.6196 @ 1+
C542293    16SVPK220M               expand           0  0.6885 @ 1+
C46550461  MA16V220M6X8             expand       35710  0.1897 @ 1+
```

Python:

```python
import jlcapi

details = jlcapi.component_details(["C36365", "C542293"])   # {code: detail}, batches of 1000
for code, d in details.items():
    print(code, d["componentModel"], d["libraryType"], d["stockCount"], jlcapi.first_tier(d))

for row in jlcapi.iter_component_library(page_size=100, limit=500):   # cursor-paged catalogue list
    ...
for info in jlcapi.iter_component_info(limit=100):                    # cursor-paged catalogue details
    ...
private = jlcapi.private_library()   # your consigned / global-sourcing / idle stock
```

`jlcapi.Client(creds=..., transport=..., tries=3, backoff=1.0, timeout=30)` gives full control (inject
credentials or an HTTP transport, e.g. for tests).

## Endpoints

| Helper | URI (POST) | Body | Returns |
|---|---|---|---|
| `component_details(codes)` | `/overseas/openapi/component/getComponentDetailByCode` | `{"componentCodes":[..]}` (≤1000) | `{code: detail}` |
| `iter_component_library(page_size)` | `/overseas/openapi/component/getComponentLibraryList` | `{"pageSize":N,"lastKey":".."}` | rows of `componentCode`, `componentModel`, `componentSpecification` |
| `private_library(page_size)` | `/overseas/openapi/component/getPrivateComponentLibrary` | `{"currentPage":n,"pageSize":≤1000}` | rows with `jlcpcbParts`, `globalSourcingParts`, `consignedParts`, `idleStock` |
| `iter_component_info()` | `/overseas/openapi/component/getComponentInfos` | `{}` then `{"lastKey":".."}` | rows of `lcscPart`, `mfrPart`, `manufacturer`, `packageInfo`, `stock`, `price`, ... |

The first three are in JLC's published API documentation. `getComponentInfos` appears only in JLC's
official Java SDK; its request shape was taken from the SDK and confirmed with a live call.

Detail fields: `componentCode`, `componentModel`, `componentSpecification` (package), `firstTypeName`,
`secondTypeName`, `libraryType` (`base` = Basic, `expand` = Extended), `description`, `datasheetUrl`
(a file ID, not a URL), `solderJointCount`, `priceRanges` (sorted here by `startQuantity`; `endQuantity`
-1 = open), `stockCount`, `parameters`, `assemblyComponentFlag`, `eccnCode`, `rohsFlag`, brand.

## Behaviour

- **`stockCount` is JLCPCB assembly stock**, which gates PCBA. It can differ widely from LCSC catalogue stock.
- HTTP 200 is not business success: a response must have `successful: true` (or, where the key is absent,
  `code == 200`), otherwise `JlcApiError` is raised with path, HTTP status, business code/message and the
  `J-Trace-ID` header (quote it to JLC support).
- Retries 429 / 5xx / transport errors: 3 tries, backoff 1 s then 2 s. Other 4xx fail immediately.
- Cursor iteration stops on an empty page, an empty `lastKey`, or a repeated `lastKey`.
- No rate limit has been observed so far (an 87-code detail batch in one call is fine); none is documented.

## Signing

Per JLC's "API Request Signature" documentation:

- string-to-sign: `POST\n<path incl. query>\n<unix seconds>\n<32-char [A-Za-z0-9] nonce>\n<raw JSON body>\n`
- signature: `Base64(HMAC-SHA256(SecretKey, string-to-sign))`
- header (one line): `Authorization: JOP appid="..",accesskey="..",nonce="..",timestamp="..",signature=".."`

The JSON body is serialised once and those exact bytes are both signed and sent.

## Tests

```
python3 -m unittest discover -s jlcapi -t .              # offline (stubbed transport)
JLC_LIVE=1 python3 -m unittest discover -s jlcapi -t .   # adds one live call (needs credentials)
```

The offline suite covers the documented signing vector, header and body construction, batching, cursor and
page iteration, error mapping, price sorting, and checks that no credential value can appear in any exception
text or `repr`. The live test only calls `getComponentDetailByCode` for one part.

## License

MIT
