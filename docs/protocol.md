# Kindle device and delivery protocol

Status: observed, unofficial, and subject to change.

This document describes the end-to-end flow implemented by `kindl`. It was
reconstructed from a cleaned HTTP Archive and then checked against the client
implementation. It is descriptive, not Amazon documentation. Fields marked
"observed" appeared in the capture; behavior marked "implementation" records a
choice made by `kindl`.

For machine use, see [openapi.yaml](openapi.yaml) for operations and schemas and
[workflows.arazzo.yaml](workflows.arazzo.yaml) for call ordering. OpenAPI was
selected because it provides a standard machine-readable HTTP API description;
Arazzo complements it with sequences and dependencies between calls.

## Security boundary

The browser owns password entry, MFA, CAPTCHA, and account challenges. `kindl`
only creates the authorization URL and receives the final redirected URL pasted
by the user. The client persists a generated device identity, ADP token, and RSA
private key. It never persists the one-time authorization code or PKCE verifier.

The config file is sensitive. So are raw HAR files, manifests, signed resource
URLs, vouchers, and downloaded components. None belongs in a public issue or
repository.

## Actors and stored state

| Actor | Responsibility |
| --- | --- |
| Browser | Amazon sign-in and user-facing challenges |
| Identity service (`api.amazon.com`, `api.amazon.co.jp`, `api.amazon.fr`) | Regional; exchanges an authorization code for a short-lived access token and performs MAP registration |
| FIRS | Registers the emulated desktop device and refreshes ADP credentials |
| Todo metadata service | Returns Kindle library metadata |
| Digital delivery service | Returns a manifest, voucher, and KFX components |
| `kindl` config | Stores named accounts and persistent per-device credentials |

Each account stores:

- local account name;
- 16-byte (32-hex-character) device serial;
- eight-character persistent PID;
- device type;
- ADP authentication token;
- RSA private key returned during device registration;
- directed ID and marketplace when supplied by the service;
- marketplace region (`us`, `jp`, or `fr`; configs without one are `us`);
- account secrets list restored for empty-recipient (Purchase-class) DRM vouchers.

## 1. Create the device identity and PKCE values

Implementation:

1. Generate a 16-byte random device serial represented as 32 uppercase hex characters.
2. Generate an eight-character PID from the desktop client's accepted alphabet.
3. Generate a 32-byte random PKCE verifier using unpadded base64url.
4. Calculate `BASE64URL(SHA256(verifier))` as the S256 challenge.

The serial and PID must remain stable after registration because they identify
the registered delivery device and participate in later DRM-bound delivery.

> **Serial vs. Hardware DSN Representation**: The software registration flow generates a
> 16-byte random serial formatted as 32 uppercase hexadecimal characters (`secrets.token_hex(16).upper()`).
> This 32-character hex representation is used across device registration (`serial`) and client ID
> derivation (`<serial>#<device-type>`) on software personas (`android`, `ios`, `ios-ipad`, `windows`).

### Client personas (`KINDL_PROFILE`)

`KINDL_PROFILE` selects a built-in client persona (`android` by default, `ios`,
`ios-ipad`, or `windows`). Only the identity fields and registration flow
defaults differ, and that identity determines which voucher generation the
delivery service issues.

| Field | `android` (default) | `ios` | `ios-ipad` | `windows` |
| --- | --- | --- | --- | --- |
| `device_type` | `A3VNNDO1I14V03` | `AGZZ1ST63LKBW` | `A1FG5NAKX0MRJL` | `A1UOUY6O7B48AR` |
| `software_version` | `1286477811` | `1191420432` | `1191420432` | `4351` |
| `app_name` | `com.amazon.kindle` | `Kindle` | `Kindle` | `KatxopoWindows` |
| `oem_platform` | `Android` | `iOS` | `iOS` | `Mazama` |
| `app_version` | = `software_version` | `7.68.1` | `7.68.1` | `4351` |
| `device_model` | `Pixel 7` | `iPhone` | `iPad` | `PC` |
| `os_version` | `13` | `17.7.1` | `17.7.1` | `10.0` |
| `adp_app_id` (`X-ADP-App-Id`) | `com.amazon.kindle` | *(omitted)* | *(omitted)* | `KatxopoWindows` |
| device-name suffix | `Kindle for Android` | `Kindle for iPhone` | `Kindle for iPad` | `Kindle for Windows` |

- The iOS values come from the iPhone build 7.68.1. `software_version` is the
  app's `KindlePackedAppVersion` (`1191420432`), not the marketing version.
- The DSN is the usual 32-character uppercase hex device serial (the analogue of
  the iOS app's `identifierForVendor`); `kindl`'s generated serial already has
  exactly that shape.
- `os_version` may be any iOS version the persona targets; `17.7.1` is the
  reviewed default. Each field can still be overridden on its own with
  `KINDL_DEVICE_TYPE`, `KINDL_SW`, `KINDL_APP_NAME`, `KINDL_OEM_PLATFORM`,
  `KINDL_APP_VERSION`, `KINDL_DEVICE_MODEL`, or `KINDL_OS_VERSION`.
- The iOS client sends **no** `X-ADP-App-Id` header on delivery requests: when a
  persona's `adp_app_id` is empty the header is omitted entirely, never sent
  empty.
- The advertised `supportedVoucherVersions` list is persona state, not a single
  protocol constant. The iOS and Android builds share the first 38 entries
  (`V1`..`V28` plus the ten legacy tags `V9708`..`V5683`) and differ only in the
  final entries: iOS ends `V1685,V0682,V0456` and sends it on both the manifest
  URL and the voucher resource query, while Android's manifest requests end
  `V5683,V9753` and its voucher queries retain the historical capture ending
  `V5683,V7384,V2746,V3332`. Setting `KINDL_VOUCHER_VERSIONS=table` narrows
  whichever list the active persona would send to the 38 shared tags; `full`
  sends the captured list unchanged; any other non-empty value sends an explicit
  comma-separated tag override. iOS personas (`ios`, `ios-ipad`) default to
  `table`, while other personas default to `full`. Setting `KINDL_NO_VV=1` omits
  `?supportedVoucherVersions=...` from the manifest URL.

## 2. Authorize in the browser

Open `GET https://www.amazon.com/ap/signin` (`https://www.amazon.co.jp/ap/signin`
or `https://www.amazon.fr/ap/signin` for the `jp` and `fr` regions; see
"Regions" below) with OpenID 2.0 and OAuth-extension
parameters. Important observed constants include:

- association handle `amzn_mazama_desktop_us` (`amzn_mazama_desktop_jp` for
  `jp`, `amzn_mazama_desktop_fr` for `fr`);
- page ID `amzn_mazama_pc_aui`;
- OAuth scope `device_auth_access`;
- response type `code`;
- code-challenge method `S256`;
- OAuth extension namespace `http://www.amazon.com/ap/ext/oauth/2` in every
  region (it is an identifier, not a URL);
- return URL `https://www.amazon.com/` (`https://www.amazon.co.jp/` for `jp`,
  `https://www.amazon.fr/` for `fr`);
- client ID `device:` followed by the lowercase hex encoding of
  `<serial>#<device-type>`.

After successful sign-in, Amazon redirects to the return URL. The query includes
`openid.oa2.authorization_code`. Other signed OpenID response fields establish
the browser response but are not sent to the token endpoint by `kindl`.

### Regions

Amazon keeps separate customer accounts for each regional site, so an account
authorizes, exchanges its code, and registers on the site where it was created.
`kindl user add --region` selects the region (default `us`) and saves it with
the account; later commands, including `user clone`, read it from the config.
Accounts saved before regions existed load as `us`.

| Value | `us` (default) | `jp` | `fr` |
| --- | --- | --- | --- |
| Sign-in page | `https://www.amazon.com/ap/signin` | `https://www.amazon.co.jp/ap/signin` | `https://www.amazon.fr/ap/signin` |
| `openid.assoc_handle` | `amzn_mazama_desktop_us` | `amzn_mazama_desktop_jp` | `amzn_mazama_desktop_fr` |
| `openid.return_to` | `https://www.amazon.com/` | `https://www.amazon.co.jp/` | `https://www.amazon.fr/` |
| Identity host (`/auth/token`, `/auth/register`, `x-amzn-identity-auth-domain`) | `api.amazon.com` | `api.amazon.co.jp` | `api.amazon.fr` |
| MAP registration cookie domain | `.amazon.com` | `.amazon.co.jp` | `.amazon.fr` |
| FIRS, todo metadata, and digital-delivery hosts | `*.amazon.com` | the same `*.amazon.com` hosts | the same `*.amazon.com` hosts |

Evidence for `jp`:

- Observed: with `amzn_mazama_desktop_jp` and return URL
  `https://www.amazon.co.jp/`, `www.amazon.co.jp/ap/signin` serves the sign-in
  form, and a completed sign-in redirects to the return URL with
  `openid.oa2.authorization_code` (listed in `openid.signed`), `openid.ns.oa2`
  unchanged, and `openid.op_endpoint` `https://www.amazon.co.jp/ap/signin`.
- Observed: Amazon answers HTTP 404 ("not a functioning page") when the handle
  and the site disagree: `amzn_mazama_desktop_us` on `www.amazon.co.jp`,
  `amzn_mazama_desktop_jp` on `www.amazon.com`, or the `jp` handle with an
  `amazon.com` return URL. Replacing `amazon.com` with `amazon.co.jp`
  throughout the request therefore fails.
- Observed: `api.amazon.co.jp` answers `/auth/token` and `/auth/register` with
  the same error schema as `api.amazon.com`.
- Observed: `firs-ta-g7g`, `todo-ta-g7g`, and `kindle-digital-delivery` have no
  `amazon.co.jp` DNS names.
- Observed: a `jp` authorization code is exchanged and the device registered
  (MAP flow) on `api.amazon.co.jp` with a `.amazon.co.jp` cookie domain; the
  registration reports preferred marketplace `A1VC38T7YXB528`.
- Observed: `jp` accounts use the shared `amazon.com` device-service hosts for
  library metadata, credential refresh, account secrets, and delivery.
- Inferred: the refresh-token grant used by `user clone` works on
  `api.amazon.co.jp` the same way; it has not been exercised with a `jp` account.

Evidence for `fr`:

- Observed: a full `fr` flow validated locally against a live amazon.fr account:
  the sign-in URL, code exchange and MAP registration on `api.amazon.fr` with a
  `.amazon.fr` cookie domain, and library listing, account-secret restore, and
  download on the shared `amazon.com` device-service hosts.
- Inferred: the refresh-token grant used by `user clone` works on
  `api.amazon.fr` the same way; it has not been exercised with a `fr` account.

## 3. Exchange the authorization code

Send `POST https://api.amazon.com/auth/token` (`api.amazon.co.jp` for `jp`,
`api.amazon.fr` for `fr`) as JSON, with `x-amzn-identity-auth-domain` naming
the same host. The legacy desktop endpoint proved sensitive to request shape,
so the implementation intentionally uses a minimal header set and conventional
JSON spacing.

```json
{
  "app_name": "KatxopoWindows",
  "client_domain": "DeviceLegacy",
  "client_id": "<hex(serial#device-type)>",
  "code_algorithm": "SHA-256",
  "code_verifier": "<PKCE verifier>",
  "requested_token_type": "access_token",
  "source_token": "<authorization code>",
  "source_token_type": "authorization_code"
}
```

The returned access token is short-lived input to device registration. It is
not the persistent ADP token.

The same endpoint also accepts a refresh grant. Because no `mac_dms` -> bearer
exchange exists (the service rejects one), a stored refresh token is the only
browserless route back to an access token:

```json
{
  "app_name": "com.amazon.kindle",
  "client_domain": "DeviceLegacy",
  "source_token_type": "refresh_token",
  "source_token": "<OAuth refresh token>",
  "requested_token_type": "access_token"
}
```

MAP registration returns that refresh token in its `bearer` tokens. `kindl`
stores it with the device credentials, and `kindl user clone` uses it to
register an additional device persona without a browser.

## 4. Register the desktop-compatible device

Send an XML `POST` to
`https://firs-ta-g7g.amazon.com/FirsProxy/registerDeviceWithToken`. The request
contains the device name template, device type, serial, PID, access token,
software version, and desktop platform metadata.

The response supplies the persistent ADP authentication token and device RSA
private key, plus account/marketplace metadata. `kindl` saves these immediately
in its private config. A browser login is therefore not normally required on
later runs.

## 5. Sign ADP requests

Authenticated service requests use these headers:

- `X-ADP-Authentication-Token`;
- `X-ADP-Request-Digest`;
- `X-ADP-SW` and `X-ADP-Reason` where required;
- correlation, timestamp, attempt, transport, and device metadata headers for
  delivery operations.

The digest input is the byte concatenation:

```text
UPPERCASE_METHOD + "\n" +
PATH_AND_QUERY + "\n" +
LOCAL_TIMESTAMP + "\n" +
RAW_REQUEST_BODY + "\n" +
ADP_TOKEN
```

`kindl` hashes that input with SHA-256 and applies the observed legacy raw-digest
PKCS#1 v1.5 RSA operation. The resulting base64 signature and timestamp are
joined with `:`. This differs from a normal RSA/SHA-256 DigestInfo signature and
is deliberately implemented only for request authentication.

## 6. List library metadata

Send a signed `GET` to
`https://todo-ta-g7g.amazon.com/FionaTodoListProxy/syncMetaData` with
`item_count` from 1 through 1000. The XML response contains an
`add_update_list` of `meta_data` elements and optional removal/series lists.

`kindl` normalizes these observed fields:

- ASIN;
- title;
- authors and publishers;
- content and CDE content types;
- purchase/publication dates;
- content size.

Library metadata is personal data and is removed from the cleaned HAR even
though the surrounding XML schema is retained.

## 7. Refresh device credentials before delivery

Before a download batch, send a signed `GET` to
`https://firs-ta-g7g.amazon.com/FirsProxy/getDeviceCredentials` with reason
`TodoItem.GET.NAMS`. This operation may rotate the ADP token or private key.
`kindl` atomically saves the returned values before downloading resources.

Refreshing once per batch avoids repeating browser login while ensuring the
delivery requests use current device credentials.

## 8. Restore account secrets for empty-recipient vouchers

Empty-recipient (Purchase-class) DRM vouchers associate account-level secrets
with the registered client. The Kindle Android client stores these under secure
storage key `"kindle.account.tokens"`.

To populate or refresh account secrets:

1. Send an ADP-signed `POST` to:
   ```text
   https://kindle-digital-delivery.amazon.com/delivery/restoreAccountSecrets
   ```
   Headers include `Accept: application/json` and, for personas that define one,
   `X-ADP-App-Id: com.amazon.kindle` (the iOS persona sends no such header; see
   "Client personas") with an empty body. The endpoint returns `200 OK` (`{}`),
   which triggers the service to queue account secret delivery.
2. Query `GET https://todo-ta-g7g.amazon.com/FionaTodoListProxy/getItems` with
   an ADP signature.
3. Locate the `<item>` element where `type="ACSR"` and `action="SET"`.
4. Extract the comma-separated string from the child `<value>` element.
5. Save the parsed secrets into the local account configuration under `account_secrets`
   (comma-split, deduplicated, order preserved).
6. Send an acknowledgment via:
   ```text
   GET https://todo-ta-g7g.amazon.com/FionaTodoListProxy/removeItems?type=ACSR&action=SET&key=<key>&complete_status=COMPLETED
   ```

## 9. Request the delivery manifest

Send a signed `GET` to:

```text
https://kindle-digital-delivery.amazon.com/delivery/manifest/kindle.ebook/{asin}
```

Use a fresh UUID correlation ID, `Accept: application/json`, and:

```text
X-Amzn-Accept-Type: application/x.amzn.digital.deliverymanifest@1.0
```

The JSON response identifies the content and lists resources. Each resource can
include its ID, type, requirement (`Required`, `Preferred`, or deferred), size,
and endpoint URL. Typical observed resource types include the main KFX payload,
metadata, attachable resources, a DRM voucher, and user-annotation data.

User-annotation resources are not downloaded. `--required-only` excludes
resources that are neither required nor preferred.

## 10. Download the voucher and KFX components

All resource requests retain the manifest's correlation ID and receive fresh
ADP signatures because the complete path and query are signed.

For the DRM voucher, append `supportedVoucherVersions` using the version list
implemented by the compatible desktop client and send:

```text
Accept: application/x-com.amazon.drm.Voucher@1.0
```

Other resource endpoints return KFX component media, observed as
`application/x-kfx-ebook`. URLs can contain expiring AWS query credentials and
must never be logged or shared.

Each response is streamed to a `.part` file and atomically renamed after a
successful transfer. The manifest and account config use the same atomic-write
principle. Interrupted partial files are removed.

## 11. Package KFX-ZIP without changing content

KFX delivery commonly consists of multiple files. Following the KFX-ZIP
convention introduced by John Howell's KFX Input calibre plugin, `kindl` creates
a flat, uncompressed ZIP archive with a `.kfx-zip` extension. It includes the
AZW8/AZW9 components and voucher, renaming a suffixless voucher entry to end in
`.voucher` for compatibility.

Packaging is not decryption. File bytes are copied unchanged, and DRM remains.

## Captured but nonessential traffic

The source capture also contained normal browser assets, sign-in forms,
telemetry, crash reporting, collection synchronization, todo-item polling,
sidecar annotations, and device logs. The cleaned HAR retains request metadata
and safe schemas where reliable sanitization is possible. Browser HTML,
JavaScript, binary assets, downloaded KFX content, vouchers, and opaque device
logs are omitted because they may contain secrets, personal state, copyrighted
content, or unstable embedded identifiers. None is required by the implemented
login/library/download path.

## Known limitations

- These are private endpoints, not a supported public API.
- The flow is based on one observed desktop-client family and may be version
  dependent.
- Only the `us`, `jp`, and `fr` regions are implemented. Other Amazon sites need
  their own association handle and identity host, which have not been verified.
- The library request is capped at 1000 items because that is the observed and
  implemented range; no additional pagination contract has been established.
- A successful download does not imply that third-party software can open the
  encrypted files.
- HTTP success and schema compatibility can change without a `kindl` release.
