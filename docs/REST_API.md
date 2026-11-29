# External HTTP REST API

`main` runs an optional HTTP/1.1 TCP listener for web panels and external
integrations. It is separate from the internal WireGuard/UDP transport used for
node enrollment, configuration delivery and remote CLI profiles (`--profile`).

Internal node RPCs are never exposed over HTTP, and node enrollment/delivery
continues to work even when the HTTP listener is disabled. An integration can
issue a node invitation through REST, but the child always consumes it over
WireGuard UDP.

## OpenAPI contract

`GET /api/v1/openapi.json` returns the [OpenAPI 3.1 document](openapi.json)
embedded in the binary (`application/json`).

Fetching the schema requires `Authorization: Bearer YOUR_TOKEN` on every
transport, including `main`'s local owner-only Unix socket (`state/api.sock`).
Missing, invalid or revoked tokens receive `401`.

`cargo docs` generates [openapi.json](openapi.json) directly from the route
definitions and Rust wire types; `cargo docs --check` verifies it is up to
date.

## Configure the listener

`wgfeel install --control main` enables the HTTP listener on `127.0.0.1:9280`
by default (customizable with `--api-port` and `--api-listen-ip`, or through
the interactive menu). The low-level `wgfeel init --control main` command keeps
HTTP disabled unless `--api-port` is passed.

Inspect or change the port locally on `main` (requires local state-owner
permissions; not callable over REST):

```sh
wgfeel api port
wgfeel api port 8081
```

- **Running service**: binds the new port first, persists the setting, then
  closes the old listener. If binding fails, the existing listener and stored
  settings stay unchanged. WireGuard is never restarted or reconfigured.
- **Stopped service**: verifies the port can be bound and saves it for the next
  start.
- **Uncertain disk commit**: reported as an error; run `wgfeel api port` to
  inspect the active setting before retrying.

Pass `--install-dir PATH` for a custom installation or `--state-dir PATH` for a
manually initialized `main` state directory.

## Authentication and requests

Issue an administrator bearer token locally on `main`:

```sh
wgfeel token rotate
```

This prints the new token once and revokes the previous one. `main` stores only
an HMAC-SHA256 verifier, never the raw token. Send the token in the
`Authorization: Bearer ...` header for REST API requests, including device enrollment. Enrollment also requires a single-use device token in its JSON body.

- Loopback requests also require a bearer token; forwarded headers never bypass
  authentication.
- Direct HTTP has no TLS; use the default loopback listener for a local panel
  backend or place a TLS reverse proxy in front for remote access.
- Browser sessions, cookies and CORS are not implemented.

Example HTTP/1.1 request:

```http
GET /api/v1/users HTTP/1.1
Host: localhost:9280
Authorization: Bearer YOUR_TOKEN
Connection: close
```

### Optimistic concurrency and HTTP framing

- Every successful response includes an `ETag` header containing the quoted
  configuration revision (for example `"7"`).
- Administrative configuration changes and token rotation require a matching `If-Match`
  header: missing returns `428`, malformed returns `400`, stale returns `412`.
- `POST /api/v1/node-invitations` does not change the configuration revision.
  `If-Match` is optional; when provided, it is checked at issuance (`400`/`412`)
  without reserving that revision for later enrollment.
- **All `POST` and `PUT` requests**—including empty-body requests such as
  `POST /api/v1/token/rotate` and `POST /api/v1/node-invitations`—must send
  exact `Content-Type: application/json` (`415` otherwise) and `Content-Length`
  (`411` otherwise).
- `POST /api/v1/users/{user}/suspend` and `resume` require the exact two-byte
  body `{}`.
- Requests, headers and connection lifetimes are bounded; rate-limited requests
  receive `429`.

## Endpoints

Full request/response schemas and error codes are in [openapi.json](openapi.json).

| Method & path | Purpose |
| --- | --- |
| `GET /api/v1/openapi.json` | Embedded OpenAPI 3.1 specification |
| `GET /api/v1/identity` | `main`'s node ID and service public key |
| `GET /api/v1/config` | Public desired configuration at the current revision |
| `GET /api/v1/distribution` | Desired and acknowledged revision per node |
| `GET`, `POST /api/v1/users` | List users or create a user and isolated network |
| `GET`, `DELETE /api/v1/users/{user}` | Read or delete a user and its devices |
| `POST /api/v1/users/{user}/suspend`, `resume` | Suspend or resume a user's network (body: `{}`) |
| `GET`, `POST /api/v1/users/{user}/devices` | List or directly provision devices as an administrator |
| `POST /api/v1/users/{user}/device-invitations` | Issue a single-use device invitation as an administrator |
| `POST /api/v1/device-enrollment` | Register a public key with an admin bearer and a single-use device token |
| `GET`, `DELETE /api/v1/users/{user}/devices/{device}` | Read metadata or delete a device |
| `GET /api/v1/users/{user}/device-pairs` | List the desired pairs of device IDs in the user’s network |
| `PUT`, `DELETE /api/v1/users/{user}/device-pairs/{first}/{second}` | Enable or revoke a device pair at the supplied revision |
| `GET /api/v1/users/{user}/devices/{device}/profile-parameters` | Public JSON parameters for the registered device at the revision in `ETag` |
| `GET`, `PUT /api/v1/users/{user}/broadcast` | Read or set the default directed broadcast policy |
| `GET`, `PUT /api/v1/users/{user}/devices/{device}/broadcast` | Read or set a device override |
| `GET`, `POST /api/v1/egresses` | List profiles or atomically import a provider profile, placement and initial user assignments |
| `GET`, `PUT`, `DELETE /api/v1/egresses/{egress}` | Read public metadata, replace the provider config or delete the profile |
| `GET`, `PUT /api/v1/egresses/{egress}/node` | Inspect placement, attach, move or unassign a profile |
| `GET`, `PUT /api/v1/users/{user}/egresses` | List or atomically replace a user's assignments |
| `PUT`, `DELETE /api/v1/users/{user}/egresses/{egress}` | Set or remove one assignment |
| `GET`, `POST /api/v1/gateways` | List registered nodes or register one manually |
| `GET`, `DELETE /api/v1/gateways/{gateway}` | Read or remove a registered node |
| `POST /api/v1/node-invitations` | Issue a one-time child enrollment invitation |
| `POST /api/v1/token/rotate` | Rotate the bearer token (available over REST with the current bearer token; the CLI `wgfeel token rotate` is local-only) |

## Directed broadcast

User creation accepts an optional boolean `broadcast` (default `true`). A device
can override it with `true` or `false`. Omit the device setting or pass `null`
to inherit. PUT requires the `broadcast` key and the current `If-Match`.
A repeated stored value preserves the revision. Changing an explicit value to
inherit changes the revision even if the effective policy stays the same.

A device view includes `addresses` (tunnel IP addresses, empty for catalog-only
devices) and `registration` with `broadcast` and `effective_broadcast`.
A catalog-only device has `registration: null` and its broadcast subresource
returns HTTP 409 with `device_unassigned`.

## Save an external WireGuard profile

Send the contents of a single-peer WireGuard profile in the JSON string `config`
to `POST /api/v1/egresses`. The decoded profile can contain up to 16 KiB.
The optional `name` defaults to the peer endpoint host. A successful import
returns `201` with the generated egress ID and the new configuration revision.

Omit `node` to save the profile unassigned on `main`. To grant initial
access in the import transaction, include an eligible `node` and a `users`
array. Each item contains `user`, explicit CIDRs in `routes` and a DNS
selection. These statements use the revision in `If-Match`. If any item
fails validation, the import leaves the prior configuration intact.

`PUT /api/v1/egresses/{egress}/node` takes `{"node":"entry-b"}` to attach
or move a profile and `{"node":null}` to detach it. HTTP 202 means the
former node must acknowledge withdrawal. Inspect the node resource for
`former_node`, `pending_node` and `withdrawal_generation`. Existing assignments
remain dormant during the handoff.

For example, a single-assignment update uses
`{"routes":["10.40.0.0/16"],"dns":{"mode":"zones","zones":["corp.example"]}}`.
DNS also accepts `{"mode":"none"}` and `{"mode":"default"}`. For an
atomic swap of assignments, PUT the collection with an `egresses` array
whose items also include `egress_id`. Use `[]` to remove every assignment.
Provider keys are write-only. After changing routes or DNS, fetch fresh public parameters and rebuild the
affected profiles on the devices.

## Device enrollment for a panel or external service

1. Create the wgfeel user with `POST /api/v1/users` and record its returned `id` against your backend's authenticated account.
2. Run `wgfeel device add --get-token` and select the owner, or have the backend call `POST /api/v1/users/{user}/device-invitations` with its administrator bearer, the current `If-Match` and a JSON object (use `{}` for the defaults). A supplied `name` fixes the device name in advance. An optional boolean `broadcast` overrides the owner's setting. A 201 response contains `token` and `expires_in_seconds`. Issuing a token leaves the device list and configuration revision unchanged.
3. The device generates its WireGuard key and gives the panel the public key, name and invitation. The **backend** sends the following POST to wgfeel using its administrator bearer. Keep the administrator credential on the backend and redact the enrollment request body from logs.

```http
POST /api/v1/device-enrollment HTTP/1.1
Authorization: Bearer <admin-token>
Content-Type: application/json

{"device_token":"<one-time-token>","name":"Phone","public_key":"<WireGuard public key in base64>"}
```

The HTTP client supplies `Content-Length`. Omit `If-Match` on redemption. The one-time token selects the owner. The request requires `name` when no name was preset, and rejects a conflicting name. Main generates the device ID and assigns tunnel IPs. A 201 response contains its public profile parameters, including `user_id`, `device_id` and `addresses`. The usual device listing also shows its name. [Client setup](DEVICE_PAIRS.md#register-the-device)

Both credentials are required for redemption. Missing or invalid admin authentication returns 401. With valid admin authentication, missing required JSON fields return 400. An unrecognized, expired or used device token returns 401. A device invitation permits one registration and lasts 15 minutes while main runs. Restart, suspension or deletion of the owner invalidates pending tokens. An invalid key or an unavailable home entry leaves the token usable. If the response is lost after registration, the administrator can inspect the device list and export its public parameters.

The backend owns end-user login and checks which account can list, register or remove devices. Administrators can also provision a device directly using `wgfeel device add` or the existing `POST /api/v1/users/{user}/devices` with the admin bearer and current `If-Match`. This direct operation requires only administrator access.

## Device configurations

Every device registration requires the WireGuard public key generated by its
owner. Supply it as a base64 string in `public_key`. A missing or null key
rejects the request before an ID or address is allocated. A reserved
infrastructure key or a public key previously held by main for a legacy
device is also rejected.

An administrator can fetch
`GET /api/v1/users/{user}/devices/{device}/profile-parameters` and give the
JSON response to that device's owner. Its `revision` matches the HTTP `ETag`.
The response identifies the user, network and device and gives the registered
public key, assigned addresses, DNS, MTU and ordered entry peers. Only public
data is included. The owner can build an ordinary entry profile offline with
`wgfeel client profile build --parameters device.params --private-key-file device.key --out device.conf`.
The builder verifies the supplied key against the registration. The device
owner needs only the public parameters and their local private key.

Clients upgrading from the former config export should fetch
`profile-parameters` and build the profile on the device. Both former
`/config` routes return 404. Device listing responses omit `key_source`.

- Each `entry` node serving the user appears as a `[Peer]` section labelled
  with its hostname and ID (or ID alone).
- Alternative addresses are grouped under `# IPv4` and `# IPv6` as commented
  `Endpoint` lines; only the device's assigned home `entry` has `AllowedIPs`
  and `PersistentKeepalive`.
- Set `gateway` when creating a device to choose its home `entry`. The API
  supports this choice only at creation.

## Device pair policy

`GET /api/v1/users/{user}/device-pairs` returns an object with a `pairs`
array. Each item contains two device IDs in sorted order. To enable the pair,
send `PUT /api/v1/users/{user}/device-pairs/{first}/{second}` with an empty
JSON object. To revoke it, send `DELETE` to the same path with an empty body.
Both writes require the current `If-Match` and accept either ID order.
After a lost response, read the pair list and its `ETag` before retrying.
The CLI equivalents are `wgfeel device pair list --user ID`,
`wgfeel device pair add FIRST SECOND --user ID`, and
`wgfeel device pair remove FIRST SECOND --user ID`.

Each device can participate in one pair. Both devices must have externally
held registration keys, assigned entries, and effective permission to send to
each other in the same network. Endpoints verify and retain their separate
end-to-end keys locally. The API accepts only device IDs as pair members.

Upgrade every entry and relay assigned to this network before enabling a pair.
In `GET /api/v1/distribution`, each such node must report
`device_pairs_supported: true` and acknowledge the current revision. A new
pair returns HTTP 409 with `device_pair_capability_pending` while a scoped
node's capability or revision is unconfirmed. A management restart clears
these acknowledgments and the nodes report them again.

Pair policy is present in the network's snapshots after its first activation,
including when its final pair has been revoked. Versions predating pair
support cannot load those snapshots. Use pair-capable binaries on restart
and during rollback. A node added to the network later also remains pending
until it confirms support for pair policy. Revocation is available even while the user is
suspended. The list shows desired policy immediately. A node showing
`pending` in distribution still operates on its last applied revision.

## Register or retire a child node

Normal child onboarding uses `POST /api/v1/node-invitations` and `wgfeel join`.
Manual `POST /api/v1/gateways` registration requires distinct base64
`public_key` (service) and `gateway_public_key` (mesh) values. Public read
responses return those fields as `service_public_key` and `gateway_public_key`.
Gateway identities, including manually supplied tenant keys, must use canonical,
contributory WireGuard public keys. Registration rejects identities recorded
as former server-held device keys. Child enrollment applies the same identity
checks to the service and mesh keys it claims.

`DELETE /api/v1/gateways/{gateway}` retires the child for all users. Before
retiring an `entry`, check that another `entry` with an advertised endpoint
serves each affected user's network. `main` assigns devices whose home was the
retired node to an eligible replacement. Fetch fresh public parameters and rebuild
the affected profiles locally. If a network has no replacement, the public
parameter endpoint returns `409 gateway_unavailable`.

[README](../README.md) · [Getting started](GETTING_STARTED.md) ·
[Command reference](docs.md) · [Architecture](ARCHITECTURE.md) · [Security policy](SECURITY.md)
