# Webhook Relay Charm

A Juju Charm for deploying the webhook-relay service, a Server-Sent Events (SSE) webhook relay server implemented in Rust.

## Features

- **Three operational modes:**
  - **server**: Acts as a relay server accepting webhook POST requests and broadcasting them via SSE
  - **client**: Acts as a relay client connecting to a webhook server
  - **hybrid**: Runs the server and the client on the same unit at the same time
  
- **Security features:**
  - HMAC signature validation (X-Hub-Signature, X-Gitlab-Token, X-Line-Signature)
  - Asymmetric encryption with RSA public/private keys
  - Channel-based message broadcasting

- **Operational features:**
  - Automatic channel cleanup
  - Heartbeat/ping mechanism
  - Configurable ping intervals

## Usage

### Deploy in server mode (server)

```bash
# Generate a channel ID (40-character SHA1 hash)
CHANNEL_ID=$(uuidgen | sha1sum | awk '{print $1}')

juju deploy webhook-relay
juju config webhook-relay mode=server
juju config webhook-relay port=3000
juju config webhook-relay channel0="$CHANNEL_ID"
juju config webhook-relay secret0="your-secret-key-for-channel-0"
juju config webhook-relay key0="$(cat public_key_0.pem)"

# Your webhook URL will be: http://server:3000/$CHANNEL_ID
echo "Webhook URL: http://your-server:3000/$CHANNEL_ID"
```

### Deploy in client mode (client)

```bash
juju deploy webhook-relay relay-client
juju config relay-client mode=client
juju config relay-client url="http://webhook-server:3000/channel-id"
juju config relay-client key="$(cat private_key.pem)"
```

### Deploy in hybrid mode (server and client on one unit)

```bash
juju deploy webhook-relay relay-hybrid
juju config relay-hybrid mode=hybrid
# Server half
juju config relay-hybrid channel0="$CHANNEL_ID" secret0="..." key0="$(cat public_key_0.pem)"
# Client half, pointing at an upstream relay (not this unit)
juju config relay-hybrid url="http://upstream:3000/channel-id" key="$(cat private_key.pem)"
juju expose relay-hybrid
```

Hybrid mode validates both option sets together; if either is invalid the unit is
blocked and neither service is started. A client `url` that points at the unit's own
server is rejected to prevent a relay loop (best-effort check).

### Services and ports

Each component runs as its own systemd service: `webhook-relay-server.service` and
`webhook-relay-client.service`. Units deployed by earlier revisions used a single
`webhook-relay.service`; the charm migrates them automatically on upgrade or config
change. Update anything external that references the old unit name.

The configured `port` is opened (so `juju expose` works) whenever the server runs,
i.e. in `server` and `hybrid` modes.

## Configuration

### Common options

- `mode`: Operation mode - `server` (relay server), `client` (relay client) or `hybrid` (both)

### Server mode options

- `host`: Host address to bind (default: "0.0.0.0")
- `port`: Port to bind (default: 3000)
- `auth-user`: Admin username for /admin endpoint (default: "admin")
- `auth-pass`: Admin password for /admin endpoint. When empty (default), /admin is disabled.
- `public-path`: Public path prefix for the application
- `base-path`: Base path for webhook relay endpoints
- `ping-interval-ms`: Ping interval in milliseconds (default: 7500)
- `max-body-bytes`: Maximum webhook request body size in bytes; larger requests get 413 (default: 26214400, i.e. 25 MiB)
- `max-connections`: Maximum number of concurrent connections, including SSE subscribers (default: 0, no explicit limit)
- `channel0`-`channel9`: Channel IDs (40-char hex SHA1) used as webhook URL paths (per channel)
- `secret0`-`secret9`: Secret keys for signature validation (per channel)
- `key0`-`key9`: RSA public keys for encryption (per channel, PEM format)

### Client mode options

- `url`: SSE endpoint URL to connect to (required)
- `forward`: HTTP POST URL to forward webhook payloads (optional). If specified, decrypted webhook payloads will be POSTed to this URL instead of stdout. Ping events are never forwarded.
- `key`: RSA private key for decryption (PEM format). When set, relayd only accepts encrypted events and rejects plaintext ones, so the channel must have a matching public key (`keyN`) on the server.

#### Proxy support

In `client` and `hybrid` modes, the charm automatically propagates non-empty Juju model proxy settings (`juju-http-proxy`, `juju-https-proxy`, `juju-no-proxy`, exposed to hooks as `JUJU_CHARM_HTTP_PROXY`, `JUJU_CHARM_HTTPS_PROXY`, and `JUJU_CHARM_NO_PROXY`) to `webhook-relay-client.service` as `http_proxy`, `https_proxy`, and `no_proxy`. No extra charm configuration is required when the model defines egress proxies.

## Channel Configuration

The server mode supports up to 10 channels (0-9), each with its own:
- **Channel ID**: 40-character hexadecimal SHA1 hash used as the webhook URL path
- **Secret key**: For HMAC signature validation
- **Public key**: For RSA encryption (optional)

### Generating Channel IDs

Channel IDs should be 40-character hexadecimal strings (SHA1 format):

```bash
# Using uuidgen and sha1sum
CHANNEL_ID=$(uuidgen | sha1sum | awk '{print $1}')

# Or using openssl
CHANNEL_ID=$(openssl rand -hex 20)

# Or using any unique identifier hashed with SHA1
echo "my-unique-channel-name" | sha1sum | awk '{print $1}'
```

### Example: Configuring Multiple Channels

```bash
# Channel 0 for GitHub webhooks
GITHUB_CHANNEL=$(uuidgen | sha1sum | awk '{print $1}')
juju config webhook-relay channel0="$GITHUB_CHANNEL"
juju config webhook-relay secret0="github-webhook-secret"
juju config webhook-relay key0="$(cat github_public_key.pem)"
echo "GitHub webhook URL: http://your-server:3000/$GITHUB_CHANNEL"

# Channel 1 for GitLab webhooks
GITLAB_CHANNEL=$(uuidgen | sha1sum | awk '{print $1}')
juju config webhook-relay channel1="$GITLAB_CHANNEL"
juju config webhook-relay secret1="gitlab-webhook-token"
juju config webhook-relay key1="$(cat gitlab_public_key.pem)"
echo "GitLab webhook URL: http://your-server:3000/$GITLAB_CHANNEL"
```

### Webhook URL Format

Once configured, webhook providers should send POST requests to:

```
http(s)://your-server:port/{channel}
```

Where `{channel}` is the 40-character hex string configured for that channel.

## Signature Validation

The webhook server validates incoming requests using these headers:

- `X-Hub-Signature`: GitHub-style HMAC-SHA1 signature
- `X-Gitlab-Token`: GitLab token validation
- `X-Line-Signature`: LINE HMAC-SHA256 signature

## Encryption

When a public key is configured for a channel:
1. Messages are encrypted using AES-256-GCM with a random symmetric key
2. The symmetric key is encrypted with the RSA public key
3. Clients with the corresponding private key can decrypt messages

## Development

### Building the charm

```bash
# Build Rust binaries
cargo build --release

# Copy binaries to charm
mkdir -p charm/bin
cp target/release/webhook-relay charm/bin/
cp target/release/relayd charm/bin/

# Pack the charm
cd charm
charmcraft pack
```

### Running tests

```bash
cd charm
python -m pytest tests/
```

## CI/CD

This charm includes GitHub Actions workflows for:
- **Testing & Edge Publishing (`test.yaml`)**: Runs linting, unit tests, Rust builds, charm packing, integration tests, and functional tests. On pushes to `main`, automatically uploads and releases the tested charm artifact to the `edge` channel once all tests pass.
- **Channel Promotion & Release Publishing (`publish.yaml`)**: Promotes a specified Charmhub `revision` to `edge`/`beta`/`candidate`/`stable` via `workflow_dispatch`, or builds and publishes from source on `v*` tag pushes (or `workflow_dispatch` with an empty `revision`).

### Setting up Charmhub publishing

1. Generate Charmhub credentials:
   ```bash
   charmcraft login --export charmcraft-auth.txt
   ```

2. Add the credentials as a GitHub secret named `CHARMCRAFT_AUTH`

3. Push a tag to trigger publishing:
   ```bash
   git tag v1.0.0
   git push origin v1.0.0
   ```

## License

MIT License - Copyright (c) 2026 Shih-Yuan Lee (FourDollars)
