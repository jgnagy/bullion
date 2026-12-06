<img src=".images/logo.png" alt="Bullion logo" title="Bullion" align="right" height="60" />

# Bullion

Bullion is an [ACMEv2](https://tools.ietf.org/html/rfc8555)-compatible Certificate Authority (just like [Let's Encrypt](https://letsencrypt.org/)). Bullion makes it easy to leverage open standards for provisioning certificates for internal sites and services. Things like [cert-manager](https://cert-manager.io/), [certbot](https://certbot.eff.org/), and many other technologies work great with Let's Encrypt for _external_ hostnames, but for private domains and servers that aren't Internet accessible, there are few easy options.

Bullion installs easily (both as a ruby gem or a Docker image) and works with either [SQLite3](https://sqlite.org/index.html) for very small sites (where HA and high-throughput isn't a concern) or with [MariaDB](https://mariadb.org/)/[MySQL](https://www.mysql.com/) for production deployments.

The goal of the Bullion project is to make running a scalable, internal ACMEv2 CA easy. Either make a custom root CA certificate or give Bullion a signed intermediary to use in simple, compatible PEM format and you're up and running.

## Why not use...

* Let's Encrypt? Let's Encrypt is a **fantastic** service and has help make securing communication over the Internet easy and free. That said, for internal (e.g., _inside_ the firewall) communication, it isn't particularly useful.

* [Boulder](https://github.com/letsencrypt/boulder)? Let's Encrypt's Boulder is the code used by Let's Encrypt to run their public service. It is, of course, fantastic software. That said, it is a pretty complex architecture consisting of many components. It is built to scale to the needs of a huge number of public users. Per [the Boulder documentation](https://github.com/letsencrypt/boulder#production), "often Boulder is not the right fit for organizations that are evaluating it for production usage". It may meet your needs, but it is probably both overkill and more difficult to get up and running than you'll need.

* [cfssl](https://github.com/cloudflare/cfssl)? The "cfssl" project is a great tool for running a tiny CA for manually managing certs. It is certainly easier than using OpenSSL directly. While it offers an API, it isn't an ACME-compliant API and has less integration with things like Kubernetes. While I'm a fan of the project but it didn't meet my needs with creating certificates through automation and at the scale I need.

* [step-ca](https://smallstep.com/blog/private-acme-server/)? The step-ca project is a well-documented and robust CA and includes nearly all the features of Bullion. It really is wonderful, but the project takes on more than the goal of managing the provisioning of certificates via the ACME protocol. While there's no strong argument against using step-ca, it might be more complicated to setup and manage than Bullion for your scenario.

## Usage

### Prerequisites

Before running Bullion, you need a CA key pair. Bullion requires two PEM files:

- **`tls.key`** — An encrypted private key (RSA, ECDSA, EdDSA, ML-DSA, or SLH-DSA) for signing certificates. Bullion supports encrypted PEM keys using AES-128-CBC. The key must be encrypted with the passphrase given in `CA_SECRET` (see [CA Secret](#ca-secret)).
- **`tls.crt`** — The corresponding public certificate. If Bullion is an intermediate CA, include the root CA's certificate in this file as well (certificate chain order: intermediate first, then root).

You can generate these with OpenSSL. For example, a self-signed root CA:

```bash
# Generate an encrypted RSA private key
openssl genrsa -aes128 -out tls.key 4096

# Create a self-signed root certificate (5 years)
openssl req -x509 -new -key tls.key -sha256 -days 1825 \
  -out tls.crt -subj "/DC=example/DC=com/CN=Bullion Root CA"
```

For production, you'll typically want an intermediate CA signed by your organization's root CA. Provide the intermediate certificate and its private key to Bullion, and include the root CA certificate in `tls.crt` so clients receive the full chain.

Leaf certificate keys do not have to use the CA key's algorithm. CSRs may carry RSA, ECDSA, Ed25519, ML-DSA, or SLH-DSA subject keys, and Bullion verifies the CSR's self-signature before issuing a certificate. ML-DSA and SLH-DSA signatures are checked directly against the PKCS#10 `CertificationRequestInfo` so validation works across the supported OpenSSL versions. ML-KEM is encryption-only and cannot sign a CSR: a request whose subject key is ML-KEM is refused with a `badCSR` problem response instead of being accepted or reported as a server error.

### Running with Docker

The quickest way to run Bullion is with the official Docker image:

```bash
docker run -d \
  --name bullion \
  -p 9292:9292 \
  -v /path/to/ssl:/ssl:ro \
  -v /path/to/data:/data \
  -e CA_DIR=/ssl \
  -e CA_SECRET=your-key-password \
  -e CA_DOMAINS=example.com \
  -e DATABASE_URL=sqlite3:/data/bullion.db \
  jgnagy/bullion:latest
```

This starts Bullion on port 9292 with:

- CA key pair mounted from `/path/to/ssl` (containing `tls.key` and `tls.crt`)
- SQLite database persisted at `/path/to/data/bullion.db`
- Certificate signing restricted to `example.com` and its subdomains

Verify it's running:

```bash
curl http://localhost:9292/ping
# {"status":"up"}
```

For MySQL/MariaDB, use a `trilogy://` connection URL instead:

```bash
-e DATABASE_URL=trilogy://user:password@mariadb:3306/bullion
```

### Running as a Gem

Install the gem:

```bash
gem install bullion
```

Bullion is a Rack application served by [Puma](https://puma.io/). After installing the gem, you'll need a `config.ru` and a `config/puma.rb` configuration file. The simplest approach is to create a working directory with your CA key pair and a minimal Rack config:

```bash
mkdir bullion-server && cd bullion-server

# Place your CA key pair here
cp /path/to/tls.key .
cp /path/to/tls.crt

# Create a minimal config.ru
cat > config.ru <<'RUBY'
# frozen_string_literal: true

require "bullion"
Bullion.validate_config!

require "prometheus/middleware/collector"
require "prometheus/middleware/exporter"

use Rack::ShowExceptions
use Rack::Deflater
use Prometheus::Middleware::Collector
use Prometheus::Middleware::Exporter

mappings = {
  "/ping" => Bullion::Services::Ping.new,
  "/acme" => Bullion::Services::CA.new
}

run Rack::URLMap.new(mappings)
RUBY

# Run database migrations
DATABASE_URL=sqlite3:./bullion.db bullion-exec rake db:migrate

# Start the server
CA_DIR=. CA_SECRET=your-key-password CA_DOMAINS=example.com \
  DATABASE_URL=sqlite3:./bullion.db bundle exec puma -C config/puma.rb
```

### Database Setup

Bullion uses ActiveRecord migrations to create its schema. The migrations are included with the gem. Run them before starting the server:

```bash
DATABASE_URL=sqlite3:./bullion.db bundle exec rake db:migrate
```

When using Docker, the included entrypoint handles this automatically on first start. If you're running the gem directly, you may need to run migrations manually after installing the gem.

### Quick Local Demo

For testing or evaluation, the Rakefile includes a `local_demo` task that generates a temporary CA key pair, runs migrations, and starts the server in the foreground:

```bash
git clone https://github.com/jgnagy/bullion.git
cd bullion
bundle install
bundle exec rake local_demo
```

This creates a self-signed root CA and intermediate certificate in `tmp/`, uses an SQLite database in `tmp/db/`, and starts Bullion on port 9292. Press `Ctrl+C` to stop.

### Configuration Options

Whether run locally or via Docker, the following environment variables configure Bullion:

| Environment Variable | Default Value | Description |
| --- | --- | --- |
| `CA_DIR` | `./tmp/` | Path to directory container the public and private key for Bullion. |
| `CA_SECRET` | _None_ | **(Required outside development/test)** Passphrase used to decrypt the encrypted CA private key PEM. Bullion refuses to boot when it is missing. See [CA Secret](#ca-secret). |
| `CA_KEY_PATH` | `$CA_DIR/tls.key` | Private signer key for Bullion. Keep this safe! |
| `CA_CERT_PATH` | `$CA_DIR/tls.crt` | Public cert for Bullion. If Bullion is an intermediate CA, you'll want to include the root CA's public cert in this file as well the signed cert for Bullion. |
| `CA_DOMAINS` | `example.com` | A comma-delimited list of domains for which Bullion will sign certificate requests. Subdomains are automatically allowed. Certificates containing other domains will be rejected. |
| `CA_SIGNING_DIGEST` | `auto` | Signing digest for the certificates Bullion issues. `auto` picks it from the CA key type; `sha256`, `sha384`, `sha512`, and `none` override the selection. See [CA Signing Digest](#ca-signing-digest). |
| `CERT_VALIDITY_DURATION` | `7776000` | How long should issued certs be valid (in seconds)? Default is 90 days. |
| `DATABASE_URL` | _None_ | **(Required)** A shorthand for telling Bullion how to connect to a database. Acceptable URLs will either begin with `sqlite3:` or [`trilogy://`](https://github.com/trilogy-libraries/trilogy/tree/main/contrib/ruby). ActiveRecord connection options may be passed as query parameters, e.g. `trilogy://user:pass@host:3306/bullion?max_connections=25&checkout_timeout=5`. MySQL/MariaDB connections default to the `utf8mb4` charset; the legacy `sjis`, `cp932`, `big5`, `gbk` and `gb18030` charsets are not supported by Trilogy 2.13.2 and raise `ArgumentError` if requested. |
| `DNS01_NAMESERVERS` | _None_ | A comma-delimited list of nameservers to use for resolving [DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge) challenges. Usually you'll want this to be set to your _internal_ nameservers so internal names resolve correctly. When not set, it'll use the host's DNS. |
| `LOG_LEVEL` | `warn` | Log level for Bullion. Supported levels (starting with the noisiest) are debug, info, warn, error, and fatal. |
| `BULLION_PORT` | `9292` | TCP port Bullion will listen on. |
| `THREADS` | `3` | Number of [Puma threads](https://puma.io/puma/file.deployment.html) for processing requests. |
| `WORKERS` | `1` | Number of [Puma workers](https://puma.io/puma/file.deployment.html) to spawn. |
| `RACK_ENV` | `production`* | When run via Docker, the default is `production`, when run via `rake local_demo` it is `development`. Used to tell Bullion if it is run in development mode or for testing. |

Because Bullion serves requests through Puma's [fiber-per-request](https://puma.io/puma/file.deployment.html), each in-flight request leases its own database connection. ActiveRecord's connection pool defaults to 5 connections, so raise `max_connections` on `DATABASE_URL` if you expect more concurrent requests. `checkout_timeout` (default 5 seconds) controls how long a request waits for a connection before failing.

#### CA Secret

`CA_SECRET` is the passphrase that decrypts the CA private key (`tls.key`). Bullion
**refuses to boot** (raising `Bullion::ConfigError`) when `CA_SECRET` is missing or
blank and `RACK_ENV` is anything other than `development` or `test` — there is no
default passphrase in production.

Generate a strong passphrase and keep it in your secret manager:

```bash
openssl rand -base64 48   # e.g. a 64-character random string
```

The CA private key **must be encrypted with that exact passphrase**. Bullion decrypts
encrypted PEM keys with OpenSSL, so AES-128-CBC and AES-256-CBC both work:

```bash
# Generate a new encrypted key
openssl genrsa -aes256 -out tls.key 4096

# Or re-encrypt an existing key with a new passphrase
openssl pkey -aes256 -in tls.key -out tls.key.new
```

Then start Bullion with that same passphrase in the environment:

```bash
export CA_SECRET='<the passphrase you encrypted the key with>'
bundle exec puma -C config/puma.rb
```

In development and test environments (`RACK_ENV=development` or `RACK_ENV=test`),
Bullion falls back to a well-known, development-only passphrase so that the `rake`
demo and test tasks work out of the box; it logs a warning whenever it does so.
That fallback is never used when `RACK_ENV` is `production` — or when `RACK_ENV` is
unset, which is treated as a production-like environment.

#### CA Signing Digest

`CA_SIGNING_DIGEST` controls the digest Bullion's CA uses when it signs issued
certificates. The default, `auto`, selects the digest from the CA key type so
each key signs with a digest sized for its strength:

| CA key | Signing digest |
| --- | --- |
| RSA | SHA-256 |
| ECDSA P-256 (`secp256r1`) | SHA-256 |
| ECDSA P-384 (`secp384r1`) | SHA-384 |
| ECDSA P-521 (`secp521r1`) | SHA-512 |
| Ed25519, Ed448, ML-DSA, SLH-DSA | none — these algorithms take no digest |

An ECDSA key on a curve outside P-256/P-384/P-521 signs with a digest sized to
the curve's group degree: SHA-256 up to 256 bits, SHA-384 up to 384 bits, and
SHA-512 above that.

Setting the variable to `sha256`, `sha384`, `sha512`, or `none` (case-insensitive)
overrides the automatic selection: `sha512`, for example, makes a P-384 CA sign
with `ecdsa-with-SHA512`. An explicit digest is an operator choice, so it can be
weaker than the key: prefer a digest at least as strong as the CA key. `none`
signs without a digest and is refused with a `Bullion::ConfigError` for RSA and
ECDSA keys, which require one, and an explicit digest is refused for digest-less
keys. DSA CA keys are refused because DSA is not permitted for public CAs. An
unrecognized value fails fast at boot with a `Bullion::ConfigError`.

The setting only affects certificates signed after it is changed; certificates
already issued are untouched and do not need to be reissued. The digests used for
ACME protocol operations (key authorization and JWS signatures) are fixed by
those protocols and are not affected by `CA_SIGNING_DIGEST`.

### Post-quantum account keys

Bullion accepts `AKP` ("Algorithm Key Pair") JWKs as ACME account keys. The
`AKP` key type, the base64url `pub` member, and the ML-DSA algorithms are
specified in [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964). SLH-DSA uses
the same AKP serialization from the IETF
[SLH-DSA for JOSE and COSE](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/)
draft. The signature algorithms supported for account authentication are:

| JOSE `alg` | Specification |
| --- | --- |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | RFC 9964 / FIPS 204 |
| `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | SLH-DSA JOSE draft / FIPS 205 |
| `SLH-DSA-SHA2-128f`, `SLH-DSA-SHA2-192s/f`, `SLH-DSA-SHA2-256s/f`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHAKE-192s/f`, `SLH-DSA-SHAKE-256s/f` | FIPS 205 (JOSE registration pending) |

The SLH-DSA JOSE draft currently registers only the 128s parameter sets;
Bullion accepts the full FIPS 205 family using the same AKP serialization.

An AKP JWK carries the raw public key in the base64url `pub` member (never
ASN.1 DER). The `alg` member is required and tells Bullion which
SubjectPublicKeyInfo algorithm to build before verifying the account JWS with
OpenSSL. Bullion stores only the public JWK; an AKP `priv` member sent with a
registration request is ignored and never persisted. RSA, EC, and Ed25519
account keys keep their existing behaviour.

ML-KEM (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) is a key-encapsulation
mechanism and cannot sign a JWS, so Bullion rejects it as an account key with
a `badPublicKey` problem response.

**Runtime requirement:** PQC account keys need an OpenSSL library that
provides the ML-DSA and SLH-DSA algorithms, i.e. OpenSSL **3.5.0 or newer**,
together with the openssl gem range Bullion already requires
(`>= 3.0, < 5.0`). On an older OpenSSL the request is rejected with a clear
`badPublicKey` problem document rather than a server error; classical account
keys are unaffected.

### Post-quantum readiness

Bullion's post-quantum and digest-less support spans CA signing, certificate
requests, and account keys:

- **CA signing keys:** ML-DSA-44/65/87, SLH-DSA, and Ed25519 CA keys are
  supported and sign without a digest, as their algorithms require. RSA and
  ECDSA CA keys remain supported and sign with a digest.
- **Leaf CSRs:** subject keys using ML-DSA or SLH-DSA are accepted, with their
  self-signatures verified at the ASN.1 `CertificationRequestInfo` level and
  exact key and signature algorithm matching. ML-KEM, X25519, and X448 subject
  keys cannot sign a self-signed CSR and are rejected with a `badCSR` problem.
- **Account keys:** RFC 9964 AKP JWKs (ML-DSA, SLH-DSA) are supported for
  account registration and JWS authentication; ML-KEM account keys are
  rejected as unsignable.
- **Requirements:** ML-DSA and SLH-DSA need OpenSSL 3.5 or newer and a matching
  `openssl` gem (`>= 3.0, < 5.0`). An algorithm the runtime cannot provide
  fails closed rather than being accepted.
- **Digest sizing:** the default `auto` setting signs a P-384 CA key with
  SHA-384 and a P-521 with SHA-512; `CA_SIGNING_DIGEST` can override the
  selection (see [CA Signing Digest](#ca-signing-digest)).

### Integrating

Any client that speaks the [ACMEv2](https://tools.ietf.org/html/rfc8555) protocol can be pointed at `/acme/directory` and everything else can be auto-discovered.

Bullion also supports a non-standard directory option `caBundle` (which directs clients to `/acme/cabundle`) that responds with Bullion's PEM-encoded public key. Trusting this should automatically trust certificates signed by Bullion (eliminating browser messages about untrusted/unverified certificates).

### Monitoring

Bullion provides a `/ping` endpoint that should respond with `{ 'status': 'up' }` when Bullion is functional and ready to receive requests.

Prometheus metrics are also scrapable at `/metrics`. This includes typical web request information as well as latencies related to the different Challenge types.

## Development & Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for development setup, testing, style guidelines, and pull request expectations. Guidelines for AI agents and automated tools are in [`AGENTS.md`](AGENTS.md).

## License

The gem is available as open source under the terms of the [MIT License](https://opensource.org/licenses/MIT).
