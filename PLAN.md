# Plan: validate CSRs with post-quantum subject keys

## Problem

`Bullion::Helpers::Acme#acme_csr_valid?` verifies every order CSR with
`csr.verify(csr.public_key)`. For a CSR whose `subjectPublicKeyInfo` carries
an ML-KEM key, Ruby's OpenSSL raises
`OpenSSL::X509::RequestError: wrong public key type`, which escapes the
finalize handler as a 500.

The relevant runtime is the repository's Ruby 4.0.9 with OpenSSL 3.5.5 and
openssl gem 4.0.2 (the gemspec allows openssl >= 3.0, < 5.0). PQC key support
is provider-dependent, so behaviour differs across that range. Two cases
matter:

- **Signature-capable PQC keys** — ML-DSA-44/65/87 and all SLH-DSA parameter
  sets can produce a self-signed PKCS#10 request. Whether
  `X509::Request#verify` handles them correctly varies with the OpenSSL
  library and openssl gem version. This repository must not depend on that:
  the certificate authority's CSR check is a security boundary.
- **Encryption-only PQC keys** — ML-KEM-512/768/1024 are KEMs and cannot sign.
  A CSR with an ML-KEM subject key can never be a valid self-signed request,
  so it must be rejected explicitly rather than handed to OpenSSL.

## Design decision

Classify the CSR by the algorithm OID in the subject's `SubjectPublicKeyInfo`
at the ASN.1 level, then choose one of three paths:

1. **Classical keys (RSA, EC, Ed25519/Ed448, everything previously supported)**
   keep the existing `csr.verify(csr.public_key)` call unchanged. Their
   success/failure behaviour and HTTP status are untouched.

2. **Signature-capable PQC keys (ML-DSA, SLH-DSA)** are verified directly
   against the signed bytes, without `X509::Request#verify`:

   - A PKCS#10 request is
     `SEQUENCE { CertificationRequestInfo, signatureAlgorithm, signature }`.
     The signature covers the DER of the first child, the
     `CertificationRequestInfo` (CRI).
   - Reconstruct the CRI DER from the parsed request. PKCS#10 requires DER,
     so decoding and re-encoding the first child reproduces the signed bytes.
   - Require the `signatureAlgorithm` OID to equal the subject key algorithm
     OID and require both `AlgorithmIdentifier`s to omit parameters. ML-DSA
     and SLH-DSA use the same OID for the key and its signature, and reject a
     different parameter set; this check prevents a CSR from claiming one
     PQC key while carrying a signature from another algorithm.
   - Verify with `csr.public_key.verify(nil, signature, cri_der)`. ML-DSA and
     SLH-DSA are pure signature schemes: OpenSSL is given no digest, matching
     the digest-less signing path already used for PQC CA keys.
   - A failed verification is a bad CSR, exactly as a failed classical
     verification is today.

3. **Non-signing keys (ML-KEM and any other key that cannot sign)** are
   rejected before verification. Detection uses the ML-KEM and XDH OIDs;
   the helper raises a new `Bullion::Acme::Errors::UnsupportedCsrKey` (a
   `BadCsr` subclass, so the ACME problem type stays `badCSR`) with a detail
   explaining that the subject key cannot sign the request and that a
   signature-capable key is required. The finalize route maps that error to
   a **400** `application/problem+json` response. If OpenSSL cannot use a
   classical subject key to verify the request at all (for example an RSA
   key paired with a PQC signature algorithm), the helper fails closed with
   a plain `BadCsr` carrying an accurate detail; ordinary classical CSR
   failures keep their existing 422 status.

The ASN.1-level check is deliberately limited to PQC subject keys. It is
the only way to validate those requests across the supported OpenSSL range
without weakening the check, and it leaves the established classical
success and ordinary failure paths unchanged. A classical key/algorithm
combination that OpenSSL cannot verify now fails closed as a bad CSR
instead of escaping as a 500.

## Algorithm OIDs

- ML-DSA: 2.16.840.1.101.3.4.3.17, .18, .19
- SLH-DSA: 2.16.840.1.101.3.4.3.20 through .31 (SHA2 and SHAKE variants)
- ML-KEM: 2.16.840.1.101.3.4.4.1, .2, .3

## Implementation

- `lib/bullion/acme/error.rb`: add `UnsupportedCsrKey < BadCsr`.
- `lib/bullion/helpers/ssl.rb`: add CSR signature verification helpers:
  subject key OID extraction, PQC classification, CRI reconstruction,
  signature-algorithm matching, and the ML-KEM/non-signing rejection.
- `lib/bullion/helpers/acme.rb`: replace the direct `csr.verify` call with
  the new helper.
- `lib/bullion/services/ca.rb`: map `UnsupportedCsrKey` to a 400 problem
  response before the generic ACME error rescue.
- `README.md`: document the PQC CSR validation behaviour briefly.

## Tests

Add `spec/bullion/helpers/ssl_csr_signature_validation_spec.rb` using real
OpenSSL keys (no mocks):

- a valid ML-DSA-65 self-signed CSR verifies;
- a valid SLH-DSA self-signed CSR verifies;
- a tampered ML-DSA-65 signature fails;
- a CSR whose signature algorithm does not match its PQC subject key fails;
- an ML-KEM CSR is rejected with the explanatory unsupported-key error;
- an X25519 CSR is rejected the same way;
- RSA, EC, and Ed25519 CSRs still verify.

Add a finalize endpoint example to the existing CA request spec for the
ML-KEM 400 `badCSR` problem response.

## Gates

- `bundle exec rake unit`
- `bundle exec rubocop`
- `bundle exec rake yard`
