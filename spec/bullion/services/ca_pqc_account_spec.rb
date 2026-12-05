# frozen_string_literal: true

RSpec.describe Bullion::Services::CA do
  include BullionTest::Helpers

  def app
    described_class
  end

  let(:account_email) { "pqc-account@example.com" }

  def pqc_jws_body(key:, algorithm:, payload:, protected_extra: {})
    protected_header = { typ: "JWT", alg: algorithm }.merge(protected_extra)
    encoded_protected = acme_base64(protected_header.to_json)
    encoded_payload = payload.nil? ? "" : acme_base64(payload.to_json)
    signature_data = "#{encoded_protected}.#{encoded_payload}"

    {
      protected: encoded_protected,
      payload: encoded_payload,
      signature: pqc_acme_sign(key, signature_data)
    }.to_json
  end

  def create_account(public_key)
    Bullion::Models::Account.create!(
      tos_agreed: true,
      contacts: ["mailto:#{account_email}"],
      public_key:
    )
  end

  def fresh_nonce
    get "/nonces"
    last_response.headers["Replay-Nonce"]
  end

  shared_examples "a usable PQC account key" do |pqc_algorithm|
    let(:algorithm) { pqc_algorithm }
    let(:account_key) { pqc_key(pqc_algorithm) }
    let(:account_jwk) { pqc_public_key_hash(account_key, pqc_algorithm) }

    before do
      unless pqc_key_available?(pqc_algorithm)
        skip("#{OpenSSL::OPENSSL_VERSION} cannot generate #{pqc_algorithm}; " \
             "PQC account keys need OpenSSL 3.5 or newer")
      end
    end

    it "registers an account" do
      body = pqc_jws_body(
        key: account_key,
        algorithm:,
        payload: { contact: ["mailto:#{account_email}"] },
        protected_extra: { jwk: account_jwk }
      )

      post "/accounts", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response).to be_created
      expect(last_response.headers["Content-Type"]).to eq("application/json")
      expect(last_response.headers["Location"]).to match(%r{^http://.+/accounts/[0-9]+$})

      parsed_body = JSON.parse(last_response.body)
      expect(parsed_body["status"]).to eq("valid")
      expect(parsed_body["contact"]).to eq(["mailto:#{account_email}"])
      expect(Bullion::Models::Account.where(public_key: account_jwk)).to exist
    end

    it "verifies a kid-authenticated request with an empty payload" do
      account = Bullion::Models::Account.create!(
        tos_agreed: true,
        contacts: ["mailto:#{account_email}"],
        public_key: account_jwk
      )

      get "/nonces"
      nonce = last_response.headers["Replay-Nonce"]

      body = pqc_jws_body(
        key: account_key,
        algorithm:,
        payload: nil,
        protected_extra: {
          kid: "http://example.org/accounts/#{account.id}",
          nonce:,
          url: "/accounts/#{account.id}"
        }
      )

      post "/accounts/#{account.id}", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response).to be_ok
      expect(JSON.parse(last_response.body)["status"]).to eq("valid")
    end

    it "rejects a JWS signed by a different key" do
      other_key = pqc_key(pqc_algorithm)
      body = pqc_jws_body(
        key: other_key,
        algorithm:,
        payload: { contact: ["mailto:#{account_email}"] },
        protected_extra: { jwk: account_jwk }
      )

      post "/accounts", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response.status).to eq(400)
      expect(last_response.headers["Content-Type"]).to eq("application/problem+json")
      expect(JSON.parse(last_response.body)["type"]).to eq(
        "urn:ietf:params:acme:error:malformed"
      )
    end

    it "rejects a JWS whose header algorithm disagrees with the JWK" do
      body = pqc_jws_body(
        key: account_key,
        algorithm: "ML-DSA-44",
        payload: { contact: ["mailto:#{account_email}"] },
        protected_extra: { jwk: account_jwk }
      )

      post "/accounts", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response.status).to eq(400)
      expect(last_response.headers["Content-Type"]).to eq("application/problem+json")

      parsed_body = JSON.parse(last_response.body)
      expect(parsed_body["type"]).to eq("urn:ietf:params:acme:error:badPublicKey")
      expect(parsed_body["detail"]).to include("does not match")
    end

    it "rejects a JWS without an alg header" do
      protected_header = { typ: "JWT", jwk: account_jwk }.to_json
      encoded_payload = acme_base64({ contact: ["mailto:#{account_email}"] }.to_json)

      body = {
        protected: acme_base64(protected_header),
        payload: encoded_payload,
        signature: acme_base64("dummy signature")
      }.to_json

      post "/accounts", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response.status).to eq(400)
      expect(JSON.parse(last_response.body)["type"]).to eq(
        "urn:ietf:params:acme:error:malformed"
      )
    end

    it "rejects a JWS whose signature is not base64url" do
      protected_header = {
        typ: "JWT",
        alg: algorithm,
        jwk: account_jwk
      }.to_json
      encoded_payload = acme_base64({ contact: ["mailto:#{account_email}"] }.to_json)

      body = {
        protected: acme_base64(protected_header),
        payload: encoded_payload,
        signature: "!!!not-base64!!!"
      }.to_json

      post "/accounts", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response.status).to eq(400)
      expect(JSON.parse(last_response.body)["type"]).to eq(
        "urn:ietf:params:acme:error:malformed"
      )
    end

    it "rejects a kid-authenticated empty-payload JWS signed by a different key" do
      account = create_account(account_jwk)
      nonce = fresh_nonce
      other_key = pqc_key(pqc_algorithm)
      body = pqc_jws_body(
        key: other_key,
        algorithm:,
        payload: nil,
        protected_extra: {
          kid: "http://example.org/accounts/#{account.id}",
          nonce:,
          url: "/orders/1"
        }
      )

      post "/orders/1", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response.status).to eq(400)
      expect(JSON.parse(last_response.body)["type"]).to eq(
        "urn:ietf:params:acme:error:malformed"
      )
    end

    it "rejects a kid request whose header algorithm disagrees with the stored JWK" do
      account = create_account(account_jwk)
      nonce = fresh_nonce
      body = pqc_jws_body(
        key: account_key,
        algorithm: "ML-DSA-44",
        payload: nil,
        protected_extra: {
          kid: "http://example.org/accounts/#{account.id}",
          nonce:,
          url: "/orders/1"
        }
      )

      post "/orders/1", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response.status).to eq(400)
      parsed_body = JSON.parse(last_response.body)
      expect(parsed_body["type"]).to eq("urn:ietf:params:acme:error:badPublicKey")
      expect(parsed_body["detail"]).to include("does not match")
    end

    it "does not persist an AKP priv member supplied at registration" do
      jwk_with_priv = account_jwk.merge("priv" => acme_base64("p" * 32))
      body = pqc_jws_body(
        key: account_key,
        algorithm:,
        payload: { contact: ["mailto:#{account_email}"] },
        protected_extra: { jwk: jwk_with_priv }
      )

      post "/accounts", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response).to be_created
      account = Bullion::Models::Account.where(public_key: account_jwk).first
      expect(account).to be_present
      expect(account.public_key).not_to have_key("priv")
    end
  end

  describe "with an ML-DSA account key" do
    it_behaves_like "a usable PQC account key", "ML-DSA-65"
  end

  describe "with an SLH-DSA account key" do
    it_behaves_like "a usable PQC account key", "SLH-DSA-SHA2-128s"
  end

  describe "with a classical account key and a PQC header algorithm" do
    it "returns a malformed problem instead of a server error" do
      ec_key = ecdsa_key
      account = create_account(ecdsa_public_key_hash(ec_key))
      nonce = fresh_nonce
      protected_header = {
        typ: "JWT",
        alg: "ML-DSA-65",
        kid: "http://example.org/accounts/#{account.id}",
        nonce:,
        url: "/orders/1"
      }.to_json

      body = {
        protected: acme_base64(protected_header),
        payload: "",
        signature: acme_base64("not a PQC signature")
      }.to_json

      post "/orders/1", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response.status).to eq(400)
      expect(last_response.headers["Content-Type"]).to eq("application/problem+json")
      expect(JSON.parse(last_response.body)["type"]).to eq(
        "urn:ietf:params:acme:error:malformed"
      )
    end

    it "returns a badPublicKey problem on a payload-bearing request" do
      ec_key = ecdsa_key
      account = create_account(ecdsa_public_key_hash(ec_key))
      nonce = fresh_nonce
      protected_header = {
        typ: "JWT",
        alg: "ML-DSA-65",
        kid: "http://example.org/accounts/#{account.id}",
        nonce:,
        url: "/orders"
      }.to_json
      payload = {
        identifiers: [{ "type" => "dns", "value" => "pqc.test.domain" }]
      }.to_json

      body = {
        protected: acme_base64(protected_header),
        payload: acme_base64(payload),
        signature: acme_base64("not a PQC signature")
      }.to_json

      post "/orders", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response.status).to eq(400)
      expect(JSON.parse(last_response.body)["type"]).to eq(
        "urn:ietf:params:acme:error:badPublicKey"
      )
    end
  end

  describe "when JWS verification fails on previously unguarded routes" do
    let(:ec_key) { ecdsa_key }
    let(:account) { create_account(ecdsa_public_key_hash(ec_key)) }

    %w[/accounts/:id /accounts/:id/orders /certificates/:id].each do |template|
      it "returns a problem document for #{template}" do
        nonce = fresh_nonce
        path = template.gsub(":id", account.id.to_s)
        protected_header = {
          typ: "JWT",
          alg: "ML-DSA-65",
          kid: "http://example.org/accounts/#{account.id}",
          nonce:,
          url: path
        }.to_json

        body = {
          protected: acme_base64(protected_header),
          payload: "",
          signature: acme_base64("not a PQC signature")
        }.to_json

        post path, body, { "CONTENT_TYPE" => "application/jose+json" }

        expect(last_response.status).to eq(400)
        expect(last_response.headers["Content-Type"]).to eq("application/problem+json")
        expect(JSON.parse(last_response.body)["type"]).to eq(
          "urn:ietf:params:acme:error:malformed"
        )
      end
    end
  end

  describe "with an ML-KEM account key" do
    it "rejects it with a badPublicKey problem response" do
      jwk = {
        "kty" => "AKP",
        "alg" => "ML-KEM-768",
        "pub" => acme_base64("a" * 1184)
      }
      protected_header = {
        typ: "JWT",
        alg: "ML-KEM-768",
        jwk:
      }.to_json
      encoded_protected = acme_base64(protected_header)
      encoded_payload = acme_base64({ contact: ["mailto:#{account_email}"] }.to_json)

      body = {
        protected: encoded_protected,
        payload: encoded_payload,
        signature: acme_base64("not a signature")
      }.to_json

      post "/accounts", body, { "CONTENT_TYPE" => "application/jose+json" }

      expect(last_response.status).to eq(400)
      expect(last_response.headers["Content-Type"]).to eq("application/problem+json")

      parsed_body = JSON.parse(last_response.body)
      expect(parsed_body["type"]).to eq("urn:ietf:params:acme:error:badPublicKey")
      expect(parsed_body["detail"]).to include("ML-KEM-768")
      expect(parsed_body["detail"]).to include("cannot sign")
    end
  end
end
