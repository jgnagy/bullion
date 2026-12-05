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
  end

  describe "with an ML-DSA account key" do
    it_behaves_like "a usable PQC account key", "ML-DSA-65"
  end

  describe "with an SLH-DSA account key" do
    it_behaves_like "a usable PQC account key", "SLH-DSA-SHA2-128s"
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
