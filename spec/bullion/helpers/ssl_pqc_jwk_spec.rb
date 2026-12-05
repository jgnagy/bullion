# frozen_string_literal: true

RSpec.describe(Bullion::Helpers::Ssl) do
  include BullionTest::Helpers

  let(:ssl) do
    Class.new do
      include Bullion::Helpers::Ssl
    end.new
  end

  def require_pqc_support!(algorithm)
    return if pqc_key_available?(algorithm)

    skip("#{OpenSSL::OPENSSL_VERSION} cannot generate #{algorithm}; " \
         "PQC account keys need OpenSSL 3.5 or newer")
  end

  describe "#openssl_compat with an AKP JWK" do
    %w[ML-DSA-65 SLH-DSA-SHA2-128s].each do |algorithm|
      context "with #{algorithm}" do
        before { require_pqc_support!(algorithm) }

        let(:key) { pqc_key(algorithm) }
        let(:jwk) { pqc_public_key_hash(key, algorithm) }

        it "loads an OpenSSL key that verifies the matching signature" do
          public_key = ssl.openssl_compat(jwk)

          expect(public_key).to be_a(OpenSSL::PKey::PKey)
          expect(public_key.verify(nil, key.sign(nil, "acme"), "acme")).to be(true)
          expect(public_key.verify(nil, key.sign(nil, "other"), "acme")).to be(false)
        end
      end
    end

    it "rejects an unknown AKP algorithm with the typed error" do
      jwk = {
        "kty" => "AKP",
        "alg" => "ML-DSA-999",
        "pub" => acme_base64("a" * 1312)
      }

      expect { ssl.openssl_compat(jwk) }
        .to raise_error(
          Bullion::Acme::Errors::UnsupportedPublicKeyAlgorithm,
          /Unsupported AKP algorithm: "ML-DSA-999"/
        )
    end

    it "rejects an AKP JWK without an alg member" do
      jwk = { "kty" => "AKP", "pub" => acme_base64("a" * 1312) }

      expect { ssl.openssl_compat(jwk) }
        .to raise_error(Bullion::Acme::Errors::BadPublicKey, /requires an "alg" member/)
    end

    it "rejects a pub member whose length does not match the algorithm" do
      jwk = {
        "kty" => "AKP",
        "alg" => "ML-DSA-65",
        "pub" => acme_base64("a" * 10)
      }

      expect { ssl.openssl_compat(jwk) }
        .to raise_error(
          Bullion::Acme::Errors::BadPublicKey,
          /expected 1952 bytes, got 10/
        )
    end

    it "rejects a pub member that is not base64url" do
      jwk = {
        "kty" => "AKP",
        "alg" => "ML-DSA-65",
        "pub" => "!!!not-base64!!!"
      }

      expect { ssl.openssl_compat(jwk) }
        .to raise_error(Bullion::Acme::Errors::BadPublicKey, /not valid base64url/)
    end

    it "rejects ML-KEM account keys because they cannot sign a JWS" do
      jwk = {
        "kty" => "AKP",
        "alg" => "ML-KEM-768",
        "pub" => acme_base64("a" * 1184)
      }

      expect { ssl.openssl_compat(jwk) }
        .to raise_error(
          Bullion::Acme::Errors::UnsupportedPublicKeyAlgorithm,
          /ML-KEM-768 is a key-encapsulation mechanism and cannot sign/
        )
    end

    it "reports a typed error when OpenSSL cannot load the algorithm" do
      jwk = {
        "kty" => "AKP",
        "alg" => "ML-DSA-65",
        "pub" => acme_base64("a" * 1952)
      }
      allow(OpenSSL::PKey).to receive(:read)
        .and_raise(OpenSSL::PKey::PKeyError, "unsupported algorithm")

      expect { ssl.openssl_compat(jwk) }
        .to raise_error(
          Bullion::Acme::Errors::UnsupportedPublicKeyAlgorithm,
          /OpenSSL cannot load a ML-DSA-65 public key; OpenSSL 3.5 or newer is required/
        )
    end
  end

  describe "#pqc_signature_algorithm?" do
    it "recognises the signature-capable AKP algorithms" do
      expect(ssl.pqc_signature_algorithm?("ML-DSA-65")).to be(true)
      expect(ssl.pqc_signature_algorithm?("SLH-DSA-SHAKE-128f")).to be(true)
    end

    it "does not treat classical or non-signing algorithms as PQC signatures" do
      expect(ssl.pqc_signature_algorithm?("RS256")).to be(false)
      expect(ssl.pqc_signature_algorithm?("ML-KEM-768")).to be(false)
      expect(ssl.pqc_signature_algorithm?(nil)).to be(false)
    end
  end
end
