# frozen_string_literal: true

RSpec.describe(Bullion::Helpers::Ssl) do
  subject(:verifier) do
    Class.new do
      include Bullion::Helpers::Ssl
    end.new
  end

  def build_csr(subject_key, signing_key: subject_key, digest: nil, domain: "pqc.test.domain")
    csr = OpenSSL::X509::Request.new
    csr.version = 0
    csr.subject = OpenSSL::X509::Name.new(
      [["CN", domain, OpenSSL::ASN1::UTF8STRING]]
    )
    csr.public_key = subject_key

    factory = OpenSSL::X509::ExtensionFactory.new
    exts = [factory.create_extension("subjectAltName", "DNS:#{domain}")]
    attr_set = OpenSSL::ASN1::Set([OpenSSL::ASN1::Sequence(exts)])
    csr.add_attribute(OpenSSL::X509::Attribute.new("extReq", attr_set))

    csr.sign(signing_key, digest)
    csr
  end

  # Flip the last byte of the DER, which always falls inside the trailing
  # signature BIT STRING.
  def tampered(csr)
    der = csr.to_der.dup
    der.setbyte(der.bytesize - 1, der.getbyte(der.bytesize - 1) ^ 0x01)
    OpenSSL::X509::Request.new(der)
  end

  context "with a signature-capable PQC subject key" do
    let(:key) { OpenSSL::PKey.generate_key("ML-DSA-65") }
    let(:csr) { build_csr(key) }

    it "verifies a self-signed ML-DSA-65 CSR" do
      expect(verifier.csr_signature_valid?(csr)).to be(true)
    end

    it "rejects a tampered ML-DSA-65 signature" do
      expect(verifier.csr_signature_valid?(tampered(csr))).to be(false)
    end

    it "rejects a signature from a different PQC parameter set" do
      other_key = OpenSSL::PKey.generate_key("ML-DSA-87")
      mismatched = build_csr(key, signing_key: other_key)

      expect { verifier.csr_signature_valid?(mismatched) }
        .to raise_error(Bullion::Acme::Errors::BadCsr, /does not match/)
    end

    it "verifies a self-signed SLH-DSA CSR" do
      slh_key = OpenSSL::PKey.generate_key("SLH-DSA-SHA2-128s")
      slh_csr = build_csr(slh_key)

      expect(verifier.csr_signature_valid?(slh_csr)).to be(true)
    end

    it "rejects a tampered SLH-DSA signature" do
      slh_key = OpenSSL::PKey.generate_key("SLH-DSA-SHA2-128s")
      slh_csr = build_csr(slh_key)

      expect(verifier.csr_signature_valid?(tampered(slh_csr))).to be(false)
    end

    it "rejects a signature from a different PQC family" do
      slh_signing_key = OpenSSL::PKey.generate_key("SLH-DSA-SHA2-128s")
      mismatched = build_csr(key, signing_key: slh_signing_key)

      expect { verifier.csr_signature_valid?(mismatched) }
        .to raise_error(Bullion::Acme::Errors::BadCsr, /does not match/)
    end
  end

  context "with an ML-KEM subject key" do
    let(:kem_key) { OpenSSL::PKey.generate_key("ML-KEM-768") }
    let(:signing_key) { OpenSSL::PKey.generate_key("ML-DSA-65") }
    let(:csr) { build_csr(kem_key, signing_key:) }

    it "rejects the CSR with an explanatory badCSR error" do
      expect { verifier.csr_signature_valid?(csr) }
        .to raise_error(Bullion::Acme::Errors::UnsupportedCsrKey) do |error|
          expect(error.message).to match(/ML-KEM-768.*cannot sign/)
          expect(error.acme_error).to eq("urn:ietf:params:acme:error:badCSR")
        end
    end
  end

  context "with another non-signing subject key" do
    it "rejects an X25519 subject key with an explanatory badCSR error" do
      x25519_key = OpenSSL::PKey.generate_key("X25519")
      signing_key = OpenSSL::PKey.generate_key("ED25519")
      csr = build_csr(x25519_key, signing_key:)

      expect { verifier.csr_signature_valid?(csr) }
        .to raise_error(Bullion::Acme::Errors::UnsupportedCsrKey, /X25519.*cannot sign/)
    end
  end

  context "with classical subject keys" do
    it "verifies an RSA CSR" do
      key = OpenSSL::PKey::RSA.new(2048)
      csr = build_csr(key, digest: OpenSSL::Digest.new("SHA256"))

      expect(verifier.csr_signature_valid?(csr)).to be(true)
    end

    it "verifies an EC CSR" do
      key = OpenSSL::PKey::EC.generate("prime256v1")
      csr = build_csr(key, digest: OpenSSL::Digest.new("SHA256"))

      expect(verifier.csr_signature_valid?(csr)).to be(true)
    end

    it "verifies an Ed25519 CSR" do
      key = OpenSSL::PKey.generate_key("ED25519")
      csr = build_csr(key)

      expect(verifier.csr_signature_valid?(csr)).to be(true)
    end

    it "rejects a tampered RSA signature" do
      key = OpenSSL::PKey::RSA.new(2048)
      csr = build_csr(key, digest: OpenSSL::Digest.new("SHA256"))

      expect(verifier.csr_signature_valid?(tampered(csr))).to be(false)
    end

    it "reports an unverifiable classical signature accurately" do
      key = OpenSSL::PKey::RSA.new(2048)
      pqc_signing_key = OpenSSL::PKey.generate_key("ML-DSA-65")
      csr = build_csr(key, signing_key: pqc_signing_key)

      expect { verifier.csr_signature_valid?(csr) }
        .to raise_error(Bullion::Acme::Errors::BadCsr) do |error|
          expect(error.message).to include("Unable to verify")
          expect(error.message).not_to include("cannot sign")
        end
    end
  end
end
