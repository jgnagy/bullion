# frozen_string_literal: true

RSpec.describe(Bullion::Helpers::Ssl) do
  # Exercises the certificate issuance path (Helpers::Ssl#sign_csr)
  # with a PQC CA key: leaf certificates keep a classical public
  # key, but are signed without an explicit digest.
  let(:ca_key) { OpenSSL::PKey.generate_key("ML-DSA-65") }

  let(:ca_cert) do
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = OpenSSL::X509::Name.new(
      [["CN", "PQ Test CA", OpenSSL::ASN1::UTF8STRING]]
    )
    cert.issuer = cert.subject
    cert.public_key = ca_key
    cert.not_before = Time.now
    cert.not_after = Time.now + (60 * 60 * 24 * 365)
    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = cert
    cert.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
    cert.add_extension(ef.create_extension("keyUsage", "keyCertSign, cRLSign", true))
    cert.add_extension(ef.create_extension("subjectKeyIdentifier", "hash"))
    cert.sign(ca_key, nil)
    cert
  end

  let(:leaf_key) { OpenSSL::PKey::RSA.new(2048) }

  let(:csr_digest) do
    if leaf_key.is_a?(OpenSSL::PKey::RSA) || leaf_key.is_a?(OpenSSL::PKey::EC)
      OpenSSL::Digest.new("SHA256")
    end
  end

  let(:csr) do
    csr = OpenSSL::X509::Request.new
    csr.version = 0
    csr.subject = OpenSSL::X509::Name.new(
      [["CN", "pqc-ca.test.domain", OpenSSL::ASN1::UTF8STRING]]
    )
    csr.public_key = leaf_key
    factory = OpenSSL::X509::ExtensionFactory.new
    exts = [factory.create_extension("subjectAltName", "DNS:pqc-ca.test.domain")]
    attr_set = OpenSSL::ASN1::Set([OpenSSL::ASN1::Sequence(exts)])
    csr.add_attribute(OpenSSL::X509::Attribute.new("extReq", attr_set))
    csr.sign(leaf_key, csr_digest)
    csr
  end

  let(:signer) do
    Class.new do
      include Bullion::Helpers::Ssl
    end.new
  end

  around do |example|
    original_key = Bullion.instance_variable_get(:@ca_key)
    original_cert = Bullion.instance_variable_get(:@ca_cert)
    original_cert_file = Bullion.instance_variable_get(:@ca_cert_file)
    Bullion.instance_variable_set(:@ca_key, ca_key)
    Bullion.instance_variable_set(:@ca_cert, ca_cert)
    example.run
  ensure
    Bullion.instance_variable_set(:@ca_key, original_key)
    Bullion.instance_variable_set(:@ca_cert, original_cert)
    Bullion.instance_variable_set(:@ca_cert_file, original_cert_file)
  end

  it "signs the certificate without a digest for a PQC CA key" do
    result = signer.sign_csr(csr, "pqc_test")
    cert = result.first

    expect(cert).to be_an(OpenSSL::X509::Certificate)
    expect(cert.signature_algorithm).to include("ML-DSA")
    expect(cert.public_key).to be_a(OpenSSL::PKey::RSA)
    expect(cert.verify(ca_key)).to be(true)
  end

  context "with an Ed25519 CA key" do
    let(:ca_key) { OpenSSL::PKey.generate_key("ED25519") }

    it "signs the certificate without a digest for a digest-less CA key" do
      result = signer.sign_csr(csr, "ed25519_test")
      cert = result.first

      expect(cert).to be_an(OpenSSL::X509::Certificate)
      expect(cert.verify(ca_key)).to be(true)
    end
  end

  context "with an ML-DSA leaf key" do
    let(:ca_key) { OpenSSL::PKey::RSA.new(2048) }
    let(:leaf_key) { OpenSSL::PKey.generate_key("ML-DSA-65") }

    it "issues a certificate carrying the PQC leaf public key" do
      result = signer.sign_csr(csr, "pqc_leaf_test")
      cert = result.first

      expect(cert).to be_an(OpenSSL::X509::Certificate)
      expect(cert.public_key.raw_public_key).to eq(leaf_key.raw_public_key)
      expect(cert.verify(ca_key)).to be(true)
    end
  end
end
