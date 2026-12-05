# frozen_string_literal: true

require "simplecov"
require "bundler/setup"
require "acme-client"

SimpleCov.formatter = SimpleCov::Formatter::MultiFormatter.new(
  [SimpleCov::Formatter::HTMLFormatter]
)

SimpleCov.start do
  add_filter "/spec/"
  add_filter "/.bundle/"
end

require "rack/test"
require "bullion"

ActiveRecord::Base.establish_connection(ENV.fetch("DATABASE_URL", nil))
ActiveRecord::Base.logger = Bullion::LOGGER

module BullionTest
  module Helpers
    def acme_base64(content)
      Base64.urlsafe_encode64(content).sub(/[\s=]*$/, "")
    end

    def acme_sign(key, content, hash_alg: "SHA256")
      if key.instance_of?(OpenSSL::PKey::RSA)
        acme_base64 key.sign(OpenSSL::Digest.new(hash_alg), content)
      elsif key.instance_of?(OpenSSL::PKey::EC)
        ecdsa_acme_sign(key, content, hash_alg:)
      elsif key.is_a?(OpenSSL::PKey::PKey) && %w[ED25519 ED448].include?(key.oid)
        eddsa_acme_sign(key, content)
      else
        raise "Unknown key class: #{key.class}"
      end
    end

    def rsa_key(size = 2048)
      @rsa_key ||= OpenSSL::PKey::RSA.new(size)
    end

    def rsa_public_key_hash(key)
      {
        "e" => acme_base64(key.e.to_s(2)),
        "kty" => "RSA",
        "n" => acme_base64(key.public_key.n.to_s(2))
      }
    end

    def ecsda_crv_to_openssl(crv)
      crv_mapping = {
        "P-256" => "prime256v1",
        "P-384" => "secp384r1",
        "P-521" => "secp521r1"
      }
      crv_mapping[crv.to_s]
    end

    def ecdsa_key(crv = "P-256")
      OpenSSL::PKey::EC.generate(ecsda_crv_to_openssl(crv))
    end

    def ecdsa_public_key_hash(key, crv = "P-256")
      # RFC 7518 requires EC JWK coordinates to be fixed-width octet arrays:
      # the full coordinate size for the curve. Slicing the uncompressed
      # point octets preserves leading zero bytes, which an integer
      # round-trip (BN#to_s(2)) silently drops for ~1 in 128 keys,
      # producing short coordinates that the CA must reject.
      octets = key.public_key.to_bn.to_s(2) # "\x04" || X || Y
      width = (key.group.degree + 7) / 8
      x = acme_base64(octets[1, width])
      y = acme_base64(octets[1 + width, width])
      {
        "x" => x,
        "y" => y,
        "kty" => "EC",
        "crv" => crv
      }
    end

    def ecdsa_acme_sign(key, content, hash_alg: "SHA256")
      signed = key.sign(OpenSSL::Digest.new(hash_alg), content)
      seq = OpenSSL::ASN1.decode(signed)
      big_ints = seq.value.map(&:value)
      bytes = (key.group.degree + 7) / 8
      r_val, s_val = big_ints.map { it.to_s(2).rjust(bytes, "\x00") }
      acme_base64 [r_val, s_val].join
    end

    def eddsa_key(crv = "Ed25519")
      case crv
      when "Ed25519"
        OpenSSL::PKey.generate_key("ED25519")
      when "Ed448"
        OpenSSL::PKey.generate_key("ED448")
      else
        raise "Unsupported EdDSA curve: #{crv}"
      end
    end

    def eddsa_public_key_hash(key, crv = "Ed25519")
      # For EdDSA, the public key is the raw bytes
      public_key_bytes = key.public_to_der
      # Extract the actual public key bytes from the DER encoding
      # For Ed25519, it's the last 32 bytes; for Ed448, it's the last 57 bytes
      public_key_raw = case crv
                       when "Ed25519"
                         public_key_bytes[-32..]
                       when "Ed448"
                         public_key_bytes[-57..]
                       else
                         raise "Unsupported EdDSA curve: #{crv}"
                       end
      {
        "x" => acme_base64(public_key_raw),
        "kty" => "OKP",
        "crv" => crv
      }
    end

    def eddsa_acme_sign(key, content)
      signature = key.sign(nil, content)
      acme_base64(signature)
    end

    # RFC 9964 AKP (ML-DSA / SLH-DSA) account key helpers

    def pqc_key(algorithm = "ML-DSA-65")
      OpenSSL::PKey.generate_key(algorithm)
    end

    # The repository supports an OpenSSL wider range than the one that
    # provides PQC algorithms. Specs use this to skip with a clear message
    # instead of failing on a runtime that cannot create the key at all.
    def pqc_key_available?(algorithm)
      pqc_key(algorithm)
      true
    rescue OpenSSL::PKey::PKeyError, NoMethodError, ArgumentError
      false
    end

    def pqc_public_key_hash(key, algorithm)
      raw_public_key = OpenSSL::ASN1.decode(key.public_to_der).value[1].value
      {
        "kty" => "AKP",
        "alg" => algorithm,
        "pub" => acme_base64(raw_public_key)
      }
    end

    def pqc_acme_sign(key, content)
      acme_base64(key.sign(nil, content))
    end

    def eddsa_csr(domains: ["test.example.com"], key: nil)
      key ||= eddsa_key
      csr = OpenSSL::X509::Request.new
      csr.version = 0
      csr.subject = OpenSSL::X509::Name.new([["CN", domains.first]])
      csr.public_key = key

      # Add SANs if multiple domains
      if domains.length > 1
        factory = OpenSSL::X509::ExtensionFactory.new
        exts = [factory.create_extension("subjectAltName", domains.map do |d|
          "DNS:#{d}"
        end.join(","))]
        attr_set = OpenSSL::ASN1::Set([OpenSSL::ASN1::Sequence(exts)])
        csr.add_attribute(OpenSSL::X509::Attribute.new("extReq", attr_set))
      end

      csr.sign(key, nil) # Ed25519 doesn't use a separate digest
      csr
    end
  end
end

RSpec.configure do |config|
  config.include Rack::Test::Methods

  # Enable flags like --only-failures and --next-failure
  config.example_status_persistence_file_path = ".rspec_status"

  # Disable RSpec exposing methods globally on `Module` and `main`
  config.disable_monkey_patching!

  config.expect_with :rspec do |c|
    c.syntax = :expect
  end
end
