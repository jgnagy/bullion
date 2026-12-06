# frozen_string_literal: true

module Bullion
  module Helpers
    # SSL-related helper methods
    # rubocop:disable-next Metrics/ModuleLength
    module Ssl
      # NIST post-quantum signature algorithm OIDs. ML-DSA and SLH-DSA are
      # signature-capable and can produce a self-signed PKCS#10 request.
      ML_DSA_OIDS = %w[
        2.16.840.1.101.3.4.3.17
        2.16.840.1.101.3.4.3.18
        2.16.840.1.101.3.4.3.19
      ].freeze

      SLH_DSA_OIDS = %w[
        2.16.840.1.101.3.4.3.20
        2.16.840.1.101.3.4.3.21
        2.16.840.1.101.3.4.3.22
        2.16.840.1.101.3.4.3.23
        2.16.840.1.101.3.4.3.24
        2.16.840.1.101.3.4.3.25
        2.16.840.1.101.3.4.3.26
        2.16.840.1.101.3.4.3.27
        2.16.840.1.101.3.4.3.28
        2.16.840.1.101.3.4.3.29
        2.16.840.1.101.3.4.3.30
        2.16.840.1.101.3.4.3.31
      ].freeze

      PQC_SIGNATURE_OIDS = (ML_DSA_OIDS + SLH_DSA_OIDS).freeze

      # ML-KEM is a key-encapsulation mechanism: it has no signing
      # operation, so a CSR carrying an ML-KEM subject key can never be
      # self-signed. X25519 and X448 are key-agreement-only for the same
      # reason.
      ML_KEM_OIDS = %w[
        2.16.840.1.101.3.4.4.1
        2.16.840.1.101.3.4.4.2
        2.16.840.1.101.3.4.4.3
      ].freeze

      XDH_OIDS = %w[1.3.101.110 1.3.101.111].freeze

      NON_SIGNING_KEY_OIDS = (ML_KEM_OIDS + XDH_OIDS).freeze

      NON_SIGNING_KEY_NAMES = {
        "2.16.840.1.101.3.4.4.1" => "ML-KEM-512",
        "2.16.840.1.101.3.4.4.2" => "ML-KEM-768",
        "2.16.840.1.101.3.4.4.3" => "ML-KEM-1024",
        "1.3.101.110" => "X25519",
        "1.3.101.111" => "X448"
      }.freeze

      # RFC 9964 "AKP" (Algorithm Key Pair) signature algorithms mapped to
      # their FIPS 204 / FIPS 205 SubjectPublicKeyInfo algorithm OIDs. AKP
      # JWKs carry only the raw public key in "pub", so the algorithm OID has
      # to come from the required "alg" member.
      AKP_PUBLIC_KEY_OIDS = {
        "ML-DSA-44" => "2.16.840.1.101.3.4.3.17",
        "ML-DSA-65" => "2.16.840.1.101.3.4.3.18",
        "ML-DSA-87" => "2.16.840.1.101.3.4.3.19",
        "SLH-DSA-SHA2-128s" => "2.16.840.1.101.3.4.3.20",
        "SLH-DSA-SHA2-128f" => "2.16.840.1.101.3.4.3.21",
        "SLH-DSA-SHA2-192s" => "2.16.840.1.101.3.4.3.22",
        "SLH-DSA-SHA2-192f" => "2.16.840.1.101.3.4.3.23",
        "SLH-DSA-SHA2-256s" => "2.16.840.1.101.3.4.3.24",
        "SLH-DSA-SHA2-256f" => "2.16.840.1.101.3.4.3.25",
        "SLH-DSA-SHAKE-128s" => "2.16.840.1.101.3.4.3.26",
        "SLH-DSA-SHAKE-128f" => "2.16.840.1.101.3.4.3.27",
        "SLH-DSA-SHAKE-192s" => "2.16.840.1.101.3.4.3.28",
        "SLH-DSA-SHAKE-192f" => "2.16.840.1.101.3.4.3.29",
        "SLH-DSA-SHAKE-256s" => "2.16.840.1.101.3.4.3.30",
        "SLH-DSA-SHAKE-256f" => "2.16.840.1.101.3.4.3.31"
      }.freeze

      # Raw public key sizes for the AKP signature algorithms, in bytes.
      # RFC 9964 and the SLH-DSA JOSE draft carry the bare key material, so a
      # "pub" member of the wrong size cannot be a valid key for its "alg".
      AKP_PUBLIC_KEY_LENGTHS = {
        "ML-DSA-44" => 1312,
        "ML-DSA-65" => 1952,
        "ML-DSA-87" => 2592,
        "SLH-DSA-SHA2-128s" => 32,
        "SLH-DSA-SHA2-128f" => 32,
        "SLH-DSA-SHA2-192s" => 48,
        "SLH-DSA-SHA2-192f" => 48,
        "SLH-DSA-SHA2-256s" => 64,
        "SLH-DSA-SHA2-256f" => 64,
        "SLH-DSA-SHAKE-128s" => 32,
        "SLH-DSA-SHAKE-128f" => 32,
        "SLH-DSA-SHAKE-192s" => 48,
        "SLH-DSA-SHAKE-192f" => 48,
        "SLH-DSA-SHAKE-256s" => 64,
        "SLH-DSA-SHAKE-256f" => 64
      }.freeze

      # ML-KEM is a key-encapsulation mechanism: it has no signature
      # operation, so an ML-KEM key can never authenticate an ACME JWS.
      ML_KEM_ALGORITHMS = %w[ML-KEM-512 ML-KEM-768 ML-KEM-1024].freeze

      # OpenSSL digest names for the explicit CA_SIGNING_DIGEST values.
      SIGNING_DIGEST_NAMES = {
        "sha256" => "SHA256",
        "sha384" => "SHA384",
        "sha512" => "SHA512"
      }.freeze

      # EC curves with an explicit signing digest when CA_SIGNING_DIGEST is
      # "auto". Curves that are not listed size their digest from the group
      # degree instead.
      AUTO_SIGNING_CURVES = {
        "secp256r1" => "SHA256",
        "prime256v1" => "SHA256",
        "secp384r1" => "SHA384",
        "secp521r1" => "SHA512"
      }.freeze

      # Signature algorithms whose signatures do not take a separate digest:
      # Ed25519 and Ed448 (RFC 8410) and the NIST ML-DSA and SLH-DSA
      # post-quantum schemes. Recognizing them by OID up front keeps the
      # signing path from relying on OpenSSL's error text.
      DIGESTLESS_KEY_NAMES = {
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448"
      }.merge(AKP_PUBLIC_KEY_OIDS.invert).freeze

      # Converts the incoming key data to an OpenSSL public key usable to verify JWT signatures
      def openssl_compat(key_data)
        # An OpenSSL key (e.g. a certificate's public key) is already usable;
        # JWK hashes are converted below
        return key_data if key_data.is_a?(OpenSSL::PKey::PKey)

        case key_data["kty"]
        when "RSA"
          key_data_to_rsa(key_data)
        when "EC"
          key_data_to_ecdsa(key_data)
        when "OKP"
          key_data_to_eddsa(key_data)
        when "AKP"
          key_data_to_akp(key_data)
        end
      end

      # Returns the public portion of an account JWK. An RFC 9964 AKP private
      # key carries its seed in "priv"; registration requests are public-key
      # material, so never persist a supplied private member.
      def public_jwk(key_data)
        return key_data unless key_data.is_a?(Hash) && key_data["kty"] == "AKP"
        return key_data unless key_data.key?("priv")

        key_data.except("priv")
      end

      # Whether the JOSE algorithm name is a signature-capable AKP algorithm
      # (ML-DSA or SLH-DSA) that Bullion can verify a JWS with.
      def pqc_signature_algorithm?(alg)
        alg.is_a?(String) && AKP_PUBLIC_KEY_OIDS.key?(alg)
      end

      # @see https://tools.ietf.org/html/rfc7518#page-30
      def key_data_to_rsa(key_data)
        exponent = base64_to_long(key_data["e"])
        modulus = base64_to_long(key_data["n"])

        data_sequence = OpenSSL::ASN1::Sequence.new(
          [
            OpenSSL::ASN1::Integer.new(modulus),
            OpenSSL::ASN1::Integer.new(exponent)
          ]
        )

        outer_sequence = OpenSSL::ASN1::Sequence.new(data_sequence)

        OpenSSL::PKey::RSA.new(outer_sequence.to_der)
      end

      # Maps a JWK "crv" name to an OpenSSL curve name. RFC 7518 requires
      # that an unknown or unsupported curve be rejected as a bad public
      # key, never as an unhandled exception.
      # @see https://tools.ietf.org/html/rfc7518#page-30
      def ec_curve_name(crv)
        crv_mapping = {
          "P-256" => "prime256v1",
          "secp256k1" => "secp256k1",
          "P-384" => "secp384r1",
          "P-521" => "secp521r1"
        }

        curve_name = crv_mapping[crv]
        return curve_name if curve_name

        raise Bullion::Acme::Errors::BadPublicKey,
              "Unsupported EC curve: #{crv.inspect}; " \
              "supported curves are #{crv_mapping.keys.join(", ")}"
      end

      def key_data_to_ecdsa(key_data)
        x = base64_to_octet(key_data["x"])
        y = base64_to_octet(key_data["y"])
        curve_name = ec_curve_name(key_data["crv"])

        key_group = OpenSSL::PKey::EC::Group.new(curve_name)
        key_point = ec_point_from_jwk(key_group, x, y)

        pk_sequence = OpenSSL::ASN1::Sequence.new(
          [OpenSSL::ASN1::ObjectId("id-ecPublicKey"), OpenSSL::ASN1::ObjectId(curve_name)]
        )
        bitstring = OpenSSL::ASN1::BitString.new(key_point.to_octet_string(:uncompressed))

        outer_sequence = OpenSSL::ASN1::Sequence.new([pk_sequence, bitstring])

        OpenSSL::PKey::EC.new(outer_sequence.to_der)
      end

      # Builds an EC point from JWK coordinate octets. RFC 7518 requires
      # fixed-width coordinates, and OpenSSL rejects anything else — a
      # malformed or off-curve encoding must surface as an ACME
      # "malformed" request error (RFC 8555 section 6.4), never as an
      # unhandled exception.
      # @see https://tools.ietf.org/html/rfc7518#section-6.2.1
      def ec_point_from_jwk(group, x_octets, y_octets)
        OpenSSL::PKey::EC::Point.new(group, OpenSSL::BN.new("\x04#{x_octets}#{y_octets}", 2))
      rescue OpenSSL::PKey::EC::Point::Error => e
        raise Bullion::Acme::Errors::Malformed, "Invalid EC public key: #{e.message}"
      end

      def key_data_to_eddsa(key_data)
        curve = key_data["crv"]
        x = base64_to_octet(key_data["x"])

        # For JWT verification with jwt-eddsa gem, we need Ed25519::VerifyKey
        case curve
        when "Ed25519"
          # The raw public key bytes are exactly what Ed25519::VerifyKey expects
          Ed25519::VerifyKey.new(x)
        when "Ed448"
          # Ed448 not currently supported by the ed25519 gem
          raise Bullion::Acme::Errors::BadPublicKey,
                "EdDSA with Ed448 is not supported; only Ed25519 is supported"
        else
          raise Bullion::Acme::Errors::BadPublicKey, "Unsupported EdDSA curve: #{curve}"
        end
      end

      # Converts an RFC 9964 "AKP" JWK for an ML-DSA or SLH-DSA public key.
      # The raw public key in "pub" is wrapped in the SubjectPublicKeyInfo
      # structure OpenSSL expects; the algorithm OID comes from "alg".
      def key_data_to_akp(key_data)
        alg = akp_algorithm(key_data)
        public_key = akp_public_key_bytes(key_data["pub"], alg)
        spki = akp_subject_public_key_info(AKP_PUBLIC_KEY_OIDS[alg], public_key)

        load_akp_key(spki, alg)
      end

      def akp_algorithm(key_data)
        alg = key_data["alg"]
        unless alg.is_a?(String) && !alg.empty?
          raise Bullion::Acme::Errors::BadPublicKey,
                'AKP JWK requires an "alg" member'
        end

        if ML_KEM_ALGORITHMS.include?(alg)
          raise Bullion::Acme::Errors::UnsupportedPublicKeyAlgorithm,
                "#{alg} is a key-encapsulation mechanism and cannot sign an ACME JWS; " \
                "use a signature key such as ML-DSA-65"
        end

        return alg if AKP_PUBLIC_KEY_OIDS.key?(alg)

        raise Bullion::Acme::Errors::UnsupportedPublicKeyAlgorithm,
              "Unsupported AKP algorithm: #{alg.inspect}; supported algorithms are " \
              "#{AKP_PUBLIC_KEY_OIDS.keys.join(", ")}"
      end

      def load_akp_key(spki, alg)
        OpenSSL::PKey.read(spki)
      rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error => e
        raise Bullion::Acme::Errors::UnsupportedPublicKeyAlgorithm,
              "OpenSSL cannot load a #{alg} public key; OpenSSL 3.5 or newer is " \
              "required (#{e.message})"
      end

      def akp_public_key_bytes(encoded, alg)
        unless encoded.is_a?(String) && !encoded.empty?
          raise Bullion::Acme::Errors::BadPublicKey,
                "AKP JWK for #{alg} is missing its \"pub\" member"
        end

        public_key = base64_to_octet(encoded)
        expected_length = AKP_PUBLIC_KEY_LENGTHS[alg]
        unless public_key.bytesize == expected_length
          raise Bullion::Acme::Errors::BadPublicKey,
                "Invalid #{alg} public key length: expected #{expected_length} bytes, " \
                "got #{public_key.bytesize}"
        end

        public_key
      rescue ArgumentError
        raise Bullion::Acme::Errors::BadPublicKey,
              "AKP JWK \"pub\" member for #{alg} is not valid base64url"
      end

      def akp_subject_public_key_info(oid, public_key)
        algorithm = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId(oid)])
        OpenSSL::ASN1::Sequence.new(
          [algorithm, OpenSSL::ASN1::BitString.new(public_key)]
        ).to_der
      end

      def base64_to_long(data)
        Base64.urlsafe_decode64(data).to_s.unpack("C*").map do |byte|
          to_hex(byte)
        end.join.to_i(16)
      end

      def base64_to_octet(data)
        Base64.urlsafe_decode64(data)
      end

      def digest_from_alg(alg)
        # EdDSA, ML-DSA, and SLH-DSA sign without a separate digest step
        return nil if alg.downcase == "eddsa" || pqc_signature_algorithm?(alg)

        if alg.end_with?("256")
          OpenSSL::Digest.new("SHA256")
        elsif alg.end_with?("384")
          OpenSSL::Digest.new("SHA384")
        else
          OpenSSL::Digest.new("SHA512")
        end
      end

      # This is for ECDSA keys.
      # @see https://bit.ly/3b7yZFd
      def ecdsa_sig_to_der(incoming)
        # Base64 decode the signature
        joined_ints = Base64.urlsafe_decode64(incoming)
        # Break it apart into the two 32-byte words
        r = joined_ints[0..31]
        s = joined_ints[32..]
        # Unpack each word to a hex string
        hexnums = [r, s].map { |n| n.unpack1("H*") }
        # Convert each to an Integer
        ints = hexnums.map { |bn| bn.to_i(16) }
        # Convert each Integer to a BigNumber
        bns = ints.map { |int| OpenSSL::BN.new(int) }
        # Wrap each BigNum in a ASN1 encoding
        asn1_wrapped = bns.map { |bn| OpenSSL::ASN1::Integer.new(bn) }
        # Create an ASN1 sequence from the ASN1-wrapped Integers
        seq = OpenSSL::ASN1::Sequence.new(asn1_wrapped)
        # Return the DER-encoded sequence for verification
        seq.to_der
      end

      def to_hex(int)
        int < 16 ? "0#{int.to_s(16)}" : int.to_s(16)
      end

      def simple_subject(common_name)
        OpenSSL::X509::Name.new([["CN", common_name, OpenSSL::ASN1::UTF8STRING]])
      end

      def manage_csr_extensions(csr, new_cert)
        # Build extensions
        ef = OpenSSL::X509::ExtensionFactory.new
        ef.subject_certificate = new_cert
        ef.issuer_certificate = Bullion.ca_cert
        new_cert.add_extension(
          ef.create_extension("basicConstraints", "CA:FALSE", true)
        )
        new_cert.add_extension(
          ef.create_extension("keyUsage", "keyEncipherment,dataEncipherment,digitalSignature", true)
        )
        new_cert.add_extension(
          ef.create_extension("subjectKeyIdentifier", "hash")
        )
        new_cert.add_extension(
          ef.create_extension("extendedKeyUsage", "serverAuth")
        )

        # Alternate Names
        valid_alts = build_valid_alt_names(csr)

        new_cert.add_extension(ef.create_extension("subjectAltName", valid_alts.join(",")))

        # return the updated cert and any subject alternate names added
        [new_cert, valid_alts]
      end

      def extract_csr_attrs(csr)
        csr.attributes.select { |a| a.oid == "extReq" }.map { |a| a.value.map(&:value) }
      end

      def extract_csr_sans(csr_attrs)
        csr_attrs.flatten.select { |a| a.value.first.value == "subjectAltName" }
      end

      def extract_csr_domains(csr_sans)
        subject_alt_names = csr_sans.first.value.find { |v| v.tag == 4 }
        csr_decoded_sans = OpenSSL::ASN1.decode(subject_alt_names.value)
        csr_decoded_sans.value.select { |v| v.tag == 2 }.map(&:value)
      end

      def extract_san_values(sequence)
        unpacked_sequence = sequence
        unpacked_sequence = unpacked_sequence.first while unpacked_sequence.first.is_a?(Array)
        seqvalues = nil
        unpacked_sequence.each do |outer_value|
          seqvalues = outer_value.value[1].value if outer_value.value[0].value == "subjectAltName"
          break if seqvalues
        end
        seqvalues
      end

      def filter_sans(potential_sans)
        # Select only those that are part of the appropriate domain
        potential_sans.select do |alt|
          Bullion.config.ca.domains.filter_map { |domain| alt.end_with?(".#{domain}") }.any?
        end
      end

      def cn_from_csr(csr)
        return unless csr.subject.to_s

        cns = csr.subject.to_s.split("/").grep(/^CN=/)

        cns.first.split("=").last if cns && !cns.empty?
      end

      def cn_or_first_san_from_csr(csr)
        cn = cn_from_csr(csr)
        return cn if cn

        csr_attrs = extract_csr_attrs(csr)
        csr_sans = extract_csr_sans(csr_attrs)
        extract_csr_domains(csr_sans).first
      end

      def domains_from_csr(csr)
        csr_attrs = extract_csr_attrs(csr)
        csr_sans = extract_csr_sans(csr_attrs)
        extract_csr_domains(csr_sans)
      end

      # Verifies the self-signature on a PKCS#10 request.
      #
      # Classical keys keep using OpenSSL's request verification. ML-DSA and
      # SLH-DSA requests are checked against the signed
      # CertificationRequestInfo bytes because X509_REQ_verify support for
      # provider-only keys varies across supported OpenSSL versions. Keys
      # that cannot sign (notably ML-KEM) cannot produce a self-signed
      # request at all and are rejected with an explanatory error.
      def csr_signature_valid?(csr)
        key_oid = csr_subject_key_oid(csr)

        if PQC_SIGNATURE_OIDS.include?(key_oid)
          pqc_csr_signature_valid?(csr, key_oid)
        elsif NON_SIGNING_KEY_OIDS.include?(key_oid)
          raise unsupported_csr_key_error(key_oid)
        else
          classical_csr_signature_valid?(csr, key_oid)
        end
      end

      # Extracts the subject public key algorithm OID from the CSR's
      # SubjectPublicKeyInfo.
      def csr_subject_key_oid(csr)
        csr_asn1_sequence(csr).value[0].value[2].value[0].value[0].oid
      rescue NoMethodError, OpenSSL::ASN1::ASN1Error
        raise Bullion::Acme::Errors::BadCsr, "Unable to read the CSR subject key algorithm"
      end

      # Verifies a PQC CSR by reconstructing the CertificationRequestInfo
      # (the first child of the PKCS#10 SEQUENCE, and the bytes the
      # signature covers) and checking it directly against the subject
      # public key. ML-DSA and SLH-DSA are pure signature schemes, so no
      # digest is supplied.
      def pqc_csr_signature_valid?(csr, key_oid)
        request = csr_asn1_sequence(csr)
        cri, signature_algorithm, signature = request.value
        subject_algorithm = cri.value[2].value[0]

        unless signature.is_a?(OpenSSL::ASN1::BitString) &&
               algorithm_identifier_for?(subject_algorithm, key_oid) &&
               algorithm_identifier_for?(signature_algorithm, key_oid)
          raise Bullion::Acme::Errors::BadCsr,
                "CSR signature algorithm does not match its subject key"
        end

        csr.public_key.verify(nil, signature.value, cri.to_der)
      rescue OpenSSL::PKey::PKeyError, OpenSSL::X509::RequestError
        false
      end

      # A PQC AlgorithmIdentifier must contain only the OID for the same
      # parameter set as the subject key. This rejects a CSR that carries an
      # ML-DSA key with an SLH-DSA signature, or a different parameter set.
      def algorithm_identifier_for?(algorithm, oid)
        algorithm.is_a?(OpenSSL::ASN1::Sequence) &&
          algorithm.value.size == 1 &&
          algorithm.value.first.is_a?(OpenSSL::ASN1::ObjectId) &&
          algorithm.value.first.oid == oid
      end

      def classical_csr_signature_valid?(csr, key_oid)
        csr.verify(csr.public_key)
      rescue OpenSSL::X509::RequestError, OpenSSL::PKey::PKeyError
        # OpenSSL could not use this subject key to verify the request. That
        # is not evidence that the key cannot sign, so keep the error
        # accurate: this is an unacceptable CSR, not an unsupported key.
        raise Bullion::Acme::Errors::BadCsr,
              "Unable to verify the CSR signature with the subject key (OID #{key_oid})"
      end

      def csr_asn1_sequence(csr)
        sequence = OpenSSL::ASN1.decode(csr.to_der)

        unless sequence.is_a?(OpenSSL::ASN1::Sequence) && sequence.value.size == 3
          raise Bullion::Acme::Errors::BadCsr, "Malformed CSR structure"
        end

        sequence
      rescue OpenSSL::X509::RequestError, OpenSSL::ASN1::ASN1Error
        raise Bullion::Acme::Errors::BadCsr, "Unable to decode the CSR"
      end

      def unsupported_csr_key_error(key_oid)
        name = NON_SIGNING_KEY_NAMES.fetch(key_oid, "algorithm #{key_oid}")

        Bullion::Acme::Errors::UnsupportedCsrKey.new(
          "CSR subject key uses #{name}, which cannot sign a CSR; " \
          "a signature-capable key is required"
        )
      end

      def build_valid_alt_names(csr)
        cn = cn_or_first_san_from_csr(csr)
        csr_domains = domains_from_csr(csr)
        existing_sans = filter_sans(csr_domains).map { |d| "DNS:#{d}" }
        (["DNS:#{cn}"] + [*existing_sans]).uniq
      end

      # Signs a certificate with the CA key, using the digest selected by
      # CA_SIGNING_DIGEST. Keys that do not accept an explicit digest
      # (Ed25519, Ed448, ML-DSA, SLH-DSA) are recognized up front and signed
      # without one.
      def sign_certificate(cert)
        key = Bullion.ca_key
        digest = ca_signing_digest(key)

        begin
          cert.sign(key, digest)
        rescue OpenSSL::X509::CertificateError => e
          # Retry without a digest only as a last resort for a key class we
          # do not recognize; anything else is a real signing failure.
          unless digest && e.message.to_s.downcase.include?("invalid digest")
            raise signing_failure(e)
          end

          sign_without_digest(cert, key, e)
        end
      end

      # Selects the OpenSSL digest used to sign with the CA key, following
      # the CA_SIGNING_DIGEST setting. Returns +nil+ when the key must not be
      # given an explicit digest.
      # @raise [Bullion::ConfigError] for an unknown setting value, for a DSA
      #   CA key, for an explicit digest with a digest-less key, or for
      #   "none" with a key that requires a digest
      def ca_signing_digest(key)
        setting = Bullion.config.ca.signing_digest

        unless Bullion::SIGNING_DIGESTS.include?(setting)
          raise Bullion.invalid_signing_digest(setting)
        end

        reject_dsa_ca_key! if key.is_a?(OpenSSL::PKey::DSA)

        case setting
        when "auto"
          auto_ca_signing_digest(key)
        when "none"
          none_ca_signing_digest(key)
        else
          explicit_ca_signing_digest(key, setting)
        end
      end

      # The digest for an "auto" CA_SIGNING_DIGEST, chosen from the CA key
      # type: RSA signs with SHA-256, EC curves sign with a digest sized for
      # the curve, and digest-less keys (Ed25519, Ed448, ML-DSA, SLH-DSA) and
      # any other key type sign without an explicit digest when OpenSSL
      # allows it.
      def auto_ca_signing_digest(key)
        case key
        when OpenSSL::PKey::RSA
          OpenSSL::Digest.new("SHA256")
        when OpenSSL::PKey::EC
          OpenSSL::Digest.new(ec_signing_digest_name(key))
        end
      end

      # Uses the explicit curve map when it has an entry, otherwise sizes the
      # digest from the group degree so unlisted curves do not silently fall
      # back to OpenSSL's SHA-256 default.
      def ec_signing_digest_name(key)
        AUTO_SIGNING_CURVES[key.group.curve_name] || ec_curve_degree_digest(key)
      end

      def ec_curve_degree_digest(key)
        degree = key.group.degree

        if degree <= 256
          "SHA256"
        elsif degree <= 384
          "SHA384"
        else
          "SHA512"
        end
      end

      # An explicit digest is the operator's choice, but it cannot be used
      # with a key whose signature algorithm takes no digest. Refuse it rather
      # than silently signing without the requested digest.
      def explicit_ca_signing_digest(key, setting)
        if digestless_ca_key?(key)
          raise Bullion::ConfigError,
                "CA_SIGNING_DIGEST=#{setting} cannot be used with an " \
                "#{digestless_ca_key_name(key)} CA key; use \"auto\" or \"none\"."
        end

        OpenSSL::Digest.new(SIGNING_DIGEST_NAMES.fetch(setting))
      end

      def digestless_ca_key?(key)
        DIGESTLESS_KEY_NAMES.key?(ca_key_oid(key))
      end

      def digestless_ca_key_name(key)
        DIGESTLESS_KEY_NAMES.fetch(ca_key_oid(key), "digest-less")
      end

      # Reads the SubjectPublicKeyInfo algorithm OID from a CA key.
      def ca_key_oid(key)
        OpenSSL::ASN1.decode(key.public_to_der).value[0].value[0].oid
      end

      def reject_dsa_ca_key!
        raise Bullion::ConfigError,
              "A DSA CA key is not supported: DSA is not permitted for public " \
              "CAs and requires a signing digest. Use an RSA or ECDSA CA key."
      end

      # "none" signs without a digest, but RSA and EC keys require one, so
      # refuse rather than silently signing without a digest.
      def none_ca_signing_digest(key)
        if key.is_a?(OpenSSL::PKey::RSA) || key.is_a?(OpenSSL::PKey::EC)
          raise Bullion::ConfigError,
                "CA_SIGNING_DIGEST is set to \"none\", but the CA key is a " \
                "#{key.class}, which requires a signing digest. Set CA_SIGNING_DIGEST " \
                "to \"auto\" or an explicit digest (sha256, sha384, sha512)."
        end

        nil
      end

      # Signs without an explicit digest after OpenSSL rejected one for a key
      # class this helper did not recognize. Reports both failures when the
      # key cannot sign at all, whatever error the retry raises.
      def sign_without_digest(cert, key, original)
        cert.sign(key, nil)
      rescue StandardError => e
        raise signing_failure(original, e)
      end

      def signing_failure(original, retry_error = nil)
        detail = original.message
        detail = "#{detail}; retry without a digest: #{retry_error.message}" if retry_error

        Bullion::Error.new("Unable to sign the certificate with the CA key (#{detail})")
      end

      # Signs an ACME CSR
      # rubocop:disable-next Metrics/AbcSize
      def sign_csr(csr, username)
        cert = Models::Certificate.from_csr(csr)
        # Create a OpenSSL cert using select info from the CSR
        csr_cert = OpenSSL::X509::Certificate.new
        csr_cert.serial = cert.serial
        csr_cert.version = 2 # OpenSSL uses zero-indexed versions: 2 = x509v3
        csr_cert.not_before = Time.now
        # only 90 days for ACMEv2
        csr_cert.not_after = csr_cert.not_before + (3 * 30 * 24 * 60 * 60)

        # Force a subject if the cert doesn't have one
        cert.subject = simple_subject(cn_or_first_san_from_csr(csr)) unless cert.subject

        csr_cert.subject = simple_subject(cert.subject.to_s)

        csr_cert.public_key = csr.public_key
        csr_cert.issuer = Bullion.ca_cert.subject

        csr_cert, sans = manage_csr_extensions(csr, csr_cert)

        sign_certificate(csr_cert)

        cert.data = csr_cert.to_pem
        cert.alternate_names = sans unless sans.empty?
        cert.requester = username
        cert.validated = true
        cert.save

        [csr_cert, cert.id]
      end
    end
  end
end
