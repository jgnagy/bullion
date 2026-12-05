# frozen_string_literal: true

module Bullion
  # Common helper functions
  module Helpers
    # ACME-specific helper functions
    # The ownership and revocation enforcement work grew this module past
    # the default limit; the helpers are one cohesive ACME concern
    # rubocop:disable-next Metrics/ModuleLength
    module Acme
      # Parses and verifies the incoming ACME JWT for authentication
      # @see https://tools.ietf.org/html/rfc8555#section-6.2
      # rubocop:disable Metrics/AbcSize
      # rubocop:disable Metrics/MethodLength
      # rubocop:disable Metrics/PerceivedComplexity
      # rubocop:disable Metrics/CyclomaticComplexity
      def parse_acme_jwt(key = nil, validate_nonce: true)
        @header_data = extract_header_data
        @payload_data = extract_payload_data
        signature = @json_body[:signature]

        unless @header_data["alg"].is_a?(String) && !@header_data["alg"].empty?
          raise Bullion::Acme::Errors::Malformed, 'JWS protected header is missing "alg"'
        end

        # check nonce
        if validate_nonce
          nonce = Models::Nonce.where(token: @header_data["nonce"]).first
          raise Bullion::Acme::Errors::BadNonce unless nonce

          nonce.destroy
        end

        jwt_data = [
          @json_body[:protected],
          @json_body[:payload],
          @json_body[:signature]
        ].join(".")

        # Either use the provided key or find the current user's public key
        public_key = key || user_public_key

        # An AKP JWK names its algorithm, and the JWS header must agree.
        validate_account_key_algorithm!(public_key)

        # Convert the key to an OpenSSL-compatible key
        compat_public_key = openssl_compat(public_key)

        # Validate the payload was signed with the private key for the public key
        if @payload_data && @payload_data != ""
          verify_jws!(jwt_data, compat_public_key, signature)
        else
          digest = digest_from_alg(@header_data["alg"])
          alg = @header_data["alg"].downcase

          validated = begin
            sig = if alg.start_with?("es")
                    ecdsa_sig_to_der(signature)
                  elsif alg.start_with?("rs") || alg == "eddsa" ||
                        pqc_signature_algorithm?(@header_data["alg"])
                    Base64.urlsafe_decode64(signature)
                  end

            signing_input = "#{@json_body[:protected]}."
            if compat_public_key.is_a?(OpenSSL::PKey::PKey)
              compat_public_key.verify(digest, sig, signing_input)
            else
              # Ed25519::VerifyKey takes the signature and message only.
              compat_public_key.verify(sig, signing_input)
            end
          rescue OpenSSL::PKey::PKeyError, Ed25519::VerifyError, TypeError, ArgumentError => e
            raise Bullion::Acme::Errors::Malformed,
                  "JWS signature verification failed: #{e.message}"
          end

          raise Bullion::Acme::Errors::Malformed unless validated
        end
      end
      # rubocop:enable Metrics/AbcSize
      # rubocop:enable Metrics/MethodLength
      # rubocop:enable Metrics/PerceivedComplexity
      # rubocop:enable Metrics/CyclomaticComplexity

      # An RFC 9964 AKP JWK requires an "alg" member, and a JWS must not
      # claim a different algorithm than the key it is verified with. The
      # key parser reports missing or unknown algorithms itself, so only
      # disagreeing, present algorithms are rejected here.
      def validate_account_key_algorithm!(key_data)
        return unless key_data.is_a?(Hash) && key_data["kty"] == "AKP"
        return unless key_data["alg"].is_a?(String)
        return if key_data["alg"] == @header_data["alg"]

        raise Bullion::Acme::Errors::BadPublicKey,
              "JWS alg #{@header_data["alg"].inspect} does not match the account key " \
              "alg #{key_data["alg"].inspect}"
      end

      # Verifies a JWS that carries a payload. The jwt gem implements the
      # classical JOSE algorithms only, so AKP algorithms (ML-DSA and
      # SLH-DSA) are verified directly with OpenSSL: the JWS signature is raw
      # (not DER) and the algorithms take no separate digest.
      def verify_jws!(jwt_data, public_key, signature)
        alg = @header_data["alg"]
        unless pqc_signature_algorithm?(alg)
          return JWT.decode(jwt_data, public_key, true, { algorithm: alg })
        end

        signing_input = "#{@json_body[:protected]}.#{@json_body[:payload]}"
        raw_signature = decode_jws_signature(signature)
        validated = verify_pqc_signature(public_key, alg, raw_signature, signing_input)

        raise Bullion::Acme::Errors::Malformed, "JWS signature verification failed" unless validated
      end

      def decode_jws_signature(signature)
        Base64.urlsafe_decode64(signature)
      rescue ArgumentError
        raise Bullion::Acme::Errors::Malformed, "JWS signature is not valid base64url"
      end

      def verify_pqc_signature(public_key, alg, signature, signing_input)
        public_key.verify(nil, signature, signing_input)
      rescue OpenSSL::PKey::PKeyError, ArgumentError => e
        raise Bullion::Acme::Errors::BadPublicKey,
              "Unable to verify the #{alg} JWS signature: #{e.message}"
      end

      def extract_header_data
        JSON.parse(Base64.decode64(@json_body[:protected]))
      end

      def extract_payload_data
        if @json_body[:payload] && @json_body[:payload] != ""
          JSON.parse(Base64.decode64(@json_body[:payload]))
        else
          @json_body[:payload]
        end
      end

      def user_public_key
        @user = if @header_data["kid"]
                  user_id = @header_data["kid"].split("/").last
                  return unless user_id

                  Models::Account.find(user_id)
                else
                  Models::Account.where(public_key: @header_data["jwk"]).last
                end

        @user.public_key
      end

      # Validation helpers

      def account_data_valid?(hash)
        unless [true, false, nil].include?(hash["onlyReturnExisting"])
          raise Bullion::Acme::Errors::Malformed,
                "Invalid onlyReturnExisting: #{hash["onlyReturnExisting"]}"
        end

        unless hash["contact"].is_a?(Array)
          raise Bullion::Acme::Errors::InvalidContact,
                "Invalid contacts format: #{hash["contact"].class}, #{hash}"
        end

        unless hash["contact"].size.positive?
          raise Bullion::Acme::Errors::InvalidContact,
                "Empty contacts list"
        end

        # Contacts must be a valid email
        # TODO: find a better email verification approach
        unless hash["contact"].grep_v(/^mailto:[a-zA-Z0-9@.+-]{3,}/).empty?
          raise Bullion::Acme::Errors::UnsupportedContact
        end

        true
      end

      # Ownership enforcement
      #
      # ACME resources are private to the account that created them. Requests
      # are authenticated via the JWS "kid" (see #parse_acme_jwt), and every
      # by-ID lookup below is scoped to that account: a resource that is
      # missing and a resource owned by someone else are both answered with a
      # 404, so an attacker cannot even learn that another account's order,
      # authorization, challenge, or certificate exists.

      # Returns the Order named by params[:id] when the authenticated account
      # owns it; nil when it is missing or belongs to a different account.
      def owned_order
        Models::Order.find_by(id: params[:id], account_id: @user.id)
      end

      # Returns the Authorization named by params[:id] when the authenticated
      # account owns its order; nil when it is missing or foreign-owned.
      def owned_authorization
        Models::Authorization.joins(:order)
                             .find_by(id: params[:id], orders: { account_id: @user.id })
      end

      # Returns the Challenge named by params[:id] when the authenticated
      # account owns the challenge's order; nil when missing or foreign-owned.
      def owned_challenge
        Models::Challenge.joins(authorization: :order)
                         .find_by(id: params[:id], orders: { account_id: @user.id })
      end

      # The identifiers whose authorizations this order has proven and whose
      # proofs have not yet expired.
      def validated_domains(order)
        order.authorizations.select(&:valid_for_issuance?).map { it.identifier["value"] }.sort
      end

      # Marks a just-validated challenge's authorization valid, and marks the
      # order ready once every one of its authorizations is valid: a single
      # valid challenge proves control of only one identifier, so a
      # multi-identifier order must not become finalizable early.
      def advance_validation!(challenge)
        authorization = challenge.authorization

        # An elapsed proof must never be promoted or counted. The stored
        # status may remain "valid" for client rendering, but issuance and
        # order readiness rely on #valid_for_issuance?.
        return if challenge.expired? || authorization.expired?

        authorization.update!(status: "valid") unless authorization.valid_status?

        order = authorization.order
        return if order.ready_status?

        order.update!(status: "ready") if order.authorizations.all?(&:valid_for_issuance?)
      end

      # The refusal detail for a finalize attempt that cannot proceed,
      # distinguishing an elapsed order or authorization from one that is
      # merely not ready. RFC 8555 has no dedicated expiry error, so all
      # three refusals use orderNotReady.
      def finalize_refusal_detail(order)
        return "Order has expired" if order.expired?
        return "An authorization has expired" if order.authorizations.any?(&:expired?)

        "Order is not ready to be finalized"
      end

      # Halts with an RFC 7807 problem document for an ACME error
      def halt_acme_error(status, error_class, detail)
        content_type "application/problem+json"
        halt status, { type: error_class.new.acme_error, detail: }.to_json
      end

      # Refuses a request in the ACME not-found style (RFC 8555 section
      # 6.7): the same problem document answers for resources that do not
      # exist and resources owned by another account, so the existence of
      # someone else's order, authorization, challenge, or certificate is
      # never revealed.
      def halt_acme_not_found
        halt_acme_error(404, Bullion::Acme::Errors::Unauthorized, "Resource not found")
      end

      # Authenticates a revocation request per RFC 8555 section 7.6: a
      # "kid" in the protected header authenticates the signing account as
      # usual, while a bare "jwk" takes the emergency path — the JWS is
      # verified against the certificate's own public key, so only the
      # holder of the certificate's private key can produce such a request.
      # The header's jwk is a JOSE marker here, not the trusted key: a
      # valid signature under the certificate key proves possession, which
      # is what the spec requires.
      def authenticate_revocation!(cert)
        return parse_acme_jwt if extract_header_data["kid"]

        begin
          parse_acme_jwt(cert.public_key)
        rescue JWT::DecodeError, OpenSSL::PKey::PKeyError
          halt_acme_not_found
        end
      end

      # Whether the account may revoke the certificate record under RFC
      # 8555 section 7.6: either it is the account the certificate was
      # issued to, or it holds valid, unexpired authorizations covering
      # every identifier in the certificate. The jwk path needs no account
      # check: its signature already proved possession of the certificate's
      # private key.
      def revocation_authorized?(account, record)
        return true if record.order&.account_id == account.id

        covered = Models::Authorization.joins(:order)
                                       .where(orders: { account_id: account.id },
                                              authorizations: { status: "valid" })
                                       .select(&:valid_for_issuance?)
                                       .map { it.identifier["value"] }

        certificate_domains(record).all? { |domain| covered.include?(domain) }
      end

      # The identifiers a certificate covers (its subjectAltNames)
      def certificate_domains(record)
        domains = Array(record.alternate_names).map { it.delete_prefix("DNS:") }
        domains = record.order.domains if domains.empty? && record.order
        domains.sort
      end

      def acme_csr_valid?(order_csr)
        csr = order_csr.csr
        order = order_csr.order
        csr_attrs = extract_csr_attrs(csr)
        csr_sans = extract_csr_sans(csr_attrs)
        csr_domains = extract_csr_domains(csr_sans)
        csr_cn = cn_from_csr(csr) || csr_domains.first

        # Make sure the CSR has a valid public key and self-signature.
        # Post-quantum subject keys are verified at the ASN.1 level (see
        # Helpers::Ssl#csr_signature_valid?); encryption-only keys such as
        # ML-KEM are rejected with an explanatory error.
        raise Bullion::Acme::Errors::BadCsr unless csr_signature_valid?(csr)

        # The CA may only sign identifiers the order has proven control of:
        # the CSR's names must match the validated identifier set exactly, so
        # no extra or substituted name can make it into a certificate.
        validated = validated_domains(order)

        raise Bullion::Acme::Errors::BadCsr if csr_cn && !validated.include?(csr_cn)
        raise Bullion::Acme::Errors::BadCsr unless csr_domains.sort == validated

        true
      end

      def order_valid?(hash)
        validate_order_nb_and_na(hash["notBefore"], hash["notAfter"])

        identifiers = hash["identifiers"]
        validate_identifiers(identifiers)

        # Don't approve empty orders
        raise Bullion::Acme::Errors::Malformed, "Empty order!" if identifiers.empty?

        order_domains = identifiers.select { it["type"] == "dns" }

        # Don't approve an order with identifiers that _aren't_ of type 'dns'
        unless identifiers == order_domains
          raise Bullion::Acme::Errors::UnsupportedIdentifier, 'Only type "dns" allowed'
        end

        # Extract domains that end with something in our allowed domains list
        valid_domains = extract_valid_order_domains(order_domains)

        # Only allow configured domains...
        unless order_domains == valid_domains
          raise(
            Bullion::Acme::Errors::RejectedIdentifier,
            "Domains #{order_domains - valid_domains} not allowed"
          )
        end

        true
      end

      # rubocop:disable Metrics/AbcSize
      # rubocop:disable Metrics/CyclomaticComplexity
      # rubocop:disable Metrics/PerceivedComplexity
      def validate_order_nb_and_na(not_before, not_after)
        raise Bullion::Acme::Errors::Malformed if not_before && !not_before.is_a?(String)
        raise Bullion::Acme::Errors::Malformed if not_after && !not_after.is_a?(String)

        return unless not_before && not_after

        nb = parse_time(not_before)
        na = parse_time(not_after)

        # don't allow nonsense certs
        raise Bullion::Acme::Errors::Malformed, "notBefore must be before notAfter" unless nb < na
        # don't allow far-future certs
        if nb > Time.now + (7 * 86_400) || na > Time.now + Bullion.config.ca.cert_validity_duration
          raise Bullion::Acme::Errors::Malformed, "notBefore/notAfter outside the allowed window"
        end

        # don't allow really "old" certs
        if nb < Time.now - (14 * 86_400)
          raise Bullion::Acme::Errors::Malformed, "notBefore is too far in the past"
        end
        # don't allow creating certs that are already expired
        raise Bullion::Acme::Errors::Malformed, "notAfter is in the past" if na <= Time.now
      end
      # rubocop:enable Metrics/AbcSize
      # rubocop:enable Metrics/CyclomaticComplexity
      # rubocop:enable Metrics/PerceivedComplexity

      # Parses an ISO-8601-ish timestamp; an unparseable value is a
      # client-malformed request, never a server fault.
      def parse_time(value)
        Time.parse(value)
      rescue ArgumentError, TypeError
        raise Bullion::Acme::Errors::Malformed, "Unparseable time value: #{value.inspect}"
      end

      # Validates that the newOrder identifiers are objects with string
      # "type" and "value" members; anything else is a malformed request.
      def validate_identifiers(identifiers)
        unless identifiers.is_a?(Array)
          raise Bullion::Acme::Errors::Malformed, "identifiers must be an array of objects"
        end

        identifiers.each do |identifier|
          next if identifier.is_a?(Hash) &&
                  identifier["type"].is_a?(String) &&
                  identifier["value"].is_a?(String)

          raise Bullion::Acme::Errors::Malformed,
                'each identifier must be an object with string "type" and "value"'
        end
      end

      def extract_valid_order_domains(order_domains)
        order_domains.reject do |domain|
          # Only allow a configured domain itself or a proper subdomain of it;
          # the dot boundary stops "nottest.domain" from matching "test.domain"
          Bullion.config.ca.domains.none? do |configured|
            domain["value"] == configured || domain["value"].end_with?(".#{configured}")
          end
        end
      end

      # Builds the ACMEv2 order resource representation
      # @see https://tools.ietf.org/html/rfc8555#section-7.1.3
      def order_data(order)
        data = {
          status: order.status,
          expires: order.expires,
          notBefore: order.not_before,
          notAfter: order.not_after,
          identifiers: order.identifiers,
          authorizations: order.authorizations.map { uri("/authorizations/#{it.id}") },
          finalize: uri("/orders/#{order.id}/finalize")
        }

        data[:certificate] = uri("/certificates/#{order.certificate.id}") if order.valid_status?

        data
      end
    end
  end
end
