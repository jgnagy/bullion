# frozen_string_literal: true

module Bullion
  module Services
    # ACME CA web service
    class CA < Service
      helpers Helpers::Acme
      helpers Helpers::Service
      helpers Helpers::Ssl

      before do
        @new_nonce = Models::Nonce.mint!
      end

      after do
        if request.options?
          @allowed_types ||= ["POST"]
          headers "Access-Control-Allow-Methods" => @allowed_types
        end
      end

      options "/directory" do
        @allowed_types = ["GET"]
        halt 200
      end

      options "/nonces" do
        @allowed_types = %w[HEAD GET]
        halt 200
      end

      options "/accounts" do
        halt 200
      end

      options "/accounts/:id" do
        halt 200
      end

      options "/accounts/:id/orders" do
        halt 200
      end

      options "/orders" do
        halt 200
      end

      options "/orders/:id" do
        halt 200
      end

      options "/orders/:id/finalize" do
        halt 200
      end

      options "/authorizations/:id" do
        halt 200
      end

      options "/challenges/:id" do
        halt 200
      end

      options "/certificates/:id" do
        halt 200
      end

      options "/revokecert" do
        halt 200
      end

      # Non-standard endpoint that returns the CA bundle for Bullion
      # Trusting this bundle should be sufficient to trust all Bullion-issued certs
      options "/cabundle" do
        @allowed_types = ["GET"]
        halt 200
      end

      # The directory is used to find all required URLs for the ACME endpoints
      # @see https://tools.ietf.org/html/rfc8555#section-7.1.1
      get "/directory" do
        content_type "application/json"

        {
          newNonce: uri("/nonces"),
          newAccount: uri("/accounts"),
          newOrder: uri("/orders"),
          revokeCert: uri("/revokecert"),
          keyChange: uri("/keychanges"),
          # non-standard entries:
          caBundle: uri("/cabundle")
        }.to_json
      end

      # Responds with Bullion's PEM-encoded public cert
      get "/cabundle" do
        expires 3600 * 48, :public, :must_revalidate
        content_type "application/x-pem-file"

        attachment "cabundle.pem"
        Bullion.ca_cert_file
      end

      # Retrieves a Nonce via a HEAD request
      # @see https://tools.ietf.org/html/rfc8555#section-7.2
      head "/nonces" do
        add_acme_headers @new_nonce, additional: { "Cache-Control" => "no-store" }

        halt 200
      end

      # Retrieves a Nonce via a GET request
      # @see https://tools.ietf.org/html/rfc8555#section-7.2
      get "/nonces" do
        add_acme_headers @new_nonce, additional: { "Cache-Control" => "no-store" }

        halt 204
      end

      # Creates an account or verifies that an account exists
      # @see https://tools.ietf.org/html/rfc8555#section-7.3
      post "/accounts" do
        header_data = JSON.parse(Base64.decode64(@json_body[:protected]))
        jwk = public_jwk(header_data["jwk"])
        parse_acme_jwt(jwk, validate_nonce: false)

        account_data_valid?(@payload_data)

        user = Models::Account.where(
          public_key: jwk
        ).first

        if @payload_data["onlyReturnExisting"]
          content_type "application/problem+json"
          unless user
            raise Bullion::Acme::Errors::AccountDoesNotExist,
                  "onlyReturnExisting requested and account does not exist"
          end
        end

        user ||= Models::Account.new(public_key: jwk)
        user.tos_agreed = true
        user.contacts = @payload_data["contact"]
        user.save

        content_type "application/json"
        add_acme_headers @new_nonce, additional: { "Location" => uri("/accounts/#{user.id}") }

        halt 201, {
          status: user.tos_agreed? ? "valid" : "pending",
          contact: user.contacts,
          orders: uri("/accounts/#{user.id}/orders")
        }.to_json
      rescue Bullion::Acme::Error => e
        content_type "application/problem+json"
        halt 400, { type: e.acme_error, detail: e.message }.to_json
      end

      # Endpoint for updating accounts
      # @see https://tools.ietf.org/html/rfc8555#section-7.3.2
      post "/accounts/:id" do
        parse_acme_jwt

        unless params[:id].to_i == @user.id
          add_acme_headers @new_nonce
          halt_acme_error(403, Bullion::Acme::Errors::Unauthorized,
                          "Accounts can only view or update themselves")
        end

        content_type "application/json"

        {
          status: "valid",
          orders: uri("/accounts/#{@user.id}/orders"),
          contact: @user.contacts
        }.to_json
      rescue Bullion::Acme::Error => e
        content_type "application/problem+json"
        halt 400, { type: e.acme_error, detail: e.message }.to_json
      end

      post "/accounts/:id/orders" do
        parse_acme_jwt

        unless params[:id].to_i == @user.id
          add_acme_headers @new_nonce
          halt_acme_error(403, Bullion::Acme::Errors::Unauthorized,
                          "Accounts can only view or update themselves")
        end

        content_type "application/json"
        add_acme_headers @new_nonce

        {
          orders: @user.orders.map { uri("/orders/#{it.id}") }
        }.to_json
      rescue Bullion::Acme::Error => e
        content_type "application/problem+json"
        halt 400, { type: e.acme_error, detail: e.message }.to_json
      end

      # Endpoint for creating new orders
      # @see https://tools.ietf.org/html/rfc8555#section-7.4
      post "/orders" do
        parse_acme_jwt

        order_valid?(@payload_data)

        # Only identifiers of type "dns" are supported
        identifiers = @payload_data["identifiers"].select { it["type"] == "dns" }

        order = @user.start_order(
          identifiers:,
          not_before: @payload_data["notBefore"],
          not_after: @payload_data["notAfter"]
        )

        content_type "application/json"
        add_acme_headers @new_nonce, additional: { "Location" => uri("/orders/#{order.id}") }

        halt 201, order_data(order).to_json
      rescue Bullion::Acme::Error => e
        content_type "application/problem+json"
        halt 400, { type: e.acme_error, detail: e.message }.to_json
      end

      # Retrieve existing Orders
      post "/orders/:id" do
        parse_acme_jwt

        order = owned_order
        halt_acme_not_found unless order

        content_type "application/json"
        add_acme_headers @new_nonce

        order_data(order).to_json
      rescue Bullion::Acme::Error => e
        content_type "application/problem+json"
        halt 400, { type: e.acme_error, detail: e.message }.to_json
      end

      # Submit an order for finalization/signing
      # @see https://tools.ietf.org/html/rfc8555#section-7.4
      post "/orders/:id/finalize" do
        parse_acme_jwt

        # Ownership is verified before the CSR is parsed or anything is
        # signed: a foreign CSR must never be signed against another
        # account's validated order.
        order = owned_order
        halt_acme_not_found unless order

        content_type "application/json"
        add_acme_headers @new_nonce, additional: { "Location" => uri("/orders/#{order.id}") }

        order_csr = Models::OrderCsr.from_acme_request(order, @payload_data["csr"])

        unless order.ready_for_issuance?
          # Finalize is idempotent for orders that have already been finalized
          halt 200, order_data(order).to_json if %w[processing valid].include?(order.status)

          content_type "application/problem+json"
          halt 403, {
            type: Bullion::Acme::Errors::OrderNotReady.new.acme_error,
            detail: finalize_refusal_detail(order)
          }.to_json
        end

        unless acme_csr_valid?(order_csr)
          content_type "application/problem+json"
          halt 400, {
            type: Bullion::Acme::Errors::BadCsr.new.acme_error,
            detail: "CSR failed validation"
          }.to_json
        end

        cert_id = sign_csr(order_csr.csr, @user.contacts.first).last

        order.certificate_id = cert_id
        order.status = "valid"
        order.save

        order_data(order).to_json
      rescue Bullion::Acme::Errors::UnsupportedCsrKey => e
        content_type "application/problem+json"
        halt 400, { type: e.acme_error, detail: e.message }.to_json
      rescue Bullion::Acme::Error => e
        content_type "application/problem+json"
        halt 422, { type: e.acme_error, detail: e.message }.to_json
      end

      # Shows that the client controls the account private key
      # @see https://tools.ietf.org/html/rfc8555#section-7.5
      post "/authorizations/:id" do
        parse_acme_jwt

        authorization = owned_authorization
        halt_acme_not_found unless authorization

        content_type "application/json"
        add_acme_headers @new_nonce

        data = {
          status: authorization.status,
          expires: authorization.expires,
          identifier: authorization.identifier,
          challenges: authorization.challenges.map do |c|
            chash = {}
            chash[:type] = c.acme_type
            chash[:url] = uri("/challenges/#{c.id}")
            chash[:token] = c.token
            chash[:status] = c.status
            chash[:validated] = c.validated if c.valid_status?

            chash
          end
        }

        data.to_json
      rescue Bullion::Acme::Error => e
        content_type "application/problem+json"
        halt 422, { type: e.acme_error, detail: e.message }.to_json
      end

      # Starts server verification of a challenge (either HTTP call or DNS lookup)
      # @see https://tools.ietf.org/html/rfc8555#section-7.5.1
      post "/challenges/:id" do
        parse_acme_jwt

        # Ownership is verified before triggering validation, so only the
        # account that created an order can cause its challenges to run.
        challenge = owned_challenge
        halt_acme_not_found unless challenge

        content_type "application/json"
        add_acme_headers @new_nonce

        # Oddly enough, cert-manager uses a GET request for retrieving Challenge info
        challenge.client.attempt unless @json_body && @json_body[:payload] == ""

        challenge.reload

        data = {
          type: challenge.acme_type,
          status: challenge.status,
          expires: challenge.expires,
          token: challenge.token,
          url: uri("/challenges/#{challenge.id}")
        }

        if challenge.valid_status?
          data[:validated] = challenge.validated
          advance_validation!(challenge)
        end

        add_link_relation("up", uri("/authorizations/#{challenge.authorization.id}"))

        data.to_json
      rescue Bullion::Acme::Error => e
        content_type "application/problem+json"
        halt 422, { type: e.acme_error, detail: e.message }.to_json
      end

      # Retrieves a signed certificate
      # @see https://tools.ietf.org/html/rfc8555#section-7.4.2
      post "/certificates/:id" do
        parse_acme_jwt
        add_acme_headers @new_nonce

        # The order is scoped to the authenticated account: a certificate
        # from another account behaves exactly like a missing one.
        order = Models::Order.find_by(certificate_id: params[:id], account_id: @user.id)
        if order&.valid_status?
          content_type "application/pem-certificate-chain"

          cert = Models::Certificate.find(params[:id])

          cert.data + Bullion.ca_cert_file
        else
          halt_acme_error(422, Bullion::Acme::Errors::OrderNotReady, "Order not valid")
        end
      rescue Bullion::Acme::Error => e
        content_type "application/problem+json"
        halt 400, { type: e.acme_error, detail: e.message }.to_json
      end

      # Revokes a certificate
      # @see https://tools.ietf.org/html/rfc8555#section-7.6
      post "/revokecert" do
        # The certificate is base64url-encoded DER
        cert = begin
          OpenSSL::X509::Certificate.new(
            Base64.urlsafe_decode64(extract_payload_data["certificate"].to_s)
          )
        rescue ArgumentError, TypeError, OpenSSL::X509::CertificateError
          raise Bullion::Acme::Errors::Malformed, "The certificate could not be decoded"
        end

        # RFC 8555 section 7.6: a revocation is accepted from the account
        # that was issued the certificate, from an account holding valid
        # authorizations for every identifier in the certificate, or when
        # signed with the certificate's own private key (a "jwk" request).
        authenticate_revocation!(cert)

        add_acme_headers @new_nonce

        # Find the certificate in the database by matching the serial
        record = Models::Certificate.find_by(serial: cert.serial.to_i)

        unless record
          content_type "application/problem+json"
          halt 400, {
            type: Bullion::Acme::Errors::BadCertificate.new.acme_error,
            detail: "Certificate not found"
          }.to_json
        end

        # kid-authenticated accounts still need a claim on the certificate;
        # a jwk-authenticated request has already proven possession of the
        # certificate's private key
        halt_acme_not_found if @header_data["kid"] && !revocation_authorized?(@user, record)

        if record.revoked?
          content_type "application/problem+json"
          halt 400, {
            type: Bullion::Acme::Errors::AlreadyRevoked.new.acme_error,
            detail: "Certificate has already been revoked"
          }.to_json
        end

        reason = @payload_data["reason"]
        record.update!(revoked: true, revoked_at: Time.now, revocation_reason: reason)

        halt 200
      rescue Bullion::Acme::Error => e
        content_type "application/problem+json"
        halt 400, { type: e.acme_error, detail: e.message }.to_json
      end
    end
  end
end
