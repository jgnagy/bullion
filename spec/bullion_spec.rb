# frozen_string_literal: true

require "open3"

RSpec.describe Bullion do
  it "has a version number" do
    expect(Bullion::VERSION).not_to be_nil
  end

  it "provides access to the CA's private key" do
    expect(described_class.ca_key).to be_an(OpenSSL::PKey::RSA)
  end

  it "provides access to the CA's public key" do
    expect(described_class.ca_cert).to be_an(OpenSSL::X509::Certificate)
  end

  it "validates its configuration" do
    expect { described_class.validate_config! }.not_to raise_exception
  end

  it "supports re-reading keys from the filesystem" do
    expect(described_class.rotate_keys!).to be(true)
  end

  describe "CA secret configuration" do
    let(:project_root) { File.expand_path("..", __dir__) }

    describe ".resolve_ca_secret" do
      it "prefers an explicitly configured passphrase" do
        expect(described_class.resolve_ca_secret("s3cret", "production")).to eq("s3cret")
      end

      it "falls back to the development-only passphrase in development" do
        expect(described_class.resolve_ca_secret(nil, "development")).to eq(Bullion::DEV_ONLY_SECRET)
      end

      it "falls back to the development-only passphrase in test" do
        expect(described_class.resolve_ca_secret(nil, "test")).to eq(Bullion::DEV_ONLY_SECRET)
      end

      it "does not fall back to a well-known passphrase in production" do
        expect(described_class.resolve_ca_secret(nil, "production")).to be_nil
      end

      it "does not fall back to a well-known passphrase when RACK_ENV is unset" do
        expect(described_class.resolve_ca_secret(nil, nil)).to be_nil
      end

      it "treats a blank passphrase as unset" do
        expect(described_class.resolve_ca_secret("", "production")).to be_nil
        expect(described_class.resolve_ca_secret("   ", "development")).to eq(Bullion::DEV_ONLY_SECRET)
      end
    end

    describe ".validate_config!" do
      around do |example|
        original_secret = described_class.config.ca.secret
        example.run
        described_class.config.ca.secret = original_secret
      end

      it "raises a ConfigError naming CA_SECRET when the passphrase is unset" do
        described_class.config.ca.secret = nil
        expect { described_class.validate_config! }.to(
          raise_error(Bullion::ConfigError, /CA_SECRET/)
        )
      end

      it "raises a ConfigError naming CA_SECRET when the passphrase is blank" do
        described_class.config.ca.secret = ""
        expect { described_class.validate_config! }.to(
          raise_error(Bullion::ConfigError, /CA_SECRET/)
        )
      end

      it "raises a ConfigError naming CA_SECRET when the passphrase is not a String" do
        described_class.config.ca.secret = 12_345
        expect { described_class.validate_config! }.to(
          raise_error(Bullion::ConfigError, /CA_SECRET/)
        )
      end

      it "accepts a configured passphrase" do
        described_class.config.ca.secret = "s3cret"
        expect { described_class.validate_config! }.not_to raise_error
      end
    end

    # Booting Bullion runs the configuration load path (resolving CA_SECRET) and
    # then validates it, so these examples boot a real process in a subprocess.
    describe "booting" do
      let(:boot_script) do
        <<~'RUBY'
          require "bullion"
          $stdout.sync = true
          puts "SECRET_SET=#{!Bullion.config.ca.secret.to_s.strip.empty?}"
          puts "DEV_DEFAULT=#{Bullion.config.ca.secret == Bullion::DEV_ONLY_SECRET}"
          begin
            Bullion.validate_config!
            puts "RESULT=booted"
          rescue Bullion::ConfigError => e
            puts "RESULT=config_error"
            warn e.message
            exit 1
          end
        RUBY
      end

      def boot(env = {})
        Open3.capture3(
          {
            "BUNDLE_GEMFILE" => ENV.fetch("BUNDLE_GEMFILE", File.join(project_root, "Gemfile")),
            "RUBYOPT" => "-rbundler/setup",
            "CA_SECRET" => nil
          }.merge(env),
          RbConfig.ruby, "-e", boot_script,
          chdir: project_root
        )
      end

      it "refuses to boot in production when CA_SECRET is unset" do
        stdout, stderr, status = boot("RACK_ENV" => "production")

        expect(status).not_to be_success
        expect(stdout).to include("SECRET_SET=false")
        expect(stdout).to include("DEV_DEFAULT=false")
        expect(stdout).to include("RESULT=config_error")
        expect(stderr).to include("CA_SECRET")
      end

      it "boots in development without CA_SECRET using the development-only passphrase" do
        stdout, stderr, = boot("RACK_ENV" => "development")

        expect(stdout).to include("SECRET_SET=true")
        expect(stdout).to include("DEV_DEFAULT=true")
        expect(stderr).not_to include("Missing or invalid CA_SECRET")
      end

      it "boots in production when CA_SECRET is set" do
        stdout, stderr, = boot("RACK_ENV" => "production", "CA_SECRET" => "s3cret")

        expect(stdout).to include("SECRET_SET=true")
        expect(stdout).to include("DEV_DEFAULT=false")
        expect(stderr).not_to include("Missing or invalid CA_SECRET")
      end
    end
  end

  describe "CA signing digest configuration" do
    around do |example|
      original_digest = described_class.config.ca.signing_digest
      example.run
      described_class.config.ca.signing_digest = original_digest
    end

    describe ".validate_config!" do
      it "raises a ConfigError for an unknown CA_SIGNING_DIGEST" do
        described_class.config.ca.signing_digest = "sha1"
        expect { described_class.validate_config! }.to(
          raise_error(Bullion::ConfigError, /CA_SIGNING_DIGEST/)
        )
      end

      it "accepts each recognized CA_SIGNING_DIGEST" do
        Bullion::SIGNING_DIGESTS.each do |digest|
          described_class.config.ca.signing_digest = digest
          expect { described_class.validate_config! }.not_to raise_error
        end
      end
    end

    it "normalizes the CA_SIGNING_DIGEST value case-insensitively" do
      described_class.config.ca.signing_digest = "SHA384"
      expect(described_class.config.ca.signing_digest).to eq("sha384")
    end
  end

  # Puma serves each request in its own Fiber (via `fiber_per_request`), but
  # all fibers on a thread share an ActiveSupport execution context by default.
  # ActiveRecord keys connection leases off ActiveSupport::IsolatedExecutionState,
  # so without fiber isolation concurrent request fibers would share (and race
  # on) a single database connection, which Trilogy rejects with
  # Trilogy::SynchronizationError.
  # @see https://github.com/jgnagy/bullion/issues/116
  describe "fiber-based database isolation" do
    it "uses fiber-level ActiveSupport isolation" do
      expect(ActiveSupport::IsolatedExecutionState.isolation_level).to eq(:fiber)
    end

    it "gives each fiber a distinct execution context" do
      contexts = Queue.new

      2.times do
        Fiber.new { contexts << ActiveSupport::IsolatedExecutionState.context }.resume
      end

      execution_contexts = Array.new(contexts.size) { contexts.pop }

      expect(execution_contexts.uniq.size).to eq(2)
    end
  end

  describe ".ca_key_from_pem" do
    context "with RSA keys" do
      it "loads RSA keys through the typed constructor" do
        key = OpenSSL::PKey::RSA.new(2048)
        loaded = described_class.ca_key_from_pem(key.to_pem)
        expect(loaded).to be_a(OpenSSL::PKey::RSA)
      end
    end

    context "with EC keys" do
      it "loads EC keys through the typed constructor" do
        key = OpenSSL::PKey::EC.generate("prime256v1")
        loaded = described_class.ca_key_from_pem(key.to_pem)
        expect(loaded).to be_a(OpenSSL::PKey::EC)
      end
    end

    context "with Ed25519 keys" do
      it "loads Ed25519 keys through the generic PEM reader" do
        key = OpenSSL::PKey.generate_key("ED25519")
        pem = key.private_to_pem
        loaded = described_class.ca_key_from_pem(pem)
        expect(loaded).to be_a(OpenSSL::PKey::PKey)
      end
    end

    context "with ML-DSA keys" do
      it "loads ML-DSA keys through the generic PEM reader" do
        key = OpenSSL::PKey.generate_key("ML-DSA-65")
        pem = key.private_to_pem
        loaded = described_class.ca_key_from_pem(pem)
        expect(loaded).to be_a(OpenSSL::PKey::PKey)
      end
    end

    context "with ML-KEM keys" do
      it "loads ML-KEM keys through the generic PEM reader" do
        key = OpenSSL::PKey.generate_key("ML-KEM-768")
        pem = key.private_to_pem
        loaded = described_class.ca_key_from_pem(pem)
        expect(loaded).to be_a(OpenSSL::PKey::PKey)
      end
    end

    context "with unparseable PEM data" do
      it "raises" do
        expect { described_class.ca_key_from_pem("not a pem") }
          .to raise_error(OpenSSL::PKey::PKeyError)
      end
    end

    context "with an encrypted ML-DSA key" do
      around do |example|
        original_secret = described_class.config.ca.secret
        described_class.config.ca.secret = "s3cret"
        example.run
      ensure
        described_class.config.ca.secret = original_secret
      end

      it "loads the key with the configured passphrase" do
        key = OpenSSL::PKey.generate_key("ML-DSA-65")
        pem = key.private_to_pem(OpenSSL::Cipher.new("aes-256-cbc"), "s3cret")
        loaded = described_class.ca_key_from_pem(pem)
        expect(loaded).to be_a(OpenSSL::PKey::PKey)
      end
    end

    context "with an encrypted ML-DSA key and a wrong passphrase" do
      around do |example|
        original_secret = described_class.config.ca.secret
        described_class.config.ca.secret = "wrong"
        example.run
      ensure
        described_class.config.ca.secret = original_secret
      end

      it "raises" do
        key = OpenSSL::PKey.generate_key("ML-DSA-65")
        pem = key.private_to_pem(OpenSSL::Cipher.new("aes-256-cbc"), "s3cret")
        expect { described_class.ca_key_from_pem(pem) }
          .to raise_error(OpenSSL::PKey::PKeyError)
      end
    end
  end
end
