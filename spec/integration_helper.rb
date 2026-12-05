# frozen_string_literal: true

require "bundler/setup"
require "acme-client"
require "socket"

require "rack/test"
require "bullion"

ActiveRecord::Base.establish_connection(ENV.fetch("DATABASE_URL", nil))
ActiveRecord::Base.logger = Bullion::LOGGER

# The ACME endpoint the integration examples talk to. Keeping the port in one
# place means the boot wait and the examples agree when BULLION_PORT is set.
module IntegrationServer
  module_function

  def port
    Integer(ENV.fetch("BULLION_PORT", "9292"))
  end

  def integration_acme_url(path = "")
    "http://localhost:#{port}/acme#{path}"
  end
end

# Waits for the Puma process started by `rake demo` to accept TCP connections
# before any integration example runs. Puma's startup time is not bounded, so
# connecting inside `before(:all)` could race the listener and fail with
# ECONNREFUSED. This retries for a bounded window and, when the server cannot
# come up, raises a single descriptive error with the boot log instead of the
# bare connection error.
module IntegrationBoot
  module_function

  HOST = "127.0.0.1"
  TIMEOUT_SECONDS = 30
  RETRY_INTERVAL = 0.1
  LOG_LINE_LIMIT = 200

  def wait!(port: IntegrationServer.port, timeout: TIMEOUT_SECONDS)
    deadline = monotonic_now + timeout
    loop do
      return if accepting?(port)

      pid = daemon_pid
      if pid && !process_alive?(pid)
        raise boot_failure(port,
                           "the Puma process (pid #{pid}) exited before accepting connections")
      end
      break if monotonic_now >= deadline

      sleep RETRY_INTERVAL
    end

    raise boot_failure(port, "it did not accept connections within #{timeout} seconds")
  end

  def accepting?(port)
    TCPSocket.new(HOST, port).close
    true
  rescue SystemCallError, SocketError
    false
  end

  def monotonic_now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def daemon_pid
    path = File.join(tmp_dir, "daemon.pid")
    return unless File.exist?(path)

    Integer(File.read(path).strip)
  rescue ArgumentError
    nil
  end

  def process_alive?(pid)
    Process.kill(0, pid)
    true
  rescue Errno::ESRCH
    false
  rescue Errno::EPERM
    true
  end

  def tmp_dir
    File.expand_path("../tmp", __dir__)
  end

  def boot_failure(port, reason)
    <<~MESSAGE
      Bullion integration server is not available on #{HOST}:#{port}: #{reason}.

      The integration suite expects `rake demo` to have started Puma before the
      examples run. Start it with `bundle exec rake demo` (or run the full
      `bundle exec rake test`) and check #{puma_log_path}.

      #{log_section}
    MESSAGE
  end

  # Only report the log when this run's `rake demo` actually wrote a pid file.
  # Otherwise puma.log could be a leftover from an earlier successful run,
  # which would contradict the "server is unavailable" message above.
  def log_section
    return "No current Puma log: `rake demo` did not start a server." unless daemon_pid

    excerpt = log_excerpt
    return "Puma log #{puma_log_path} is missing or empty." unless excerpt

    "Puma log:\n#{excerpt}"
  end

  def puma_log_path
    File.join(tmp_dir, "puma.log")
  end

  # Boot crashes end with a backtrace, so a very short tail can hide the
  # exception message that caused them. Keep enough of the log to retain the
  # root cause while still bounding the output.
  def log_excerpt
    return unless File.exist?(puma_log_path)

    lines = File.readlines(puma_log_path, chomp: true)
    return if lines.empty?

    selected = lines.last(LOG_LINE_LIMIT)
    omitted = lines.size - selected.size
    prefix = omitted.positive? ? "(#{omitted} earlier lines omitted)\n" : ""
    "#{prefix}#{selected.join("\n")}\n"
  end
end

RSpec.configure do |config|
  config.include IntegrationServer
  config.include Rack::Test::Methods

  # Enable flags like --only-failures and --next-failure
  config.example_status_persistence_file_path = ".rspec_status"

  # Disable RSpec exposing methods globally on `Module` and `main`
  config.disable_monkey_patching!

  config.expect_with :rspec do |c|
    c.syntax = :expect
  end

  # Runs before `before(:all)` hooks, so no example can reach the network
  # before Puma is accepting requests.
  config.before(:suite) { IntegrationBoot.wait! }
end
