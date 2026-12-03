# frozen_string_literal: true

# Puma configuration for Bullion. Replaces the Itsi configuration file.
#
# Each request is served in its own fiber (via `fiber_per_request`) so that
# ActiveSupport execution state and ActiveRecord connection leases stay
# isolated per request, matching the fiber-per-request semantics Itsi provided.

env = ENV.fetch("APP_ENV", ENV.fetch("RACK_ENV", "development"))

# Number of worker processes to spawn. 0 means single mode (one process).
workers ENV["WORKERS"]&.to_i || (env == "development" ? 1 : 0)

# Number of threads to spawn per worker process.
threads ENV.fetch("THREADS", 3).to_i

# Load the application before forking workers.
preload_app!

bind "tcp://0.0.0.0:#{ENV.fetch("BULLION_PORT", 9292)}"

rackup "./config.ru"

# Run each request in its own fiber (clean slate per request).
fiber_per_request

# Number of seconds to wait for workers to gracefully shut down before killing them.
worker_shutdown_timeout 5

# Clean up any non-threadsafe resources before forking a new worker.
before_fork do
end

# Reinitialize any non-threadsafe resources after forking a new worker.
before_worker_boot do
end
