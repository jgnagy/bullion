#!/bin/sh

# Starts the server. The runtime image ships the installed gem tree (not a
# Gemfile), so bundler is intentionally not used here.
puma -C config/puma.rb
