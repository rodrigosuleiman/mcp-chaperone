#!/usr/bin/env bash
# Starts a PostgreSQL for one continuous integration job and hands its address to the
# later steps as CHAPERONE_TEST_DATABASE_URL.
#
# The server is started here instead of as a service container because macOS runners
# have no Docker. It listens on the loopback interface only, trusts local connections,
# and lives in the job's temporary directory, which is discarded with the runner.
#
# Expects the variables every GitHub Actions job has: RUNNER_TEMP, RUNNER_OS, GITHUB_ENV.
set -euo pipefail

: "${RUNNER_TEMP:?RUNNER_TEMP is not set}"
: "${RUNNER_OS:?RUNNER_OS is not set}"
: "${GITHUB_ENV:?GITHUB_ENV is not set}"

readonly PORT=54329
readonly DATA="$RUNNER_TEMP/pgdata"
readonly LOG="$RUNNER_TEMP/postgres.log"

# Prints the directory that holds initdb and pg_ctl, or fails.
find_bin() {
  local candidate
  for candidate in \
    "$(dirname "$(command -v initdb 2>/dev/null || echo /nonexistent/initdb)")" \
    /usr/lib/postgresql/*/bin \
    /opt/homebrew/opt/postgresql@*/bin \
    /usr/local/opt/postgresql@*/bin; do
    if [ -x "$candidate/initdb" ] && [ -x "$candidate/pg_ctl" ]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

if ! bin="$(find_bin)"; then
  if [ "$RUNNER_OS" = "macOS" ]; then
    brew install postgresql@17
  else
    sudo apt-get update
    sudo apt-get install --yes postgresql
  fi
  bin="$(find_bin)"
fi

"$bin/initdb" --pgdata "$DATA" --username postgres --auth trust \
  --encoding UTF8 --locale C >/dev/null
"$bin/pg_ctl" --pgdata "$DATA" --log "$LOG" --wait \
  --options "-p $PORT -c listen_addresses=127.0.0.1 -c unix_socket_directories=''" \
  start || {
  cat "$LOG"
  exit 1
}

echo "CHAPERONE_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:$PORT/postgres" >>"$GITHUB_ENV"
