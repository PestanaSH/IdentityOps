#!/bin/sh
set -eu
# Apply database migrations before serving (idempotent).
alembic upgrade head
exec "$@"
