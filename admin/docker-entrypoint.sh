#!/bin/sh
# Run migrations and first-run setup, then hand over to supervisord.
set -eu
python -m eznginx.startup
exec supervisord -c /opt/eznginx/supervisord.conf
