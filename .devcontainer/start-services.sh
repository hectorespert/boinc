#!/bin/sh
# Start Apache inside the dev container (there is no init system).
# MariaDB runs in its own container ("db" in compose.yaml).
set -e

sudo apache2ctl start 2>/dev/null || sudo apache2ctl restart
