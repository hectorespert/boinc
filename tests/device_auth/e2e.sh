#!/bin/sh
# End-to-end test of the OAuth device grant (html/inc/device_auth.inc)
# with a real BOINC web tree, a MySQL/MariaDB database
# and PHP's built-in web server.
#
# If a built BOINC client is found ($CLIENTDIR, default client/ of this tree:
# client/boinc and client/boinccmd), it is attached with
# "boinccmd --project_attach_device" too.
#
# Needs: php-cli (mysqli, xml, mbstring), python3 + requests,
# and a running MySQL/MariaDB where "$MYSQL" can create databases
# and $DBUSER/$DBPASS can use database $DB.
# The database $DB is dropped and re-created.
set -e
MYSQL=${MYSQL:-mysql}
DB=${DB:-boinc_device_e2e}
DBUSER=${DBUSER:-boinc}
DBPASS=${DBPASS:-boinc}
DIR=$(cd "$(dirname "$0")" && pwd)
SRC="$DIR/../.."
TMP=$(mktemp -d)
P="$TMP/project"

# database
$MYSQL -e "drop database if exists $DB; create database $DB"
$MYSQL $DB < "$SRC/db/schema.sql"
$MYSQL $DB < "$SRC/db/constraints.sql"
$MYSQL $DB < "$SRC/db/content.sql"

# project web tree
mkdir -p "$P"
cp -r "$SRC/html" "$P/html"
mkdir -p "$P/html/project"
cp "$SRC/html/project.sample/"*.inc "$P/html/project/"
cat >> "$P/html/project/project.inc" <<'PHP'
<?php
if (!getenv('TEST_DEVICE_OFF')) define('DEVICE_AUTH', true);
define('DEVICE_POLL_INTERVAL', 1);   // keep the test fast
define('DEVICE_MAX_PENDING_PER_IP', 5);
?>
PHP
cat > "$P/config.xml" <<XML
<boinc><config>
  <master_url>http://127.0.0.1:8080/</master_url>
  <long_name>Device grant test</long_name>
  <db_name>$DB</db_name>
  <db_host>localhost</db_host>
  <db_user>$DBUSER</db_user>
  <db_passwd>$DBPASS</db_passwd>
</config></boinc>
XML

trap 'kill $(cat "$TMP/web.pid" "$TMP/client.pid" 2>/dev/null) 2>/dev/null; [ -n "$KEEP_TMP" ] || rm -rf "$TMP"' EXIT

NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
    MYSQL="$MYSQL" DB="$DB" PROJECT="$P" WEBPID="$TMP/web.pid" TESTDIR="$DIR" \
    CLIENTDIR="${CLIENTDIR:-$SRC/client}" CLIENTDATA="$TMP/client" CLIENTPID="$TMP/client.pid" \
    python3 "$DIR/e2e.py"
