#!/bin/sh
# End-to-end test of OpenID Connect login (html/inc/oidc.inc)
# with a real BOINC web tree, a MySQL/MariaDB database,
# PHP's built-in web server and a mock OIDC provider.
#
# Needs: php-cli (curl, openssl, mysqli, xml, mbstring), python3 + requests,
# and a running MySQL/MariaDB where "$MYSQL" can create databases.
# The database $DB is dropped and re-created.
set -e
MYSQL=${MYSQL:-mysql}
DB=${DB:-boinc_oidc_e2e}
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
$MYSQL $DB -e "update consent_type set enabled=1 where shortname='ENROLL'"

# project web tree
mkdir -p "$P"
cp -r "$SRC/html" "$P/html"
mkdir -p "$P/html/project"
cp "$SRC/html/project.sample/"*.inc "$P/html/project/"
cat >> "$P/html/project/project.inc" <<'PHP'
<?php
define('OIDC_ALLOW_HTTP', 1);   // mock provider is plain HTTP
define('OIDC_PROVIDERS', [
    'mock' => [
        'name' => 'Mock',
        'issuer' => 'http://127.0.0.1:8765',
        'client_id' => 'boinc-test',
        'client_secret' => 's3cret',
    ],
]);
if (getenv('TEST_INVITE')) define('INVITE_CODES', '/^GOOD$/');
?>
PHP
echo "Be nice." > "$P/terms_of_use.txt"
cat > "$P/config.xml" <<XML
<boinc><config>
  <master_url>http://127.0.0.1:8080/</master_url>
  <long_name>OIDC test</long_name>
  <db_name>$DB</db_name>
  <db_host>localhost</db_host>
  <db_user>$DBUSER</db_user>
  <db_passwd>$DBPASS</db_passwd>
</config></boinc>
XML

# mock provider
openssl genrsa -out "$TMP/key.pem" 2048 2>/dev/null
cp "$DIR/idp.php" "$TMP/"
php -S 127.0.0.1:8765 "$TMP/idp.php" >"$TMP/idp.log" 2>&1 &
IDP=$!
trap 'kill $IDP $(cat "$TMP/web.pid" 2>/dev/null) 2>/dev/null; [ -n "$KEEP_TMP" ] || rm -rf "$TMP"' EXIT

NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
    MYSQL="$MYSQL" DB="$DB" PROJECT="$P" IDENT="$TMP/identity.json" WEBPID="$TMP/web.pid" \
    python3 "$DIR/e2e.py"
