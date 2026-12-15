#!/bin/sh
# Tests for the OpenID Connect proof of concept (html/inc/oidc.inc)
# against a local mock provider. Needs php-cli with curl and openssl.
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d)
openssl genrsa -out "$TMP/key.pem" 2048 2>/dev/null
openssl genrsa -out "$TMP/other.pem" 2048 2>/dev/null
cp "$DIR/idp.php" "$DIR/test.php" "$TMP/"
php -S 127.0.0.1:8765 "$TMP/idp.php" >/dev/null 2>&1 &
PID=$!
trap 'kill $PID; rm -rf "$TMP"' EXIT
sleep 1
cd "$DIR/../../html/user"
NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 php "$TMP/test.php"
