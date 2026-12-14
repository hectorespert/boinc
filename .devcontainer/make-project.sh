#!/bin/sh
# Create (or recreate) a local BOINC project from the current source tree.
# Build the server first: ./_autosetup && ./configure --enable-server ... && make
#
# Usage: .devcontainer/make-project.sh [name]   (default: boincdev)
set -e

NAME=${1:-boincdev}
SRC=$(cd "$(dirname "$0")/.." && pwd)
PROOT=$HOME/projects/$NAME

if [ ! -x "$SRC/sched/cgi" ]; then
    echo "sched/cgi not found: build the server first" >&2
    exit 1
fi

[ -f "$PROOT/bin/stop" ] && (cd "$PROOT" && bin/stop) || true

cd "$SRC/tools"
./make_project \
    --no_query --delete_prev_inst --drop_db_first \
    --srcdir "$SRC" \
    --project_root "$PROOT" \
    --url_base http://localhost:8080/ \
    --db_host db --db_user boinc --db_passwd boinc \
    "$NAME" "$NAME@dev"

# Local dev: don't send sign-up emails/IPs to stopforumspam.com.
sed -i 's/define("USE_STOPFORUMSPAM", true)/define("USE_STOPFORUMSPAM", false)/' \
    "$PROOT/html/project/project.inc"

# Apache (www-data) writes uploads, cache and logs as a member of our group.
chmod -R g+w "$PROOT/upload" "$PROOT/html/cache" "$PROOT/log_"* 2>/dev/null || true
chmod g+rx "$PROOT"

sudo cp "$PROOT/$NAME.httpd.conf" /etc/apache2/sites-enabled/
sudo apache2ctl graceful

cd "$PROOT"
bin/xadd
bin/start

echo
echo "Project ready: http://localhost:8080/$NAME/   (ops: http://localhost:8080/${NAME}_ops/)"
echo "Update web/daemons after code changes:  cd $SRC/tools && ./upgrade --srcdir $SRC $NAME   (--web_only for PHP only)"
