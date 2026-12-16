<?php
// This file is part of BOINC.
// https://boinc.berkeley.edu
// Copyright (C) 2026 University of California
//
// BOINC is free software; you can redistribute it and/or modify it
// under the terms of the GNU Lesser General Public License
// as published by the Free Software Foundation,
// either version 3 of the License, or (at your option) any later version.
//
// BOINC is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
// See the GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with BOINC.  If not, see <http://www.gnu.org/licenses/>.

// PROOF OF CONCEPT: web sessions that don't use the authenticator.
// See https://github.com/BOINC/boinc/issues/4087
//
// Before: the "auth" cookie held the account's authenticator,
// which can't expire, can't be revoked, survives logout and password
// changes, and is the same key that every attached client has.
//
// Now:
// - Session: a native PHP session (session_start() etc.)
//   stored in the user_session table by BoincSessionHandler.
//   The cookie (boinc_session) holds a random PHP session id;
//   the table holds only its SHA-256 hash.
//   It ends when the browser closes, or after SESSION_IDLE_TTL
//   seconds without activity.
// - "Stay logged in": a separate cookie (boinc_remember)
//   holding "series.token" (table user_remember).
//   Each use replaces the token (the series stays);
//   a stolen, already-used token is detected and the series revoked.
// - Logout deletes the session and the remember token on the server.
// - Changing the password or email address logs out
//   all other sessions; users can see and end their sessions
//   (sessions.php).
//
// PHP's session API (session_start, session_regenerate_id,
// session_destroy, strict mode) is used to log in and out,
// which happens before any output.
// To find out who is logged in, get_logged_in_user() reads
// the session row directly: it's called on every page, sometimes after
// output has started, when session_start() can't be called, and this
// way pages don't lock or write the session.

require_once("../inc/boinc_db.inc");

if (!defined('SESSION_IDLE_TTL')) define('SESSION_IDLE_TTL', 3600);
if (!defined('SESSION_REMEMBER_TTL')) define('SESSION_REMEMBER_TTL', 30*86400);
if (!defined('SESSION_TOUCH_INTERVAL')) define('SESSION_TOUCH_INTERVAL', 60);
    // update last_activity at most this often
if (!defined('SESSION_REMEMBER_GRACE')) define('SESSION_REMEMBER_GRACE', 60);
    // a just-replaced remember token stays valid this long,
    // for concurrent requests of the same browser
if (!defined('SESSION_LEGACY_AUTH_COOKIE')) define('SESSION_LEGACY_AUTH_COOKIE', true);
    // accept old "auth" cookies (holding the authenticator)
    // and convert them to sessions.  Set false after a transition period;
    // then an authenticator can no longer be used as a web cookie.

define('SESSION_COOKIE', 'boinc_session');
define('SESSION_REMEMBER_COOKIE', 'boinc_remember');

function web_session_id_hash($id) {
    return hash('sha256', $id);
}

function web_session_cookie_path() {
    $url = parse_url(master_url());
    return $url['path'];
}

function web_session_client_info() {
    $ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? $_SERVER['HTTP_USER_AGENT'] : '';
    return [
        BoincDb::escape_string(substr($ip, 0, 64)),
        BoincDb::escape_string(mb_substr($ua, 0, 254)),
    ];
}

// ---------- storage of native PHP sessions ----------

class BoincSessionHandler implements
    SessionHandlerInterface, SessionUpdateTimestampHandlerInterface
{
    public $remember_id = 0;
        // set by the login code: the remember token this session came from

    public function open($path, $name): bool {
        return true;
    }
    public function close(): bool {
        return true;
    }
    public function read($id): string|false {
        $row = BoincUserSession::lookup_valid(web_session_id_hash($id));
        return $row ? $row->data : '';
    }
    public function write($id, $data): bool {
        $hash = web_session_id_hash($id);
        $x = @unserialize($data, ['allowed_classes' => false]);
        $userid = (is_array($x) && isset($x['userid'])) ? (int)$x['userid'] : 0;
        $now = time();
        $d = BoincDb::escape_string($data);
        [$ip, $ua] = web_session_client_info();
        $rid = (int)$this->remember_id;
        $db = BoincDb::get();
        return (bool)$db->do_query(
            "insert into DBNAME.user_session (id_hash, userid, remember_id, data, ip_addr, user_agent, create_time, last_activity) values ('$hash', $userid, $rid, '$d', '$ip', '$ua', $now, $now) on duplicate key update userid=$userid, data='$d', last_activity=$now"
        );
    }
    public function destroy($id): bool {
        BoincUserSession::delete_aux("id_hash='".web_session_id_hash($id)."'");
        return true;
    }
    public function gc($max_lifetime): int|false {
        return web_session_delete_expired();
    }
    // strict mode: only ids this server created are accepted
    public function validateId($id): bool {
        return (bool)BoincUserSession::lookup_valid(web_session_id_hash($id));
    }
    public function updateTimestamp($id, $data): bool {
        $hash = web_session_id_hash($id);
        $now = time();
        $t = $now - SESSION_TOUCH_INTERVAL;
        BoincUserSession::update_aux("last_activity=$now where id_hash='$hash' and last_activity < $t");
        return true;
    }
}

function web_session_delete_expired() {
    $now = time();
    $t = $now - SESSION_IDLE_TTL;
    $db = BoincDb::get();
    BoincUserSession::delete_aux("last_activity < $t");
    $n = $db->affected_rows();
    BoincUserRemember::delete_aux("expire_time < $now");
    return $n;
}

$g_session_handler = null;

// Start a native PHP session; call only before any output.
//
function web_session_start_native() {
    global $g_session_handler;
    if (session_status() == PHP_SESSION_ACTIVE) return true;
    if (headers_sent()) return false;
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_cookies', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_trans_sid', '0');
    ini_set('session.lazy_write', '1');
    ini_set('session.serialize_handler', 'php_serialize');
    ini_set('session.gc_probability', '0');
        // expired sessions are deleted by ops/delete_expired_sessions.php
    ini_set('session.gc_maxlifetime', (string)SESSION_IDLE_TTL);
    // don't let session_start() add no-cache headers to every page
    session_cache_limiter('');
    session_name(SESSION_COOKIE);
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => web_session_cookie_path(),
        'domain' => '',
        'secure' => is_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    $g_session_handler = new BoincSessionHandler();
    session_set_save_handler($g_session_handler, true);
    return session_start();
}

// ---------- "stay logged in" ----------

function web_session_set_remember_cookie($value, $expire) {
    setcookie(SESSION_REMEMBER_COOKIE, $value, [
        'expires' => $expire,
        'path' => web_session_cookie_path(),
        'domain' => '',
        'secure' => is_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

function web_session_clear_cookie($name) {
    setcookie($name, '', [
        'expires' => time() - 3600,
        'path' => web_session_cookie_path(),
        'domain' => '',
        'secure' => is_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

// Returns the id of the new remember token
//
function web_session_remember_create($user) {
    $series = bin2hex(random_bytes(16));
    $token = bin2hex(random_bytes(32));
    $hash = hash('sha256', $token);
    $now = time();
    $expire = $now + SESSION_REMEMBER_TTL;
    [$ip, $ua] = web_session_client_info();
    $id = BoincUserRemember::insert(
        "(series, token_hash, prev_token_hash, prev_valid_until, userid, ip_addr, user_agent, create_time, last_used, expire_time) values ('$series', '$hash', '', 0, $user->id, '$ip', '$ua', $now, $now, $expire)"
    );
    if ($id) web_session_set_remember_cookie("$series.$token", $expire);
    return $id;
}

function web_session_parse_remember_cookie() {
    if (!isset($_COOKIE[SESSION_REMEMBER_COOKIE])) return null;
    $c = $_COOKIE[SESSION_REMEMBER_COOKIE];
    if (!is_string($c) || !preg_match('/^([0-9a-f]{32})\.([0-9a-f]{64})$/', $c, $m)) {
        return null;
    }
    return [$m[1], $m[2]];
}

// Log in with a "stay logged in" cookie.
// Returns the user, or null.
//
function web_session_remember_login() {
    $x = web_session_parse_remember_cookie();
    if (!$x) return null;
    [$series, $token] = $x;
    $r = BoincUserRemember::lookup("series='$series'");
    $now = time();
    if (!$r || $r->expire_time < $now) {
        if ($r) BoincUserRemember::delete_aux("id=$r->id");
        if (!headers_sent()) web_session_clear_cookie(SESSION_REMEMBER_COOKIE);
        return null;
    }
    $hash = hash('sha256', $token);
    $user = BoincUser::lookup_id($r->userid);
    if (!$user || substr($user->authenticator, 0, 1) == 'x') return null;

    if (hash_equals($r->token_hash, $hash)) {
        if (headers_sent()) {
            // can't send new cookies now; accept for this request
            return $user;
        }
        // replace the token (the series stays), and start a session
        $new = bin2hex(random_bytes(32));
        $new_hash = hash('sha256', $new);
        $expire = $now + SESSION_REMEMBER_TTL;
        $until = $now + SESSION_REMEMBER_GRACE;
        $db = BoincDb::get();
        $db->do_query(
            "update DBNAME.user_remember set token_hash='$new_hash', prev_token_hash='$hash', prev_valid_until=$until, last_used=$now, expire_time=$expire where id=$r->id and token_hash='$hash'"
        );
        if ($db->affected_rows() != 1) {
            // a concurrent request replaced it first
            return $user;
        }
        web_session_set_remember_cookie("$series.$new", $expire);
        web_session_login_native($user, $r->id);
        return $user;
    }
    if ($r->prev_token_hash && hash_equals($r->prev_token_hash, $hash)
        && $now <= $r->prev_valid_until
    ) {
        // concurrent request with the token that was just replaced
        return $user;
    }
    // The series is valid but the token isn't: an old token was used
    // after the browser already got a new one.  Somebody copied
    // the cookie.  End everything that came from this series.
    BoincUserSession::delete_aux("remember_id=$r->id");
    BoincUserRemember::delete_aux("id=$r->id");
    if (!headers_sent()) web_session_clear_cookie(SESSION_REMEMBER_COOKIE);
    return null;
}

// ---------- login, logout, current user ----------

function web_session_login_native($user, $remember_id=0) {
    global $g_session_handler;
    if (!web_session_start_native()) return false;
    // new id on login: prevents session fixation;
    // the old session (if any) is destroyed
    session_regenerate_id(true);
    $g_session_handler->remember_id = $remember_id;
    $_SESSION = ['userid' => (int)$user->id, 'login_time' => time()];
    session_write_close();
    return true;
}

// Log a user in to the web site.
// $perm: "stay logged in"
//
function boinc_web_login($user, $perm) {
    global $g_logged_in_user, $got_logged_in_user;
    $remember_id = $perm ? web_session_remember_create($user) : 0;
    web_session_login_native($user, $remember_id);
    if (isset($_COOKIE['auth'])) {
        // old-style cookie
        web_session_clear_cookie('auth');
    }
    $g_logged_in_user = $user;
    $got_logged_in_user = true;
}

function boinc_web_logout() {
    global $g_logged_in_user, $got_logged_in_user;
    $x = web_session_parse_remember_cookie();
    if ($x) {
        $r = BoincUserRemember::lookup("series='$x[0]'");
        if ($r) {
            BoincUserSession::delete_aux("remember_id=$r->id");
            BoincUserRemember::delete_aux("id=$r->id");
        }
        web_session_clear_cookie(SESSION_REMEMBER_COOKIE);
    }
    if (isset($_COOKIE[SESSION_COOKIE]) && is_string($_COOKIE[SESSION_COOKIE])) {
        BoincUserSession::delete_aux(
            "id_hash='".web_session_id_hash($_COOKIE[SESSION_COOKIE])."'"
        );
        web_session_clear_cookie(SESSION_COOKIE);
    }
    if (session_status() == PHP_SESSION_ACTIVE) {
        session_destroy();
    }
    if (isset($_COOKIE['auth'])) {
        web_session_clear_cookie('auth');
    }
    $g_logged_in_user = null;
    $got_logged_in_user = false;
}

// The current session row, or null.
// Doesn't start a PHP session (see above).
//
function web_session_current() {
    if (!isset($_COOKIE[SESSION_COOKIE])) return null;
    $id = $_COOKIE[SESSION_COOKIE];
    if (!is_string($id) || !preg_match('/^[a-zA-Z0-9,-]{22,256}$/', $id)) {
        return null;
    }
    return BoincUserSession::lookup_valid(web_session_id_hash($id));
}

// Who is logged in: session, then "stay logged in" cookie,
// then (during the transition) an old "auth" cookie.
// Called by get_logged_in_user().
//
function web_session_logged_in_user() {
    $s = web_session_current();
    if ($s) {
        $x = @unserialize($s->data, ['allowed_classes' => false]);
        $userid = is_array($x) && isset($x['userid']) ? (int)$x['userid'] : 0;
        if ($userid && $userid == $s->userid) {
            $user = BoincUser::lookup_id($userid);
            if ($user && substr($user->authenticator, 0, 1) != 'x') {
                $now = time();
                if ($now - $s->last_activity > SESSION_TOUCH_INTERVAL) {
                    BoincUserSession::update_aux(
                        "last_activity=$now where id_hash='$s->id_hash'"
                    );
                }
                return $user;
            }
        }
    }
    $user = web_session_remember_login();
    if ($user) return $user;

    if (SESSION_LEGACY_AUTH_COOKIE && isset($_COOKIE['auth'])
        && is_string($_COOKIE['auth'])
    ) {
        $auth = BoincDb::escape_string($_COOKIE['auth']);
        $user = BoincUser::lookup("authenticator='$auth'");
        if ($user && !headers_sent()) {
            // convert to a session; old cookies were "stay logged in"
            boinc_web_login($user, true);
        }
        return $user;
    }
    return null;
}

// End sessions and "stay logged in" tokens of a user,
// e.g. after a password change.
// $keep_current: except the one of this request.
//
function web_session_end_all($userid, $keep_current=false) {
    $userid = (int)$userid;
    $keep_session = '';
    $keep_remember = '';
    if ($keep_current) {
        $s = web_session_current();
        if ($s) {
            $keep_session = " and id_hash<>'$s->id_hash'";
            if ($s->remember_id) $keep_remember = " and id<>$s->remember_id";
        }
        $x = web_session_parse_remember_cookie();
        if ($x) {
            $r = BoincUserRemember::lookup("series='$x[0]'");
            if ($r && $r->userid == $userid) $keep_remember = " and id<>$r->id";
        }
    }
    BoincUserSession::delete_aux("userid=$userid $keep_session");
    BoincUserRemember::delete_aux("userid=$userid $keep_remember");
}

?>
