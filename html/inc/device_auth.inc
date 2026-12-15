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

// PROOF OF CONCEPT: OAuth 2.0 Device Authorization Grant (RFC 8628)
// for attaching a BOINC client to an account.
//
// The client never sees the user's password or account key:
// 1) the client POSTs to device_authorization.php and gets
//    a device_code (secret, kept by the client) and a short user_code;
// 2) the client shows the user_code and the URL of device.php;
// 3) the user opens device.php in any browser, logs in
//    (by any method the project supports) and approves the code;
// 4) the client polls oauth_token.php with the device_code and,
//    once approved, receives the account's *weak* authenticator,
//    which lets it get and report work but not log in or change the account.
//
// See https://github.com/BOINC/boinc/wiki/Reduce_usage_of_authenticator
//
// Enable in html/project/project.inc:
//     define('DEVICE_AUTH', true);

require_once("../inc/boinc_db.inc");
require_once("../inc/util.inc");
require_once("../inc/user.inc");

define('DEVICE_GRANT_TYPE', 'urn:ietf:params:oauth:grant-type:device_code');
if (!defined('DEVICE_CODE_TTL')) define('DEVICE_CODE_TTL', 600);
if (!defined('DEVICE_POLL_INTERVAL')) define('DEVICE_POLL_INTERVAL', 5);
// max. pending requests per IP address, against flooding
if (!defined('DEVICE_MAX_PENDING_PER_IP')) define('DEVICE_MAX_PENDING_PER_IP', 10);

// user codes: 8 letters without vowels (no words, no 0/O 1/I),
// shown as XXXX-XXXX.  20^8 ~ 2.6e10 (RFC 8628 section 6.1)
define('DEVICE_USER_CODE_CHARS', 'BCDFGHJKLMNPQRSTVWXZ');
define('DEVICE_USER_CODE_LEN', 8);

define('DEVICE_STATUS_PENDING', 'P');
define('DEVICE_STATUS_APPROVED', 'A');
define('DEVICE_STATUS_DENIED', 'D');

function device_auth_enabled() {
    return defined('DEVICE_AUTH') && DEVICE_AUTH;
}

// Clients allowed to use the device flow.
// They are public clients (they run on users' computers, so they
// can't keep a secret); they are identified only by client_id.
//
function device_auth_clients() {
    if (defined('DEVICE_AUTH_CLIENTS')) return DEVICE_AUTH_CLIENTS;
    return [
        'boinc-client' => [
            'name' => 'BOINC client',
            'scopes' => ['attach'],
        ],
    ];
}

function device_client_name($client_id) {
    $clients = device_auth_clients();
    return isset($clients[$client_id]) ? $clients[$client_id]['name'] : $client_id;
}

// ---------- JSON responses (RFC 6749 section 5) ----------

function device_json($http_code, $data) {
    http_response_code($http_code);
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    header('Pragma: no-cache');
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function device_error($http_code, $error, $description=null) {
    $x = ['error' => $error];
    if ($description) $x['error_description'] = $description;
    device_json($http_code, $x);
}

function device_require_post() {
    if (!device_auth_enabled()) {
        device_error(404, 'invalid_request', 'device authorization is not enabled');
    }
    if ($_SERVER['REQUEST_METHOD'] != 'POST') {
        header('Allow: POST');
        device_error(405, 'invalid_request', 'use POST');
    }
}

function device_post_param($name) {
    if (!isset($_POST[$name]) || !is_string($_POST[$name])) return '';
    return $_POST[$name];
}

// ---------- codes ----------

function device_random_user_code() {
    $chars = DEVICE_USER_CODE_CHARS;
    $n = strlen($chars);
    $x = '';
    for ($i=0; $i<DEVICE_USER_CODE_LEN; $i++) {
        $x .= $chars[random_int(0, $n-1)];
    }
    return $x;
}

function device_format_user_code($code) {
    return substr($code, 0, 4).'-'.substr($code, 4);
}

// Accept what a user might type: any case, with dashes or spaces.
// Returns the canonical code, or null if it can't be one.
//
function device_normalize_user_code($s) {
    if (!is_string($s)) return null;
    $s = strtoupper(preg_replace('/[\s-]/', '', $s));
    $chars = preg_quote(DEVICE_USER_CODE_CHARS, '/');
    if (!preg_match('/^['.$chars.']{'.DEVICE_USER_CODE_LEN.'}$/', $s)) return null;
    return $s;
}

// The device code is a bearer secret: store only its hash
//
function device_code_hash($device_code) {
    return hash('sha256', $device_code);
}

function device_remote_addr() {
    return isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';
}

// ---------- step 1: device authorization request ----------

// Returns [http_code, response].
//
function device_start($client_id, $scope, $ip_addr) {
    $clients = device_auth_clients();
    if (!$client_id || !isset($clients[$client_id])) {
        return [401, ['error' => 'invalid_client']];
    }
    $allowed = $clients[$client_id]['scopes'];
    $scopes = $scope === '' ? $allowed : array_unique(preg_split('/ +/', trim($scope)));
    foreach ($scopes as $s) {
        if (!in_array($s, $allowed, true)) {
            return [400, ['error' => 'invalid_scope']];
        }
    }
    $scope = implode(' ', $scopes);

    $now = time();
    BoincDeviceAuth::delete_aux("expire_time < $now");

    $ip = BoincDb::escape_string($ip_addr);
    $n = BoincDeviceAuth::count("ip_addr='$ip' and status='".DEVICE_STATUS_PENDING."'");
    if ($n >= DEVICE_MAX_PENDING_PER_IP) {
        // (slow_down is defined only for the token endpoint)
        header('Retry-After: 60');
        return [429, ['error' => 'invalid_request',
            'error_description' => 'too many pending requests from this address']];
    }

    $device_code = bin2hex(random_bytes(32));
    $hash = device_code_hash($device_code);
    $client = BoincDb::escape_string($client_id);
    $sc = BoincDb::escape_string($scope);
    $expire = $now + DEVICE_CODE_TTL;
    $interval = DEVICE_POLL_INTERVAL;

    // user_code is unique: pick one not in use.
    // (A failed insert would print "Database Error" into the JSON.)
    $user_code = null;
    for ($i=0; $i<5; $i++) {
        $c = device_random_user_code();
        if (!BoincDeviceAuth::lookup("user_code='$c'")) {
            $user_code = $c;
            break;
        }
    }
    $id = 0;
    if ($user_code) {
        $id = BoincDeviceAuth::insert(
            "(device_code_hash, user_code, client_id, scope, status, userid, ip_addr, create_time, expire_time, last_poll, poll_interval) values ('$hash', '$user_code', '$client', '$sc', '".DEVICE_STATUS_PENDING."', 0, '$ip', $now, $expire, $now, $interval)"
        );
    }
    if (!$id) {
        return [500, ['error' => 'server_error']];
    }

    $uri = secure_url_base()."device.php";
    $formatted = device_format_user_code($user_code);
    return [200, [
        'device_code' => $device_code,
        'user_code' => $formatted,
        'verification_uri' => $uri,
        'verification_uri_complete' => $uri."?user_code=".urlencode($formatted),
        'expires_in' => DEVICE_CODE_TTL,
        'interval' => $interval,
    ]];
}

// ---------- authorization server metadata (RFC 8414) ----------

function device_metadata() {
    $base = secure_url_base();
    $scopes = [];
    foreach (device_auth_clients() as $c) {
        $scopes = array_merge($scopes, $c['scopes']);
    }
    return [
        'issuer' => rtrim(master_url(), '/'),
        'device_authorization_endpoint' => $base."device_authorization.php",
        'token_endpoint' => $base."oauth_token.php",
        'grant_types_supported' => [DEVICE_GRANT_TYPE],
        'response_types_supported' => [],
        'token_endpoint_auth_methods_supported' => ['none'],
        'scopes_supported' => array_values(array_unique($scopes)),
    ];
}

// ---------- step 3: user approves or denies (device.php) ----------

// A pending, unexpired request with the given (normalized) user code
//
function device_lookup_user_code($user_code) {
    if (!$user_code) return null;
    $now = time();
    return BoincDeviceAuth::lookup(
        "user_code='$user_code' and status='".DEVICE_STATUS_PENDING."' and expire_time >= $now"
    );
}

// Returns true if this call changed the request
// (false if it was already decided or expired meanwhile).
//
function device_decide($dev, $user, $approve) {
    $now = time();
    $status = $approve ? DEVICE_STATUS_APPROVED : DEVICE_STATUS_DENIED;
    $db = BoincDb::get();
    $db->do_query(
        "update DBNAME.oauth_device set status='$status', userid=$user->id where id=$dev->id and status='".DEVICE_STATUS_PENDING."' and expire_time >= $now"
    );
    return $db->affected_rows() == 1;
}

// ---------- step 4: device access token request ----------

// Returns [http_code, response].
//
function device_poll($client_id, $device_code) {
    if (!$client_id || !$device_code) {
        return [400, ['error' => 'invalid_request']];
    }
    $hash = device_code_hash($device_code);
    $dev = BoincDeviceAuth::lookup("device_code_hash='$hash'");
    if (!$dev || !hash_equals($dev->client_id, $client_id)) {
        return [400, ['error' => 'invalid_grant']];
    }
    $now = time();
    if ($dev->expire_time < $now) {
        BoincDeviceAuth::delete_aux("id=$dev->id");
        return [400, ['error' => 'expired_token']];
    }
    if ($dev->status == DEVICE_STATUS_DENIED) {
        BoincDeviceAuth::delete_aux("id=$dev->id");
        return [400, ['error' => 'access_denied']];
    }
    if ($dev->status == DEVICE_STATUS_PENDING) {
        // RFC 8628 3.5: polling too fast -> slow_down, interval += 5 s
        if ($now - $dev->last_poll < $dev->poll_interval) {
            $dev->update("last_poll=$now, poll_interval=poll_interval+5");
            return [400, ['error' => 'slow_down']];
        }
        $dev->update("last_poll=$now");
        return [400, ['error' => 'authorization_pending']];
    }

    // approved: claim it exactly once, even with concurrent polls
    $db = BoincDb::get();
    $db->do_query(
        "delete from DBNAME.oauth_device where id=$dev->id and status='".DEVICE_STATUS_APPROVED."'"
    );
    if ($db->affected_rows() != 1) {
        return [400, ['error' => 'invalid_grant']];
    }
    $user = BoincUser::lookup_id($dev->userid);
    if (!$user || substr($user->authenticator, 0, 1) == 'x') {
        // deleted or disabled since approval
        return [400, ['error' => 'access_denied']];
    }

    // PoC: the credential is the weak authenticator, which the scheduler
    // already accepts (sched/handle_request.cpp) and which can't be used
    // to log in or change the account.  It changes when the user changes
    // password or email address.  A per-device, revocable token would need
    // scheduler changes (see the wiki page).
    return [200, [
        'access_token' => weak_auth($user),
        'token_type' => 'boinc_weak_auth',
        'scope' => $dev->scope,
        'master_url' => master_url(),
        'user_name' => $user->name,
    ]];
}

?>
