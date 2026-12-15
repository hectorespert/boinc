<?php
// This file is part of BOINC.
// http://boinc.berkeley.edu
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

// PROOF OF CONCEPT: OpenID Connect redirect URI.
// The provider redirects the browser here with ?code=...&state=...
// Register <secure URL base>/oidc_callback.php at the provider.

require_once("../inc/boinc_db.inc");
require_once("../inc/util.inc");
require_once("../inc/user_util.inc");
require_once("../inc/consent.inc");
require_once("../inc/oidc.inc");

check_get_args(array("code", "state", "error", "error_description",
    "scope", "authuser", "prompt", "hd", "session_state", "iss"
));

if (get_str("error", true)) {
    // e.g. access_denied when the user cancels
    error_page(tra("Login was cancelled or failed at the provider."));
}

try {
    $st = oidc_check_state(get_str("state", true));
    $provider = oidc_get_provider($st['p']);
    if (!$provider) throw new Exception("provider no longer configured");
    $code = get_str("code", true);
    if (!$code) throw new Exception("missing code");
    $claims = oidc_finish_login($provider, $code, $st);
} catch (Exception $e) {
    error_log("OIDC callback: ".$e->getMessage());
    error_page(tra("Login failed."));
}

list($result, $x) = oidc_find_user($provider, $claims);
$next_url = sanitize_local_url($st['u']);
if (!$next_url) $next_url = HOME_PAGE;

switch ($result) {
case 'user':
    send_cookie('init', "1", true);
    send_cookie('via_web', "1", true);
    // sets the auth cookie, or redirects to terms-of-use if needed
    $next_url = intercept_login($x, $st['perm'] ? true : false, $next_url);
    Header("Location: ".url_base().$next_url);
    break;
case 'register':
    // new account: finish in a form (terms of use, invite code, etc.)
    send_cookie(OIDC_PENDING_COOKIE, $x->pending_token, false);
    $args = "next_url=".urlencode($next_url);
    if (!empty($st['team'])) $args .= "&teamid=".(int)$st['team'];
    Header("Location: ".rtrim(secure_url_base(), "/")."/oidc_register.php?$args");
    break;
default:
    error_page($x);
}
?>
