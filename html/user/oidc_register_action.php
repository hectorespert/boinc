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

// Handler for oidc_register.php: create the account and log in.
// Uses the same checks as create_account_action.php
// (see validate_post_make_user() in user_util.inc).

require_once("../inc/boinc_db.inc");
require_once("../inc/util.inc");
require_once("../inc/consent.inc");
require_once("../inc/recaptchalib.inc");
require_once("../inc/user_util.inc");
require_once("../inc/oidc.inc");

$ident = oidc_get_pending();
if (!$ident) {
    error_page(tra("Your login session has expired. Please log in again."));
}

check_web_account_creation();
list($myconsent, $ctid) = check_post_consent();
list($teamid, $project_prefs) = get_post_team();
$invite_code = check_post_invite_code();
$new_name = check_post_user_name();
$email_addr = $ident->email_addr;     // verified by the provider
check_new_email_addr($email_addr);
list($country, $postal_code) = get_post_country_postal_code();

// claim the pending identity, so that a double submit
// can't create two accounts
$token = BoincDb::escape_string($ident->pending_token);
$db = BoincDb::get();
$db->do_query("update user_oidc set pending_token='' where id=$ident->id and userid=0 and pending_token='$token'");
if ($db->affected_rows() != 1) {
    error_page(tra("Your login session has expired. Please log in again."));
}

// the user has no password; they can set one with "forgot password"
$passwd_hash = md5(random_string().$email_addr);
$user = make_user(
    $email_addr, $new_name, $passwd_hash,
    $country, $postal_code, $project_prefs, $teamid
);
if (!$user) {
    show_error(tra("Couldn't create account").": ".BoincDb::error());
}
// the provider verified the address
$user->update("email_validated=1");
finish_new_web_user($user, $myconsent, $ctid, $invite_code);
$ident->update("userid=$user->id");
clear_cookie(OIDC_PENDING_COOKIE);

$next_url = sanitize_local_url(post_str('next_url', true));
if (!$next_url) $next_url = HOME_PAGE;
send_cookie('init', "1", true);
send_cookie('via_web', "1", true);
send_cookie('auth', $user->authenticator, true);
Header("Location: ".url_base().$next_url);
?>
