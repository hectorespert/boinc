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

// Create a new account for a user who logged in with OpenID Connect
// and has no account yet (see html/inc/oidc.inc).
// Shows the same form as create_account_form.php,
// minus email address (verified by the provider) and password.

require_once("../inc/boinc_db.inc");
require_once("../inc/util.inc");
require_once("../inc/account.inc");
require_once("../inc/countries.inc");
require_once("../inc/consent.inc");
require_once("../inc/recaptchalib.inc");
require_once("../inc/user_util.inc");
require_once("../inc/oidc.inc");

check_get_args(array("next_url", "teamid"));

$ident = oidc_get_pending();
if (!$ident) {
    error_page(tra("Your login session has expired. Please log in again."));
}
if (project_config_bool("disable_account_creation")
    || project_config_bool("no_web_account_creation")
) {
    error_page("This project has disabled Web account creation");
}

$next_url = sanitize_local_url(get_str('next_url', true));

page_head(
    tra("Create account"), null, null, null, boinc_recaptcha_get_head_extra()
);

echo "<p>".tra("No account exists with this email address. Fill in this form to create one.")."</p>\n";

$teamid = get_int("teamid", true);
if ($teamid) {
    $team = BoincTeam::lookup_id($teamid);
    if ($team && BoincUser::lookup_id($team->userid)) {
        echo "<b>".tra("This account will belong to the team %1 and will have the project preferences of its founder.", "<a href=\"team_display.php?teamid=$team->id\">".htmlspecialchars($team->name)."</a>")."</b><p>";
    } else {
        $teamid = 0;
    }
}

form_start("oidc_register_action.php", "post");
create_account_form($teamid, $next_url, [
    'email' => $ident->email_addr,
    'name' => oidc_suggest_name($ident),
]);
if (recaptcha_public_key()) {
    form_general("", boinc_recaptcha_get_html(recaptcha_public_key()));
}
form_submit(tra("Create account"));
form_end();

page_tail();
?>
