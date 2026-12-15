<?php
// This file is part of BOINC.
// http://boinc.berkeley.edu
// Copyright (C) 2008 University of California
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

require_once("../inc/db.inc");
require_once("../inc/util.inc");
require_once("../inc/account.inc");
require_once("../inc/oidc.inc");

check_get_args(array("next_url"));

$next_url = get_str('next_url', true);
if ($next_url) {
    $next_url = urldecode($next_url);
    $next_url = sanitize_local_url($next_url);
    $next_url = urlencode($next_url);
}

$user = get_logged_in_user(false);
if ($user) {
    page_head(tra("Already logged in"));
    row2(tra("You are logged in as %1.", $user->name),
        sprintf(' <a href="logout.php?%s">%s</a>',
            url_tokens(),
            tra("Log out")
        )
    );
    page_tail();
    exit;
}

page_head(tra("Log in to ".PROJECT));

// OpenID Connect login buttons (proof of concept; see inc/oidc.inc)
//
if (oidc_enabled()) {
    foreach (array_keys(OIDC_PROVIDERS) as $key) {
        $p = oidc_get_provider($key);
        if (!$p) continue;
        show_button(
            sprintf("oidc_login.php?provider=%s&stay_logged_in=1&next_url=%s",
                urlencode($key), $next_url
            ),
            tra("Log in with %1", htmlspecialchars($p['name']))
        );
        echo " ";
    }
    echo "<p></p>\n";
}

login_form($next_url);

if (!project_config_bool("disable_account_creation")
    && !project_config_bool("no_web_account_creation")
) {
    show_button(
        "create_account_form.php?next_url=$next_url",
        tra("Create account")
    );
}

page_tail();
?>
