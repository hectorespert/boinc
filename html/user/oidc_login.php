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

// PROOF OF CONCEPT: start an OpenID Connect login.
// URL: oidc_login.php?provider=<key>[&next_url=...][&stay_logged_in=1][&teamid=N]
// teamid: if a new account is created, pre-enroll it in this team
// See html/inc/oidc.inc for configuration.

require_once("../inc/util.inc");
require_once("../inc/oidc.inc");

check_get_args(array("provider", "next_url", "stay_logged_in", "teamid"));

$provider = oidc_get_provider(get_str("provider", true));
if (!$provider) {
    error_page(tra("Unknown login provider"));
}

$next_url = sanitize_local_url(get_str("next_url", true));
if (!$next_url) $next_url = HOME_PAGE;
$perm = get_str("stay_logged_in", true) ? true : false;

try {
    $url = oidc_begin_login($provider, $next_url, $perm, get_int("teamid", true));
} catch (Exception $e) {
    error_log("OIDC begin (".$provider['key']."): ".$e->getMessage());
    error_page(tra("Can't contact %1. Please try again later.", $provider['name']));
}
Header("Location: $url");
?>
