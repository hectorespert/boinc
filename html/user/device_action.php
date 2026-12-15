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

// Handles the approve/deny form of device.php
// See html/inc/device_auth.inc

require_once("../inc/device_auth.inc");

if (!device_auth_enabled()) {
    error_page(tra("This feature is not enabled on this project."));
}
$user = get_logged_in_user();
check_tokens();

$action = post_str("action");
$dev = device_lookup_user_code(device_normalize_user_code(post_str("user_code")));
if (!$dev || !in_array($action, ["approve", "deny"], true)
    || !device_decide($dev, $user, $action == "approve")
) {
    error_page(tra("This code is invalid, has expired or was already used. Start again on your computer."));
}

page_head(tra("Attach a computer"));
if ($action == "approve") {
    echo "<p>".tra("Approved. Your computer will be attached to your account within a few seconds; you can close this page.")."</p>";
} else {
    echo "<p>".tra("Denied. The computer was not attached to your account.")."</p>";
}
page_tail();
?>
