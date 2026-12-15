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

// Where the user approves a device (a BOINC client) that wants to
// attach to their account with the OAuth device grant (RFC 8628).
// The client tells the user to open this page and enter a code;
// verification_uri_complete passes it as ?user_code=
// See html/inc/device_auth.inc

require_once("../inc/device_auth.inc");

check_get_args(array("user_code"));

if (!device_auth_enabled()) {
    error_page(tra("This feature is not enabled on this project."));
}

// redirects to the login page (and back here) if not logged in
$user = get_logged_in_user();

function show_code_form($error=null) {
    if ($error) {
        echo "<div class=\"alert alert-danger\">$error</div>";
    }
    echo "<p>".tra("Enter the code shown by the BOINC program on your computer.")."</p>";
    form_start("device.php", "get");
    form_input_text(tra("Code"), "user_code", "", "text",
        'autocomplete="off" autocapitalize="characters" placeholder="XXXX-XXXX"'
    );
    form_submit(tra("Continue"));
    form_end();
}

function show_confirm($dev, $user) {
    $code = device_format_user_code($dev->user_code);
    $ago = max(0, time() - $dev->create_time);
    echo "<p>".tra("A computer is asking to be attached to your account %1.",
        "<b>".htmlspecialchars($user->name)."</b>"
    )."</p>";
    echo "<p>".tra("Only approve if you started this yourself, just now, on a computer you control.
If someone sent you this code or this link, deny it.")."</p>";
    form_start("device_action.php", "post");
    echo form_tokens();
    form_input_hidden("user_code", $code);
    form_attr(tra("Code"), "<code>$code</code>");
    form_attr(tra("Program"), htmlspecialchars(device_client_name($dev->client_id)));
    form_attr(tra("Requested"), tra("%1 seconds ago", $ago));
    form_attr(tra("From IP address"), htmlspecialchars($dev->ip_addr));
    form_attr(tra("It will be able to"),
        tra("get and report work for your account. It will not be able to log in to your account or change it.")
    );
    form_general("", sprintf(
        '<button type="submit" name="action" value="approve" class="btn btn-success" %s>%s</button>
        &nbsp; <button type="submit" name="action" value="deny" class="btn btn-default">%s</button>',
        button_style('green'), tra("Approve"), tra("Deny")
    ));
    form_end();
}

page_head(tra("Attach a computer"));
$input = get_str("user_code", true);
if ($input === null || $input === '') {
    show_code_form();
} else {
    $dev = device_lookup_user_code(device_normalize_user_code($input));
    if ($dev) {
        show_confirm($dev, $user);
    } else {
        // slow down guessing
        sleep(LOGIN_FAIL_SLEEP_SEC);
        show_code_form(tra("This code is invalid or has expired. Check it, or start again on your computer."));
    }
}
page_tail();
?>
