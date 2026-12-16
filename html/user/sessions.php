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

// Show a user's logged-in web sessions and "stay logged in" devices,
// and let them end any of them.

require_once("../inc/util.inc");

check_get_args([]);

$user = get_logged_in_user();
$cur = web_session_current();
$cur_remember = web_session_parse_remember_cookie();

page_head(tra("Logged-in sessions"));

echo "<p>".tra("These are the places where you're logged in to this web site.  If you don't recognize one, end it and change your password.")."</p>
    <p>".tra("Changing your password or email address ends all sessions except this one.")."</p>
    <p class=\"small\">".tra("This doesn't affect computers running BOINC; to stop those, see %1.", "<a href=\"weak_auth.php\">".tra("Account keys")."</a>")."</p>
";

function show_ua($ua) {
    $ua = $ua ? $ua : tra("unknown");
    return htmlspecialchars(mb_strimwidth($ua, 0, 80, '...'), ENT_QUOTES);
}

function end_button($kind, $id, $label) {
    return '<form method="post" action="sessions_action.php" style="display:inline">'
        .form_tokens()
        .'<input type="hidden" name="action" value="'.$kind.'">'
        .'<input type="hidden" name="id" value="'.htmlspecialchars($id, ENT_QUOTES).'">'
        .'<input class="btn btn-sm btn-default" type="submit" value="'.$label.'">'
        .'</form>';
}

$now = time();
$t = $now - SESSION_IDLE_TTL;
$sessions = BoincUserSession::enum(
    "userid=$user->id and last_activity >= $t", "order by last_activity desc"
);
echo "<h3>".tra("Sessions")."</h3>";
start_table('table-striped');
row_heading_array([
    tra("Browser"), tra("IP address"), tra("Started"), tra("Last active"), ""
]);
foreach ($sessions as $s) {
    $this_one = $cur && $cur->id_hash == $s->id_hash;
    row_array([
        show_ua($s->user_agent),
        htmlspecialchars($s->ip_addr, ENT_QUOTES),
        time_str($s->create_time),
        time_str($s->last_activity),
        $this_one
            ? "<b>".tra("this session")."</b>"
            // the id hash isn't secret (it can't be used as a cookie),
            // so it can identify a session in the form
            : end_button('session', $s->id_hash, tra("End")),
    ]);
}
end_table();

$rem = BoincUserRemember::enum(
    "userid=$user->id and expire_time > $now", "order by last_used desc"
);
echo "<h3>".tra("Stay logged in")."</h3>";
if ($rem) {
    start_table('table-striped');
    row_heading_array([
        tra("Browser"), tra("IP address"), tra("Created"), tra("Last used"),
        tra("Expires"), ""
    ]);
    foreach ($rem as $r) {
        $this_one = $cur_remember && $cur_remember[0] == $r->series;
        row_array([
            show_ua($r->user_agent),
            htmlspecialchars($r->ip_addr, ENT_QUOTES),
            time_str($r->create_time),
            time_str($r->last_used),
            time_str($r->expire_time),
            $this_one
                ? "<b>".tra("this browser")."</b>"
                : end_button('remember', $r->id, tra("End")),
        ]);
    }
    end_table();
} else {
    echo "<p>".tra("None")."</p>";
}

if (count($sessions) > 1 || count($rem) > ($cur_remember?1:0)) {
    echo '<form method="post" action="sessions_action.php">'
        .form_tokens()
        .'<input type="hidden" name="action" value="others">'
        .'<input class="btn btn-warning" type="submit" value="'
        .tra("Log out everywhere else").'"></form>';
}

page_tail();
?>
