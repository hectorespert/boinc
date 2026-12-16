#!/usr/bin/env php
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

// Delete web sessions idle longer than SESSION_IDLE_TTL
// and expired "stay logged in" tokens.
// Run it as a periodic task, e.g. every hour:
// <task>
//     <cmd>run_in_ops delete_expired_sessions.php</cmd>
//     <period>1 hour</period>
// </task>
// (PHP's own session garbage collection is turned off; see session.inc)

require_once("../inc/util.inc");

echo "Starting: ", time_str(time()), "\n";
$n = web_session_delete_expired();
echo "$n sessions deleted\n";
echo "Finished: ", time_str(time()), "\n";
?>
