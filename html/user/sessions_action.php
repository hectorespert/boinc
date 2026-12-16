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

// End web sessions; see sessions.php

require_once("../inc/util.inc");

$user = get_logged_in_user();
check_tokens();

$action = post_str('action');
switch ($action) {
case 'session':
    $id = post_str('id');
    if (!preg_match('/^[0-9a-f]{64}$/', $id)) error_page("bad id");
    BoincUserSession::delete_aux("id_hash='$id' and userid=$user->id");
    break;
case 'remember':
    $id = post_int('id');
    BoincUserSession::delete_aux("remember_id=$id and userid=$user->id");
    BoincUserRemember::delete_aux("id=$id and userid=$user->id");
    break;
case 'others':
    web_session_end_all($user->id, true);
    break;
default:
    error_page("bad action");
}
Header("Location: sessions.php");
?>
