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

// OAuth 2.0 device authorization endpoint (RFC 8628 section 3.1).
// POST client_id, [scope]
// Returns JSON: device_code, user_code, verification_uri,
// verification_uri_complete, expires_in, interval.
// See html/inc/device_auth.inc

require_once("../inc/device_auth.inc");

device_require_post();
[$code, $resp] = device_start(
    device_post_param('client_id'),
    device_post_param('scope'),
    device_remote_addr()
);
device_json($code, $resp);
?>
