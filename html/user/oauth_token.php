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

// OAuth 2.0 token endpoint.
// Only the device grant (RFC 8628 section 3.4) is supported so far:
// POST grant_type=urn:ietf:params:oauth:grant-type:device_code,
//      device_code, client_id
// See html/inc/device_auth.inc

require_once("../inc/device_auth.inc");

device_require_post();
if (device_post_param('grant_type') !== DEVICE_GRANT_TYPE) {
    device_error(400, 'unsupported_grant_type');
}
[$code, $resp] = device_poll(
    device_post_param('client_id'),
    device_post_param('device_code')
);
device_json($code, $resp);
?>
