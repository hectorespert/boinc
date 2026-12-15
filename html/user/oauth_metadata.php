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

// OAuth 2.0 authorization server metadata (RFC 8414).
// RFC 8414 puts it at /.well-known/oauth-authorization-server
// (plus the issuer's path, e.g. .../oauth-authorization-server/myproject),
// outside the project's tree; to serve it there, add to the web server, e.g.
// for Apache:
//   Alias /.well-known/oauth-authorization-server/myproject \
//       /path/to/project/html/user/oauth_metadata.php
// See html/inc/device_auth.inc

require_once("../inc/device_auth.inc");

if (!device_auth_enabled()) {
    device_error(404, 'invalid_request', 'device authorization is not enabled');
}
device_json(200, device_metadata());
?>
