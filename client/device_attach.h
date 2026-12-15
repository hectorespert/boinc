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
// Attach to a project with the OAuth 2.0 Device Authorization Grant
// (RFC 8628), as implemented by html/inc/device_auth.inc.
//
// The client does the whole flow itself, so any GUI (Manager, boinccmd,
// a web UI) only has to start it and show the code it gets:
// - device_attach GUI RPC: start(project URL)
//   -> GET get_project_config.php: must have <device_auth/>
//   -> POST <web_rpc_url_base>device_authorization.php: device_code + user_code
// - the user opens verification_uri and approves user_code
// - meanwhile the client polls oauth_token.php every 'interval' seconds;
//   on approval it gets the account's weak authenticator
//   and attaches to the project (CLIENT_STATE::add_project())
// - device_attach_poll GUI RPC: state, code to show, result
//
// The operation belongs to the client, not to a GUI RPC connection:
// it continues if the GUI disconnects.

#ifndef BOINC_DEVICE_ATTACH_H
#define BOINC_DEVICE_ATTACH_H

#include <map>
#include <string>

#include "http_curl.h"

#define DEVICE_ATTACH_IDLE      0
#define DEVICE_ATTACH_CONFIG    6
    // waiting for get_project_config.php
    // (gives web_rpc_url_base, and <device_auth/> if supported)
#define DEVICE_ATTACH_STARTING  1
    // waiting for the reply of device_authorization.php
#define DEVICE_ATTACH_WAITING   2
    // showing the code; next poll at next_poll
#define DEVICE_ATTACH_POLLING   3
    // waiting for the reply of oauth_token.php
#define DEVICE_ATTACH_DONE      4
    // attached
#define DEVICE_ATTACH_FAILED    5

#define DEVICE_ATTACH_CLIENT_ID "boinc-client"

// parse a JSON object whose values are strings, numbers, true/false/null.
// Values are returned as strings.  Returns nonzero on error
// (including nested objects or arrays, which OAuth replies don't have)
//
extern int parse_flat_json_object(
    const std::string&, std::map<std::string, std::string>&
);

struct DEVICE_ATTACH_OP {
    int state;
    int error_num;
        // BOINC error code if FAILED
    std::string error;
        // OAuth error code (e.g. access_denied) or message if FAILED

    std::string url;
        // the URL the GUI gave
    std::string rpc_url;
        // the project's web_rpc_url_base
    std::string user_code;
    std::string verification_uri;
    std::string verification_uri_complete;
    double expire_time;
    std::string master_url;
    std::string user_name;
        // when DONE

    DEVICE_ATTACH_OP();
    int start(const char* url);
    void cancel();
    bool poll();
    const char* state_name();

private:
    std::string device_code;
        // secret: never shown to GUIs
    int interval;
    double next_poll;
    HTTP_OP http_op;
    bool http_busy;

    int post(const char* script, const std::string& body);
    void handle_reply(int http_op_retval);
    void handle_config_reply(int);
    void handle_start_reply(int, std::map<std::string, std::string>&);
    void handle_token_reply(int, std::map<std::string, std::string>&);
    void fail(int, const std::string&);
    void clear_secrets();
};

#endif
