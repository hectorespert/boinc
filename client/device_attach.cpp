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
// See device_attach.h

#include "cpp.h"

#ifdef _WIN32
#include "boinc_win.h"
#else
#include "config.h"
#include <cstring>
#endif

#include "error_numbers.h"
#include "filesys.h"
#include "parse.h"
#include "str_replace.h"
#include "str_util.h"
#include "url.h"

#include "client_msgs.h"
#include "client_state.h"
#include "file_names.h"

#include "device_attach.h"

using std::map;
using std::string;

#define DEVICE_GRANT_TYPE "urn:ietf:params:oauth:grant-type:device_code"
#define DEFAULT_INTERVAL 5
#define MAX_INTERVAL 60

// ---------- minimal JSON (flat objects only) ----------

static void skip_ws(const char*& p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
}

static void append_utf8(string& out, unsigned int c) {
    if (c < 0x80) {
        out += (char)c;
    } else if (c < 0x800) {
        out += (char)(0xc0 | (c >> 6));
        out += (char)(0x80 | (c & 0x3f));
    } else if (c < 0x10000) {
        out += (char)(0xe0 | (c >> 12));
        out += (char)(0x80 | ((c >> 6) & 0x3f));
        out += (char)(0x80 | (c & 0x3f));
    } else {
        out += (char)(0xf0 | (c >> 18));
        out += (char)(0x80 | ((c >> 12) & 0x3f));
        out += (char)(0x80 | ((c >> 6) & 0x3f));
        out += (char)(0x80 | (c & 0x3f));
    }
}

static int parse_hex4(const char*& p, unsigned int& c) {
    c = 0;
    for (int i=0; i<4; i++) {
        char h = *p++;
        c <<= 4;
        if (h >= '0' && h <= '9') c |= h - '0';
        else if (h >= 'a' && h <= 'f') c |= h - 'a' + 10;
        else if (h >= 'A' && h <= 'F') c |= h - 'A' + 10;
        else return ERR_XML_PARSE;
    }
    return 0;
}

static int parse_json_string(const char*& p, string& out) {
    out.clear();
    if (*p != '"') return ERR_XML_PARSE;
    p++;
    while (*p != '"') {
        if (!*p || (unsigned char)*p < 0x20) return ERR_XML_PARSE;
        if (*p != '\\') {
            out += *p++;
            continue;
        }
        p++;
        switch (*p++) {
        case '"': out += '"'; break;
        case '\\': out += '\\'; break;
        case '/': out += '/'; break;
        case 'b': out += '\b'; break;
        case 'f': out += '\f'; break;
        case 'n': out += '\n'; break;
        case 'r': out += '\r'; break;
        case 't': out += '\t'; break;
        case 'u': {
            unsigned int c, c2;
            if (parse_hex4(p, c)) return ERR_XML_PARSE;
            if (c >= 0xd800 && c <= 0xdbff) {
                // surrogate pair
                if (p[0] != '\\' || p[1] != 'u') return ERR_XML_PARSE;
                p += 2;
                if (parse_hex4(p, c2)) return ERR_XML_PARSE;
                if (c2 < 0xdc00 || c2 > 0xdfff) return ERR_XML_PARSE;
                c = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
            } else if (c >= 0xdc00 && c <= 0xdfff) {
                return ERR_XML_PARSE;
            }
            append_utf8(out, c);
            break;
        }
        default:
            return ERR_XML_PARSE;
        }
    }
    p++;
    return 0;
}

int parse_flat_json_object(const string& s, map<string, string>& out) {
    out.clear();
    const char* p = s.c_str();
    string key, val;
    skip_ws(p);
    if (*p++ != '{') return ERR_XML_PARSE;
    skip_ws(p);
    if (*p == '}') {
        p++;
    } else {
        while (1) {
            skip_ws(p);
            if (parse_json_string(p, key)) return ERR_XML_PARSE;
            skip_ws(p);
            if (*p++ != ':') return ERR_XML_PARSE;
            skip_ws(p);
            if (*p == '"') {
                if (parse_json_string(p, val)) return ERR_XML_PARSE;
            } else {
                // number, true, false, null
                const char* q = p;
                while (*p && strchr("+-.0123456789eEtruefalsn", *p)) p++;
                if (p == q) return ERR_XML_PARSE;   // object, array, garbage
                val.assign(q, p-q);
            }
            out[key] = val;
            skip_ws(p);
            if (*p == ',') {
                p++;
                continue;
            }
            if (*p++ != '}') return ERR_XML_PARSE;
            break;
        }
    }
    skip_ws(p);
    if (*p) return ERR_XML_PARSE;
    return 0;
}

// ---------- the operation ----------

DEVICE_ATTACH_OP::DEVICE_ATTACH_OP() {
    state = DEVICE_ATTACH_IDLE;
    error_num = 0;
    expire_time = 0;
    interval = DEFAULT_INTERVAL;
    next_poll = 0;
    http_busy = false;
}

const char* DEVICE_ATTACH_OP::state_name() {
    switch (state) {
    case DEVICE_ATTACH_IDLE: return "idle";
    case DEVICE_ATTACH_CONFIG: return "starting";
    case DEVICE_ATTACH_STARTING: return "starting";
    case DEVICE_ATTACH_WAITING: return "waiting";
    case DEVICE_ATTACH_POLLING: return "waiting";
    case DEVICE_ATTACH_DONE: return "done";
    case DEVICE_ATTACH_FAILED: return "failed";
    }
    return "unknown";
}

void DEVICE_ATTACH_OP::clear_secrets() {
    device_code.clear();
    boinc_delete_file(DEVICE_ATTACH_REQ_FILENAME);
    boinc_delete_file(DEVICE_ATTACH_REPLY_FILENAME);
}

void DEVICE_ATTACH_OP::fail(int err, const string& msg) {
    state = DEVICE_ATTACH_FAILED;
    error_num = err;
    error = msg;
    clear_secrets();
    msg_printf(NULL, MSG_USER_ALERT,
        "Couldn't attach to %s: %s", url.c_str(), msg.c_str()
    );
}

// POST a form; the reply goes to DEVICE_ATTACH_REPLY_FILENAME
//
int DEVICE_ATTACH_OP::post(const char* script, const string& body) {
    string post_url = rpc_url + script;
    FILE* f = boinc_fopen(DEVICE_ATTACH_REQ_FILENAME, "wb");
    if (!f) return ERR_FOPEN;
    fputs(body.c_str(), f);
    fclose(f);
    boinc_delete_file(DEVICE_ATTACH_REPLY_FILENAME);
    int retval = http_op.init_post(
        0, post_url.c_str(), DEVICE_ATTACH_REQ_FILENAME, DEVICE_ATTACH_REPLY_FILENAME,
        "application/x-www-form-urlencoded"
    );
    if (retval) return retval;
    gstate.http_ops->insert(&http_op);
    http_busy = true;
    return 0;
}

int DEVICE_ATTACH_OP::start(const char* u) {
    if (http_busy) {
        // a reply of a canceled op is still on its way
        return ERR_RETRY;
    }
    if (!strlen(u)) return ERR_INVALID_URL;
    url = u;
    canonicalize_master_url(url);
    if (!valid_master_url((char*)url.c_str())) return ERR_INVALID_URL;
    rpc_url.clear();

    error_num = 0;
    error.clear();
    user_code.clear();
    verification_uri.clear();
    verification_uri_complete.clear();
    master_url.clear();
    user_name.clear();
    clear_secrets();
    interval = DEFAULT_INTERVAL;
    expire_time = 0;

    string config_url = url + "get_project_config.php";
    boinc_delete_file(DEVICE_ATTACH_REPLY_FILENAME);
    int retval = http_op.init_get(
        0, config_url.c_str(), DEVICE_ATTACH_REPLY_FILENAME, true, 0, 0
    );
    if (retval) {
        state = DEVICE_ATTACH_IDLE;
        return retval;
    }
    gstate.http_ops->insert(&http_op);
    http_busy = true;
    state = DEVICE_ATTACH_CONFIG;
    msg_printf(NULL, MSG_INFO,
        "Requesting a code to attach to %s", url.c_str()
    );
    return 0;
}

void DEVICE_ATTACH_OP::handle_config_reply(int http_op_retval) {
    string reply;
    if (http_op_retval) {
        boinc_delete_file(DEVICE_ATTACH_REPLY_FILENAME);
        fail(http_op_retval, "can't reach the project");
        return;
    }
    read_file_string(DEVICE_ATTACH_REPLY_FILENAME, reply);
    boinc_delete_file(DEVICE_ATTACH_REPLY_FILENAME);
    if (reply.find("<project_config>") == string::npos) {
        fail(ERR_XML_PARSE, "not a BOINC project");
        return;
    }
    if (reply.find("<device_auth/>") == string::npos) {
        fail(ERR_NOT_IMPLEMENTED, "the project doesn't support attaching with a code");
        return;
    }
    char buf[256];
    if (parse_str(reply.c_str(), "<web_rpc_url_base>", buf, sizeof(buf))) {
        rpc_url = buf;
    } else {
        rpc_url = url;
    }
    canonicalize_master_url(rpc_url);

    string body = "client_id=" DEVICE_ATTACH_CLIENT_ID "&scope=attach";
    int retval = post("device_authorization.php", body);
    if (retval) {
        fail(retval, "can't start the request");
        return;
    }
    state = DEVICE_ATTACH_STARTING;
}

void DEVICE_ATTACH_OP::cancel() {
    // an HTTP op in progress is left to finish; its reply is ignored
    if (state != DEVICE_ATTACH_IDLE) {
        msg_printf(NULL, MSG_INFO,
            "Canceled attaching to %s with a code", url.c_str()
        );
    }
    state = DEVICE_ATTACH_IDLE;
    clear_secrets();
}

bool DEVICE_ATTACH_OP::poll() {
    if (http_busy) {
        if (http_op.http_op_state != HTTP_STATE_DONE) return false;
        gstate.http_ops->remove(&http_op);
        http_busy = false;
        handle_reply(http_op.http_op_retval);
        return true;
    }
    if (state != DEVICE_ATTACH_WAITING) return false;
    if (gstate.now < next_poll) return false;
    if (gstate.now > expire_time) {
        fail(ERR_TIMEOUT, "expired_token");
        return true;
    }
    string dc = device_code;
    escape_url(dc);
    string body = "grant_type=";
    string gt = DEVICE_GRANT_TYPE;
    escape_url(gt);
    body += gt + "&device_code=" + dc + "&client_id=" DEVICE_ATTACH_CLIENT_ID;
    int retval = post("oauth_token.php", body);
    if (retval) {
        // try again later
        next_poll = gstate.now + interval;
        return false;
    }
    state = DEVICE_ATTACH_POLLING;
    return true;
}

void DEVICE_ATTACH_OP::handle_reply(int http_op_retval) {
    string reply;
    map<string, string> json;
    int retval = 0;

    boinc_delete_file(DEVICE_ATTACH_REQ_FILENAME);
    if (state == DEVICE_ATTACH_CONFIG) {
        handle_config_reply(http_op_retval);
        return;
    }
    if (state != DEVICE_ATTACH_STARTING && state != DEVICE_ATTACH_POLLING) {
        // canceled
        boinc_delete_file(DEVICE_ATTACH_REPLY_FILENAME);
        return;
    }
    // OAuth errors come with HTTP 400/401, and a JSON body
    if (http_op_retval == 0 || http_op_retval == ERR_HTTP_PERMANENT) {
        retval = read_file_string(DEVICE_ATTACH_REPLY_FILENAME, reply);
        if (!retval) retval = parse_flat_json_object(reply, json);
    } else {
        retval = http_op_retval;
    }
    boinc_delete_file(DEVICE_ATTACH_REPLY_FILENAME);

    if (state == DEVICE_ATTACH_STARTING) {
        handle_start_reply(retval, json);
    } else {
        handle_token_reply(retval, json);
    }
}

void DEVICE_ATTACH_OP::handle_start_reply(int retval, map<string, string>& json) {
    if (retval) {
        fail(retval,
            retval == ERR_XML_PARSE ? "bad reply from the project" : "can't reach the project"
        );
        return;
    }
    if (json.count("error")) {
        fail(ERR_HTTP_PERMANENT, json["error"]);
        return;
    }
    if (json["device_code"].empty() || json["user_code"].empty()
        || json["verification_uri"].empty() || json["expires_in"].empty()
    ) {
        fail(ERR_NOT_IMPLEMENTED, "bad reply from the project");
        return;
    }
    device_code = json["device_code"];
    user_code = json["user_code"];
    verification_uri = json["verification_uri"];
    verification_uri_complete = json["verification_uri_complete"];
    expire_time = gstate.now + atof(json["expires_in"].c_str());
    interval = json.count("interval") ? atoi(json["interval"].c_str()) : DEFAULT_INTERVAL;
    if (interval < 1) interval = 1;
    if (interval > MAX_INTERVAL) interval = MAX_INTERVAL;
    next_poll = gstate.now + interval;
    state = DEVICE_ATTACH_WAITING;
    msg_printf(NULL, MSG_USER_ALERT,
        "To attach to %s, open %s and enter the code %s",
        url.c_str(), verification_uri.c_str(), user_code.c_str()
    );
}

void DEVICE_ATTACH_OP::handle_token_reply(int retval, map<string, string>& json) {
    if (retval) {
        // network problem or garbage: keep trying until the code expires
        state = DEVICE_ATTACH_WAITING;
        next_poll = gstate.now + interval;
        return;
    }
    string err = json["error"];
    if (err == "authorization_pending") {
        state = DEVICE_ATTACH_WAITING;
        next_poll = gstate.now + interval;
        return;
    }
    if (err == "slow_down") {
        // RFC 8628 3.5
        interval += 5;
        if (interval > MAX_INTERVAL) interval = MAX_INTERVAL;
        state = DEVICE_ATTACH_WAITING;
        next_poll = gstate.now + interval;
        return;
    }
    if (err == "access_denied") {
        fail(ERR_AUTHENTICATOR, err);
        return;
    }
    if (err == "expired_token") {
        fail(ERR_TIMEOUT, err);
        return;
    }
    if (!err.empty()) {
        fail(ERR_HTTP_PERMANENT, err);
        return;
    }
    string key = json["access_token"];
    if (key.empty() || json["token_type"] != "boinc_weak_auth") {
        fail(ERR_AUTHENTICATOR, "unsupported token from the project");
        return;
    }
    master_url = json["master_url"];
    if (master_url.empty()) master_url = url;
    canonicalize_master_url(master_url);
    user_name = json["user_name"];
    clear_secrets();

    for (PROJECT* p: gstate.projects) {
        string u = p->master_url;
        canonicalize_master_url(u);
        if (u == master_url) {
            fail(ERR_ALREADY_ATTACHED, "already attached to this project");
            return;
        }
    }
    gstate.project_attach.messages.clear();
    gstate.project_attach.error_num = gstate.add_project(
        master_url.c_str(), key.c_str(), "", "", false
    );
    if (gstate.project_attach.error_num) {
        fail(gstate.project_attach.error_num, "couldn't add the project");
        return;
    }
    state = DEVICE_ATTACH_DONE;
    msg_printf(NULL, MSG_INFO,
        "Attached to %s as %s", master_url.c_str(), user_name.c_str()
    );
}
