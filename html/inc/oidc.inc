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

// PROOF OF CONCEPT: login with OpenID Connect (OIDC).
//
// Implements the OIDC Authorization Code flow with PKCE (RFC 7636)
// using only PHP's curl and openssl extensions (no Composer packages).
//
// Configuration: define OIDC_PROVIDERS in html/project/project.inc, e.g.
//
// define('OIDC_PROVIDERS', [
//     'google' => [
//         'name' => 'Google',
//         'issuer' => 'https://accounts.google.com',
//         'client_id' => 'xxxx.apps.googleusercontent.com',
//         'client_secret' => 'yyyy',
//         // optional:
//         // 'scopes' => 'openid email profile',
//         // 'allow_create' => true,   // create account on first login
//     ],
// ]);
//
// The redirect URI to register at the provider is
//     <secure URL base>/oidc_callback.php
//
// Account matching (PoC limitation): a BOINC account is matched
// by email address, and only if the provider says the email is verified.
// A production version should store (issuer, sub) in its own table.

require_once("../inc/util_basic.inc");

define('OIDC_STATE_COOKIE', 'oidc_state');
define('OIDC_STATE_TTL', 600);          // seconds to complete the login
define('OIDC_CLOCK_SKEW', 120);         // seconds of tolerance for exp/iat
define('OIDC_HTTP_TIMEOUT', 10);

function oidc_enabled() {
    return defined('OIDC_PROVIDERS') && is_array(OIDC_PROVIDERS)
        && count(OIDC_PROVIDERS) > 0;
}

// return the config array of the provider, or null
//
function oidc_get_provider($key) {
    if (!oidc_enabled()) return null;
    if (!is_string($key) || !array_key_exists($key, OIDC_PROVIDERS)) {
        return null;
    }
    $p = OIDC_PROVIDERS[$key];
    foreach (['issuer', 'client_id'] as $f) {
        if (empty($p[$f])) return null;
    }
    if (empty($p['name'])) $p['name'] = $key;
    if (empty($p['scopes'])) $p['scopes'] = 'openid email profile';
    if (!isset($p['allow_create'])) $p['allow_create'] = true;
    $p['key'] = $key;
    return $p;
}

function oidc_redirect_uri() {
    return rtrim(secure_url_base(), '/')."/oidc_callback.php";
}

////////////// helpers ////////////////

function oidc_base64url_encode($data) {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function oidc_base64url_decode($data) {
    $data = strtr($data, '-_', '+/');
    $pad = strlen($data) % 4;
    if ($pad) $data .= str_repeat('=', 4 - $pad);
    return base64_decode($data, true);
}

function oidc_random($nbytes=32) {
    return oidc_base64url_encode(random_bytes($nbytes));
}

// HTTP request returning decoded JSON, or throwing an Exception
//
function oidc_http_json($url, $post_fields=null) {
    if (strpos($url, 'https://') !== 0 && !defined('OIDC_ALLOW_HTTP')) {
        throw new Exception("refusing non-HTTPS URL $url");
    }
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_TIMEOUT, OIDC_HTTP_TIMEOUT);
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
    curl_setopt($ch, CURLOPT_HTTPHEADER, ['Accept: application/json']);
    if ($post_fields !== null) {
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($post_fields));
    }
    $body = curl_exec($ch);
    if ($body === false) {
        $err = curl_error($ch);
        curl_close($ch);
        throw new Exception("HTTP request to $url failed: $err");
    }
    $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    $json = json_decode($body, true);
    if ($status != 200 || !is_array($json)) {
        throw new Exception("HTTP $status from $url");
    }
    return $json;
}

// OIDC discovery document (cached in APCu if available)
//
function oidc_discover($provider) {
    $issuer = rtrim($provider['issuer'], '/');
    $cache_key = 'oidc_disc_'.md5($issuer);
    if (function_exists('apcu_fetch')) {
        $x = apcu_fetch($cache_key, $ok);
        if ($ok) return $x;
    }
    $doc = oidc_http_json("$issuer/.well-known/openid-configuration");
    foreach (['issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $f) {
        if (empty($doc[$f])) throw new Exception("discovery: missing $f");
    }
    if (rtrim($doc['issuer'], '/') !== $issuer) {
        throw new Exception("discovery: issuer mismatch");
    }
    if (function_exists('apcu_store')) apcu_store($cache_key, $doc, 3600);
    return $doc;
}

////////////// step 1: redirect to provider ////////////////

// Returns the URL of the provider's authorization endpoint,
// and sets a short-lived cookie with state, nonce and PKCE verifier.
//
function oidc_begin_login($provider, $next_url, $perm) {
    $disc = oidc_discover($provider);
    $state = oidc_random();
    $nonce = oidc_random();
    $verifier = oidc_random(48);
    $challenge = oidc_base64url_encode(hash('sha256', $verifier, true));

    $st = [
        'p' => $provider['key'],
        's' => $state,
        'n' => $nonce,
        'v' => $verifier,
        'u' => $next_url,
        'perm' => $perm ? 1 : 0,
        't' => time(),
    ];
    // httponly + SameSite=Lax: the cookie is sent back on the top-level
    // GET redirect from the provider, but cannot be read by JS
    send_cookie(OIDC_STATE_COOKIE, oidc_base64url_encode(json_encode($st)), false);

    $params = [
        'response_type' => 'code',
        'client_id' => $provider['client_id'],
        'redirect_uri' => oidc_redirect_uri(),
        'scope' => $provider['scopes'],
        'state' => $state,
        'nonce' => $nonce,
        'code_challenge' => $challenge,
        'code_challenge_method' => 'S256',
    ];
    $sep = strpos($disc['authorization_endpoint'], '?') === false ? '?' : '&';
    return $disc['authorization_endpoint'].$sep.http_build_query($params);
}

////////////// step 2: callback ////////////////

// Reads and clears the state cookie, checks the 'state' parameter.
// Returns the state array.
//
function oidc_check_state($state_param) {
    if (empty($_COOKIE[OIDC_STATE_COOKIE])) {
        throw new Exception("missing login state (cookies disabled or expired?)");
    }
    $raw = oidc_base64url_decode($_COOKIE[OIDC_STATE_COOKIE]);
    clear_cookie(OIDC_STATE_COOKIE);
    $st = $raw === false ? null : json_decode($raw, true);
    if (!is_array($st) || empty($st['s']) || empty($st['p'])) {
        throw new Exception("bad login state");
    }
    if (!is_string($state_param) || !hash_equals($st['s'], $state_param)) {
        throw new Exception("state mismatch");
    }
    if (time() - (int)$st['t'] > OIDC_STATE_TTL) {
        throw new Exception("login took too long; please try again");
    }
    return $st;
}

// Exchange the authorization code for tokens, verify the ID token,
// return its claims.
//
function oidc_finish_login($provider, $code, $st) {
    $disc = oidc_discover($provider);
    $fields = [
        'grant_type' => 'authorization_code',
        'code' => $code,
        'redirect_uri' => oidc_redirect_uri(),
        'client_id' => $provider['client_id'],
        'code_verifier' => $st['v'],
    ];
    if (!empty($provider['client_secret'])) {
        $fields['client_secret'] = $provider['client_secret'];
    }
    $tok = oidc_http_json($disc['token_endpoint'], $fields);
    if (empty($tok['id_token'])) {
        throw new Exception("token response has no id_token");
    }
    $jwks = oidc_http_json($disc['jwks_uri']);
    return oidc_verify_id_token(
        $tok['id_token'], $jwks, $disc['issuer'],
        $provider['client_id'], $st['n']
    );
}

////////////// ID token (JWT) verification ////////////////

// DER helpers to turn an RSA JWK (n, e) into a PEM public key
//
function oidc_der_len($len) {
    if ($len < 0x80) return chr($len);
    $s = ltrim(pack('N', $len), "\0");
    return chr(0x80 | strlen($s)).$s;
}

function oidc_der($tag, $content) {
    return chr($tag).oidc_der_len(strlen($content)).$content;
}

function oidc_der_uint($bytes) {
    $bytes = ltrim($bytes, "\0");
    if ($bytes === '' || (ord($bytes[0]) & 0x80)) $bytes = "\0".$bytes;
    return oidc_der(0x02, $bytes);
}

function oidc_jwk_to_pem($jwk) {
    if (($jwk['kty'] ?? '') !== 'RSA' || empty($jwk['n']) || empty($jwk['e'])) {
        return null;
    }
    $n = oidc_base64url_decode($jwk['n']);
    $e = oidc_base64url_decode($jwk['e']);
    if ($n === false || $e === false) return null;
    $rsa_key = oidc_der(0x30, oidc_der_uint($n).oidc_der_uint($e));
    // AlgorithmIdentifier: rsaEncryption OID 1.2.840.113549.1.1.1, NULL
    $alg = oidc_der(0x30,
        oidc_der(0x06, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01").oidc_der(0x05, '')
    );
    $spki = oidc_der(0x30, $alg.oidc_der(0x03, "\0".$rsa_key));
    return "-----BEGIN PUBLIC KEY-----\n"
        .chunk_split(base64_encode($spki), 64, "\n")
        ."-----END PUBLIC KEY-----\n";
}

// Verify an RS256-signed ID token and its standard claims.
// Returns the claims array; throws on any failure.
//
function oidc_verify_id_token($jwt, $jwks, $issuer, $client_id, $nonce, $now=null) {
    if ($now === null) $now = time();
    $parts = explode('.', $jwt);
    if (count($parts) != 3) throw new Exception("malformed ID token");
    list($h64, $p64, $s64) = $parts;
    $header = json_decode((string)oidc_base64url_decode($h64), true);
    $claims = json_decode((string)oidc_base64url_decode($p64), true);
    $sig = oidc_base64url_decode($s64);
    if (!is_array($header) || !is_array($claims) || $sig === false) {
        throw new Exception("malformed ID token");
    }

    // only RS256 is supported (it's mandatory for OIDC providers).
    // Never accept 'none' or HMAC algorithms.
    if (($header['alg'] ?? '') !== 'RS256') {
        throw new Exception("unsupported ID token algorithm");
    }
    $kid = $header['kid'] ?? null;
    $ok = false;
    foreach (($jwks['keys'] ?? []) as $jwk) {
        if ($kid !== null && ($jwk['kid'] ?? null) !== $kid) continue;
        if (isset($jwk['use']) && $jwk['use'] !== 'sig') continue;
        if (isset($jwk['alg']) && $jwk['alg'] !== 'RS256') continue;
        $pem = oidc_jwk_to_pem($jwk);
        if (!$pem) continue;
        $key = openssl_pkey_get_public($pem);
        if (!$key) continue;
        if (openssl_verify("$h64.$p64", $sig, $key, OPENSSL_ALGO_SHA256) === 1) {
            $ok = true;
            break;
        }
    }
    if (!$ok) throw new Exception("ID token signature invalid");

    if (rtrim($claims['iss'] ?? '', '/') !== rtrim($issuer, '/')) {
        throw new Exception("ID token issuer mismatch");
    }
    $aud = $claims['aud'] ?? null;
    $auds = is_array($aud) ? $aud : [$aud];
    if (!in_array($client_id, $auds, true)) {
        throw new Exception("ID token audience mismatch");
    }
    if (count($auds) > 1 && ($claims['azp'] ?? null) !== $client_id) {
        throw new Exception("ID token azp mismatch");
    }
    if (!isset($claims['exp']) || $claims['exp'] + OIDC_CLOCK_SKEW < $now) {
        throw new Exception("ID token expired");
    }
    if (isset($claims['iat']) && $claims['iat'] - OIDC_CLOCK_SKEW > $now) {
        throw new Exception("ID token issued in the future");
    }
    if (!is_string($claims['nonce'] ?? null) || !hash_equals($nonce, $claims['nonce'])) {
        throw new Exception("ID token nonce mismatch");
    }
    if (empty($claims['sub'])) throw new Exception("ID token has no sub");
    return $claims;
}

////////////// mapping to BOINC accounts ////////////////

// Find or create the BOINC user for the verified claims.
// Returns [$user, $error_message].
//
function oidc_lookup_or_create_user($provider, $claims) {
    $email = strtolower(trim($claims['email'] ?? ''));
    $verified = $claims['email_verified'] ?? false;
    // some providers send "true" as a string
    $verified = ($verified === true || $verified === 'true');
    if (!$email || !$verified) {
        return [null, tra("Your %1 account has no verified email address.", $provider['name'])];
    }
    if (!is_valid_email_syntax($email)) {
        return [null, tra("Invalid email address")];
    }

    $user = BoincUser::lookup_email_addr($email);
    if ($user) {
        if (substr($user->authenticator, 0, 1) == 'x') {
            return [null, tra("This account has been administratively disabled.")];
        }
        return [$user, null];
    }

    if (!$provider['allow_create']
        || project_config_bool("disable_account_creation")
        || project_config_bool("no_web_account_creation")
    ) {
        return [null, tra("No account with this email address exists, and account creation is disabled.")];
    }

    $name = $claims['nickname'] ?? $claims['name'] ?? $claims['given_name'] ?? '';
    if (!is_valid_user_name($name, $reason)) {
        $name = strstr($email, '@', true);
    }
    // UNIQUE_USER_NAME projects: make the name unique
    if (defined('UNIQUE_USER_NAME') && UNIQUE_USER_NAME) {
        $base = $name;
        for ($i=2; BoincUser::lookup_name($name); $i++) {
            $name = "$base$i";
        }
    }
    // password: random; the user can set one later with "forgot password"
    $passwd_hash = md5(random_string().$email);
    $user = make_user($email, $name, $passwd_hash, 'International');
    if (!$user) {
        return [null, tra("Couldn't create account")];
    }
    // the provider verified the address
    $user->update("email_validated=1");
    return [$user, null];
}

?>
