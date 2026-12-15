<?php
// Tests for html/inc/oidc.inc; run via run.sh
// run from html/user so relative requires work
define('OIDC_ALLOW_HTTP', 1);
$COOKIES=[];
function send_cookie($n,$v,$p){global $COOKIES;$COOKIES[$n]=$v;}
function clear_cookie($n){global $COOKIES;unset($COOKIES[$n]);}
function secure_url_base(){return 'https://project.example/';}
function tra($s,...$a){foreach($a as $i=>$x)$s=str_replace('%'.($i+1),$x,$s);return $s;}
define('OIDC_PROVIDERS',['mock'=>['name'=>'Mock','issuer'=>'http://127.0.0.1:8765',
  'client_id'=>'boinc-test','client_secret'=>'s3cret']]);
require_once('../inc/oidc.inc');
$fail=0;
function check($name,$cond){global $fail; echo ($cond?"PASS":"FAIL")."  $name\n"; if(!$cond)$fail++;}
function throws($name,$fn,$msg){try{$fn();check("$name (no exception!)",false);}
  catch(Exception $e){check("$name -> ".$e->getMessage(), strpos($e->getMessage(),$msg)!==false);}}

$p=oidc_get_provider('mock');
check('provider config', $p && $p['scopes']=='openid email profile');
check('unknown provider rejected', oidc_get_provider('nope')===null);

// step 1
$url=oidc_begin_login($p,'home.php',true);
parse_str(parse_url($url,PHP_URL_QUERY),$q);
check('auth URL endpoint', strpos($url,'http://127.0.0.1:8765/auth?')===0);
check('auth URL params', $q['response_type']=='code' && $q['code_challenge_method']=='S256'
  && $q['redirect_uri']=='https://project.example/oidc_callback.php' && $q['nonce'] && $q['state']);

// step 2: callback
$saved=$COOKIES;
$_COOKIE=$COOKIES;
throws('wrong state rejected', fn()=>oidc_check_state('forged'), 'state mismatch');
check('state cookie single-use after failure', !isset($COOKIES[OIDC_STATE_COOKIE]));
$_COOKIE=$saved;
$st=oidc_check_state($q['state']);
check('state cookie cleared', !isset($COOKIES[OIDC_STATE_COOKIE]));
check('state contents', $st['u']=='home.php' && $st['perm']==1);
$code=oidc_base64url_encode(json_encode(['nonce'=>$q['nonce'],'challenge'=>$q['code_challenge']]));
$claims=oidc_finish_login($p,$code,$st);
check('full flow: claims', $claims['sub']=='123' && $claims['email']=='Alice@Example.org');
$bad=$st; $bad['v']='wrong-verifier';
throws('wrong PKCE verifier rejected', fn()=>oidc_finish_login($p,$code,$bad), 'HTTP 400');
$bad=$st; $bad['n']='other-nonce';
throws('wrong nonce rejected', fn()=>oidc_finish_login($p,$code,$bad), 'nonce');

// token-level attacks
$jwks=oidc_http_json('http://127.0.0.1:8765/jwks');
$iss='http://127.0.0.1:8765';
function mk($claims,$keyfile,$alg='RS256'){
  $h=oidc_base64url_encode(json_encode(['alg'=>$alg,'kid'=>'k1']));
  $pl=oidc_base64url_encode(json_encode($claims));
  if($alg=='none') return "$h.$pl.";
  openssl_sign("$h.$pl",$s,openssl_pkey_get_private(file_get_contents(__DIR__.'/'.$keyfile)),OPENSSL_ALGO_SHA256);
  return "$h.$pl.".oidc_base64url_encode($s);
}
$base=['iss'=>$iss,'aud'=>'boinc-test','sub'=>'1','exp'=>time()+60,'nonce'=>'N'];
check('valid token accepted', oidc_verify_id_token(mk($base,'key.pem'),$jwks,$iss,'boinc-test','N')['sub']=='1');
throws('alg=none rejected', fn()=>oidc_verify_id_token(mk($base,'key.pem','none'),$jwks,$iss,'boinc-test','N'),'algorithm');
throws('other key rejected', fn()=>oidc_verify_id_token(mk($base,'other.pem'),$jwks,$iss,'boinc-test','N'),'signature');
throws('wrong aud rejected', fn()=>oidc_verify_id_token(mk(['aud'=>'x']+$base,'key.pem'),$jwks,$iss,'boinc-test','N'),'audience');
throws('wrong iss rejected', fn()=>oidc_verify_id_token(mk(['iss'=>'https://evil']+$base,'key.pem'),$jwks,$iss,'boinc-test','N'),'issuer');
throws('expired rejected', fn()=>oidc_verify_id_token(mk(['exp'=>time()-3600]+$base,'key.pem'),$jwks,$iss,'boinc-test','N'),'expired');
$t=mk($base,'key.pem'); $parts=explode('.',$t);
$parts[1]=oidc_base64url_encode(json_encode(['sub'=>'admin']+$base));
throws('tampered payload rejected', fn()=>oidc_verify_id_token(implode('.',$parts),$jwks,$iss,'boinc-test','N'),'signature');


echo $fail ? "\n$fail FAILED\n" : "\nALL PASSED\n";
exit($fail?1:0);
