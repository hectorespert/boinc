<?php
// Mock OpenID Connect provider used by run.sh (tests only)
// mock OIDC provider
function b64u($d){return rtrim(strtr(base64_encode($d),'+/','-_'),'=');}
$iss='http://127.0.0.1:8765';
$path=parse_url($_SERVER['REQUEST_URI'],PHP_URL_PATH);
header('Content-Type: application/json');
$key=openssl_pkey_get_private(file_get_contents(__DIR__.'/key.pem'));
if(!$key){http_response_code(500);exit;}
$det=openssl_pkey_get_details($key);
if($path=='/.well-known/openid-configuration'){
  echo json_encode(['issuer'=>$iss,'authorization_endpoint'=>"$iss/auth",
    'token_endpoint'=>"$iss/token",'jwks_uri'=>"$iss/jwks"]);
}elseif($path=='/jwks'){
  echo json_encode(['keys'=>[['kty'=>'RSA','kid'=>'k1','use'=>'sig','alg'=>'RS256',
    'n'=>b64u($det['rsa']['n']),'e'=>b64u($det['rsa']['e'])]]]);
}elseif($path=='/auth'){
  // log in immediately as the identity in identity.json (written by the
  // e2e test) and redirect back with a code that carries the request data
  header('Content-Type: text/plain');
  $f=__DIR__.'/identity.json';
  $ident=file_exists($f)?json_decode(file_get_contents($f),true):null;
  $code=b64u(json_encode(['nonce'=>$_GET['nonce'],'challenge'=>$_GET['code_challenge'],'ident'=>$ident]));
  header('Location: '.$_GET['redirect_uri'].'?'.http_build_query(['code'=>$code,'state'=>$_GET['state']]));
}elseif($path=='/token'){
  // code = base64url(json{nonce, challenge}) issued by the test
  $c=json_decode(base64_decode(strtr($_POST['code'],'-_','+/')),true);
  if(b64u(hash('sha256',$_POST['code_verifier'],true))!==$c['challenge']
     || $_POST['client_id']!=='boinc-test' || $_POST['client_secret']!=='s3cret'){
    http_response_code(400); echo '{"error":"invalid_grant"}'; exit;}
  $h=b64u(json_encode(['alg'=>'RS256','kid'=>'k1','typ'=>'JWT']));
  $ident=$c['ident']??['sub'=>'123','email'=>'Alice@Example.org','email_verified'=>true,'name'=>'Alice'];
  $p=b64u(json_encode(['iss'=>$iss,'aud'=>'boinc-test','exp'=>time()+300,
    'iat'=>time(),'nonce'=>$c['nonce']]+$ident));
  openssl_sign("$h.$p",$sig,$key,OPENSSL_ALGO_SHA256);
  echo json_encode(['access_token'=>'x','token_type'=>'Bearer','id_token'=>"$h.$p.".b64u($sig)]);
}else{http_response_code(404);echo '{}';}
