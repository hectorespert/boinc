<?php
// Mock OpenID Connect provider used by run.sh (tests only)
// mock OIDC provider
function b64u($d){return rtrim(strtr(base64_encode($d),'+/','-_'),'=');}
$iss='http://127.0.0.1:8765';
$path=parse_url($_SERVER['REQUEST_URI'],PHP_URL_PATH);
header('Content-Type: application/json');
$key=openssl_pkey_get_private(file_get_contents(__DIR__.'/key.pem'));
$det=openssl_pkey_get_details($key);
if($path=='/.well-known/openid-configuration'){
  echo json_encode(['issuer'=>$iss,'authorization_endpoint'=>"$iss/auth",
    'token_endpoint'=>"$iss/token",'jwks_uri'=>"$iss/jwks"]);
}elseif($path=='/jwks'){
  echo json_encode(['keys'=>[['kty'=>'RSA','kid'=>'k1','use'=>'sig','alg'=>'RS256',
    'n'=>b64u($det['rsa']['n']),'e'=>b64u($det['rsa']['e'])]]]);
}elseif($path=='/token'){
  // code = base64url(json{nonce, challenge}) issued by the test
  $c=json_decode(base64_decode(strtr($_POST['code'],'-_','+/')),true);
  if(b64u(hash('sha256',$_POST['code_verifier'],true))!==$c['challenge']
     || $_POST['client_id']!=='boinc-test' || $_POST['client_secret']!=='s3cret'){
    http_response_code(400); echo '{"error":"invalid_grant"}'; exit;}
  $h=b64u(json_encode(['alg'=>'RS256','kid'=>'k1','typ'=>'JWT']));
  $p=b64u(json_encode(['iss'=>$iss,'aud'=>'boinc-test','sub'=>'123','exp'=>time()+300,
    'iat'=>time(),'nonce'=>$c['nonce'],'email'=>'Alice@Example.org','email_verified'=>true,'name'=>'Alice']));
  openssl_sign("$h.$p",$sig,$key,OPENSSL_ALGO_SHA256);
  echo json_encode(['access_token'=>'x','token_type'=>'Bearer','id_token'=>"$h.$p.".b64u($sig)]);
}else{http_response_code(404);echo '{}';}
