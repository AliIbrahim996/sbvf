<?php
// Intentionally insecure (academic SAST target, improvement 4.6): XXE, JWT,
// mass assignment and a reflected CORS origin. Every vulnerable line carries a
// VULN marker; safe.php holds the fixed twin of each.

class User extends Model
{
    protected $guarded = [];                                   // VULN: mass assignment
}

function import_feed($xml)
{
    $doc = new DOMDocument();
    $doc->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);       // VULN: XXE
    return $doc;
}

function legacy_parser()
{
    libxml_disable_entity_loader(false);                       // VULN: XXE
}

function token_header()
{
    return ['alg' => 'none', 'typ' => 'JWT'];                  // VULN: JWT none algorithm
}

function register_user($request)
{
    return User::create($request->all());                      // VULN: mass assignment
}

function update_profile($user)
{
    $user->fill($_POST);                                       // VULN: mass assignment
    $user->save();
}

function api_headers()
{
    header("Access-Control-Allow-Origin: " . $_SERVER['HTTP_ORIGIN']);  // VULN: CORS reflected origin
    header("Access-Control-Allow-Credentials: true");
}
