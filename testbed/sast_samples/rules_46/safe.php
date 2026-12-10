<?php
// Safe twins of app.php: none of these lines may be reported.

class Account extends Model
{
    protected $fillable = ['name', 'email'];
}

function import_feed_safe($xml)
{
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    return $doc;
}

function token_header_safe()
{
    return ['alg' => 'HS256', 'typ' => 'JWT'];
}

function register_user_safe($request)
{
    return Account::create($request->validated());
}

function update_profile_safe($user, $request)
{
    $user->fill($request->only(['name', 'email']));
    $user->save();
}

function api_headers_safe()
{
    header("Access-Control-Allow-Origin: https://app.example.com");
}
