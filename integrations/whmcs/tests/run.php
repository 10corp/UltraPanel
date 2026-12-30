<?php

declare(strict_types=1);

require_once __DIR__ . '/../ultrapanel/ultrapanel.php';

$calls = [];
$mock = function (string $method, string $url, array $headers, string $body) use (&$calls): array {
    $calls[] = compact('method', 'url', 'headers', 'body');
    if (str_ends_with($url, '/login-link')) {
        return ['url' => 'https://panel.example.com/login/link/tok123'];
    }
    return ['ok' => true];
};

$baseParams = [
    'serviceid'        => 77,
    'serverhostname'   => 'panel.example.com',
    'serversecure'     => true,
    'serverport'       => 8443,
    'serverusername'   => '11111111-1111-4111-8111-111111111111',
    'serveraccesshash' => 'opbk_test_secret',
    'username'         => 'alice',
    'password'         => 'StrongPass123!',
    'domain'           => 'alice.example',
    'configoption1'    => 'pro',
    'configoption2'    => 'account',
    'clientsdetails'   => ['email' => 'alice@example.com'],
    '_http_client'     => $mock,
];

// 1. Verify exact signature parity with Go internal/billingsig test vector.
$vec = ultrapanel_signRequest('test-key', 1700000000, 'nonce-0123456789', 'POST', '/api/v1/provisioning/accounts', '{"external_id":"abc"}');
$wantVec = 't=1700000000,n=nonce-0123456789,v1=75d1e296bf0dea39eabd1fb7daf1f7bcb64d24a567464da8617c56ca6faa7cca';
if ($vec !== $wantVec) {
    fwrite(STDERR, "signature parity mismatch: $vec != $wantVec\n");
    exit(1);
}
echo "ok   whmcs signature matches Go billingsig vector\n";

$meta = ultrapanel_MetaData();
if ($meta['DisplayName'] !== 'UltraPanel') {
    exit(1);
}
$conn = ultrapanel_TestConnection($baseParams);
if (!$conn['success']) {
    fwrite(STDERR, "TestConnection failed: " . $conn['error'] . "\n");
    exit(1);
}
echo "ok   whmcs TestConnection succeeds\n";

// 2. Shared hosting sends type=account + domain; legacy 'hosting' option also maps to 'account'.
if (ultrapanel_CreateAccount($baseParams) !== 'success') {
    fwrite(STDERR, "CreateAccount (account) failed\n");
    exit(1);
}
$createBody = json_decode($calls[1]['body'], true);
if (($createBody['type'] ?? '') !== 'account' || ($createBody['domain'] ?? '') !== 'alice.example') {
    fwrite(STDERR, "unexpected account payload: " . $calls[1]['body'] . "\n");
    exit(1);
}
$legacyParams = $baseParams;
$legacyParams['configoption2'] = 'hosting';
if (ultrapanel_CreateAccount($legacyParams) !== 'success') {
    exit(1);
}
$legacyBody = json_decode($calls[2]['body'], true);
if (($legacyBody['type'] ?? '') !== 'account') {
    fwrite(STDERR, "legacy 'hosting' option must map to 'account'\n");
    exit(1);
}
echo "ok   whmcs CreateAccount sends type=account and domain\n";

// 3. Reseller sends type=reseller and omits domain.
$resellerParams = $baseParams;
$resellerParams['configoption2'] = 'reseller';
if (ultrapanel_CreateAccount($resellerParams) !== 'success') {
    fwrite(STDERR, "CreateAccount (reseller) failed\n");
    exit(1);
}
$resellerBody = json_decode($calls[3]['body'], true);
if (($resellerBody['type'] ?? '') !== 'reseller' || isset($resellerBody['domain'])) {
    fwrite(STDERR, "unexpected reseller payload: " . $calls[3]['body'] . "\n");
    exit(1);
}
echo "ok   whmcs CreateAccount (reseller) sends type=reseller without domain\n";

foreach ([
    'SuspendAccount' => ultrapanel_SuspendAccount($baseParams),
    'Unsuspend'      => ultrapanel_UnsuspendAccount($baseParams),
    'ChangePackage'  => ultrapanel_ChangePackage($baseParams),
    'ChangePassword' => ultrapanel_ChangePassword($baseParams),
    'Terminate'      => ultrapanel_TerminateAccount($baseParams),
] as $step => $res) {
    if ($res !== 'success') {
        fwrite(STDERR, "$step failed: $res\n");
        exit(1);
    }
}
echo "ok   whmcs account lifecycle succeeds\n";

$sso = ultrapanel_ServiceSingleSignOn($baseParams);
if (!$sso['success'] || !str_contains($sso['redirectTo'], '/login/link/tok123')) {
    fwrite(STDERR, "SSO failed\n");
    exit(1);
}
echo "ok   whmcs ServiceSingleSignOn returns login link\n";
