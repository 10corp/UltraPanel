<?php

declare(strict_types=1);

require __DIR__ . '/stubs.php';
require __DIR__ . '/../ultrapanel/ultrapanel.php';

$failures = 0;
function check(bool $ok, string $what): void
{
    global $failures;
    echo ($ok ? 'ok   ' : 'FAIL ') . $what . PHP_EOL;
    if (!$ok) {
        $failures++;
    }
}

// 1. Byte-for-byte signature parity with internal/billingsig test vector.
check(
    Ultrapanel::signature('test-key', 1700000000, 'nonce-0123456789', 'POST', '/api/v1/provisioning/accounts', '{"external_id":"abc"}')
        === 't=1700000000,n=nonce-0123456789,v1=75d1e296bf0dea39eabd1fb7daf1f7bcb64d24a567464da8617c56ca6faa7cca',
    'signature matches Go billingsig vector'
);

// 2. End-to-end Blesta module workflow against a local signed-request mock server.
$integrationId = '01955c6e-0000-7000-8000-000000000001';
$apiKey = 'opbk_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno';
$calls = [];

$mod = new Ultrapanel();
$mod->setHttpTransport(function (string $method, string $url, string $uri, array $headers, string $body) use (&$calls, $integrationId, $apiKey): array {
    // Verify HMAC signature header on every outbound request.
    $sigHeader = '';
    foreach ($headers as $h) {
        if (str_starts_with($h, 'X-UltraPanel-Signature: ')) {
            $sigHeader = substr($h, strlen('X-UltraPanel-Signature: '));
        }
    }
    if (!preg_match('/^t=(\d+),n=([A-Za-z0-9_-]{16,64}),v1=([0-9a-f]{64})$/', $sigHeader, $m)) {
        return [401, json_encode(['error' => 'Malformed signature'])];
    }
    $expected = Ultrapanel::signature($apiKey, (int)$m[1], $m[2], $method, $uri, $body);
    if (!hash_equals($expected, $sigHeader)) {
        return [401, json_encode(['error' => 'Bad signature'])];
    }

    $calls[] = [$method, $uri, $body !== '' ? json_decode($body, true) : null];

    return match (true) {
        $method === 'GET' && $uri === '/api/v1/provisioning/ping' => [200, json_encode(['ok' => true, 'integration' => 'Blesta', 'kind' => 'blesta'])],
        $method === 'POST' && $uri === '/api/v1/provisioning/accounts' => [201, json_encode(['created' => true, 'password' => 'GenPass!1234', 'account' => ['id' => 'acct-1']])],
        str_ends_with($uri, '/suspend') => [200, json_encode(['account' => ['status' => 'suspended']])],
        str_ends_with($uri, '/unsuspend') => [200, json_encode(['account' => ['status' => 'active']])],
        str_ends_with($uri, '/plan') => [200, json_encode(['account' => ['plan' => 'Pro']])],
        str_ends_with($uri, '/password') => [200, json_encode(['account' => ['status' => 'active']])],
        str_ends_with($uri, '/login-link') => [200, json_encode(['url' => 'https://panel.example.com/login/link/' . str_repeat('a', 43)])],
        $method === 'DELETE' => [200, json_encode(['account' => ['status' => 'terminated']])],
        default => [404, json_encode(['error' => 'not found'])],
    };
});

// Add server row (pings UltraPanel).
$rowVars = [
    'server_name' => 'Primary',
    'host_name' => 'panel.example.com',
    'port' => '443',
    'use_ssl' => 'true',
    'integration_id' => $integrationId,
    'api_key' => $apiKey,
];
$metaRows = $mod->addModuleRow($rowVars);
check(is_array($metaRows) && count($metaRows) === 6 && $mod->Input->errors() === false, 'addModuleRow verifies ping and returns meta');

$rowMetaObj = new stdClass();
foreach ($metaRows as $item) {
    $rowMetaObj->{$item['key']} = $item['value'];
}
$mod->setModuleRow((object)['id' => 1, 'meta' => $rowMetaObj]);

// Reject bad API key & bad package config.
$badRow = ['server_name' => 'x', 'host_name' => 'x', 'integration_id' => 'not-a-uuid', 'api_key' => 'bad'];
check($mod->addModuleRow($badRow) === null && $mod->Input->errors() !== false, 'addModuleRow rejects invalid uuid/key');

$pkgShared = (object)['meta' => (object)['account_type' => 'account', 'plan' => 'Std', 'node' => 'web1.example.com']];
$pkgReseller = (object)['meta' => (object)['account_type' => 'reseller', 'plan' => 'Agency-R']];
check($mod->validatePackage($pkgShared, ['meta' => ['account_type' => 'account', 'plan' => 'Std']]) === true, 'validatePackage accepts hosting account');
check($mod->validatePackage($pkgReseller, ['meta' => ['account_type' => 'reseller', 'plan' => 'Agency-R']]) === true, 'validatePackage accepts reseller account');

// Provision shared hosting account.
$added = $mod->addService($pkgShared, [
    'ultrapanel_domain' => 'shop.example.com',
    'ultrapanel_username' => 'shopuser',
    'ultrapanel_external_id' => 'blesta_101',
    'client_email' => 'owner@shop.example.com',
]);
check(is_array($added) && $mod->Input->errors() === false, 'addService provisions shared hosting');
check($calls[1][2]['type'] === 'account' && $calls[1][2]['domain'] === 'shop.example.com' && $calls[1][2]['node'] === 'web1.example.com', 'shared payload matches contract');

// Provision reseller account.
$addedR = $mod->addService($pkgReseller, [
    'ultrapanel_username' => 'agency1',
    'ultrapanel_external_id' => 'blesta_r1',
    'client_email' => 'agency@example.com',
    'ultrapanel_password' => 'StrongPass#1',
]);
check(is_array($addedR) && $mod->Input->errors() === false, 'addService provisions reseller');
check($calls[2][2]['type'] === 'reseller' && $calls[2][2]['plan'] === 'Agency-R' && !isset($calls[2][2]['domain']), 'reseller payload omits domain and sets type=reseller');

// Build Blesta service record helper & exercise lifecycle.
$toService = fn (array $fields): object => (object)[
    'module_row_id' => 1,
    'fields' => array_map(fn ($f) => (object)$f, $fields),
];
$svc = $toService($addedR);

$mod->suspendService($pkgReseller, $svc);
$mod->unsuspendService($pkgReseller, $svc);
$mod->changeServicePackage($pkgReseller, (object)['meta' => (object)['plan' => 'Enterprise-R']], $svc);
$mod->editService($pkgReseller, $svc, ['ultrapanel_password' => 'UpdatedPass#2']);
$ssoUrl = $mod->getLoginLink($svc);
$mod->cancelService($pkgReseller, $svc);

check($mod->Input->errors() === false, 'reseller suspend/unsuspend/plan/password/sso/terminate produce no errors');
check((bool)preg_match('#/login/link/[a-z]{43}$#', (string)$ssoUrl), 'getLoginLink returns valid SSO link');

exit($failures === 0 ? 0 : 1);
