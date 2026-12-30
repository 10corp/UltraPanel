<?php

declare(strict_types=1);

/**
 * UltraPanel Server Provisioning Module for WHMCS.
 *
 * Authentication uses X-UltraPanel-Signature (HMAC-SHA256 over
 * "<t>\n<nonce>\n<METHOD>\n<path>\n<body>") + X-UltraPanel-Integration (<uuid>).
 */
if (!defined('WHMCS') && php_sapi_name() !== 'cli') {
    die('This file cannot be accessed directly');
}

function ultrapanel_MetaData(): array
{
    return [
        'DisplayName'    => 'UltraPanel',
        'APIVersion'     => '1.1',
        'RequiresServer' => true,
        'DefaultSSLPort' => '8090',
    ];
}

function ultrapanel_ConfigOptions(): array
{
    return [
        'Plan Name' => [
            'Type'        => 'text',
            'Size'        => '32',
            'Default'     => 'default',
            'Description' => 'UltraPanel hosting plan or reseller package name',
        ],
        'Account Type' => [
            'Type'        => 'dropdown',
            'Options'     => 'account,reseller',
            'Default'     => 'account',
            'Description' => 'Provision shared hosting tenant (account) or reseller account (reseller)',
        ],
        'Node Hostname (Optional)' => [
            'Type'        => 'text',
            'Size'        => '48',
            'Description' => 'Pin web node hostname or leave blank for scheduler',
        ],
    ];
}

function ultrapanel_signRequest(string $secret, int $ts, string $nonce, string $method, string $path, string $body): string
{
    $canonical = "{$ts}\n{$nonce}\n" . strtoupper($method) . "\n{$path}\n{$body}";
    $sig = hash_hmac('sha256', $canonical, $secret);
    return "t={$ts},n={$nonce},v1={$sig}";
}

function ultrapanel_apiRequest(array $params, string $method, string $subpath, ?array $payload = null): array
{
    $host = trim((string) ($params['serverhostname'] ?: $params['serverip'] ?? ''));
    if ($host === '') {
        throw new \RuntimeException('UltraPanel server hostname or IP is missing');
    }
    $scheme = !empty($params['serversecure']) ? 'https' : 'http';
    $port = !empty($params['serverport']) ? ':' . (int) $params['serverport'] : '';
    $baseURL = "{$scheme}://{$host}{$port}";

    $integrationID = trim((string) ($params['serverusername'] ?? ''));
    $secret = (string) ($params['serveraccesshash'] ?? '');
    if ($integrationID === '' || $secret === '') {
        throw new \RuntimeException('Integration UUID (Username) and Billing Key (Access Hash) are required');
    }

    $path = '/api/v1/provisioning' . $subpath;
    $body = $payload !== null ? (string) json_encode($payload, JSON_UNESCAPED_SLASHES) : '';
    $ts = time();
    $nonce = bin2hex(random_bytes(16));
    $sigHeader = ultrapanel_signRequest($secret, $ts, $nonce, $method, $path, $body);

    $headers = [
        'Content-Type: application/json',
        'Accept: application/json',
        'X-UltraPanel-Integration: ' . $integrationID,
        'X-UltraPanel-Signature: ' . $sigHeader,
    ];

    if (isset($params['_http_client']) && is_callable($params['_http_client'])) {
        return ($params['_http_client'])($method, $baseURL . $path, $headers, $body);
    }

    $ch = curl_init($baseURL . $path);
    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST  => strtoupper($method),
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER     => $headers,
        CURLOPT_TIMEOUT        => 20,
        CURLOPT_POSTFIELDS     => $body !== '' ? $body : null,
    ]);
    $raw = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err = curl_error($ch);
    curl_close($ch);
    if ($raw === false) {
        throw new \RuntimeException('HTTP request failed: ' . $err);
    }
    $decoded = json_decode((string) $raw, true) ?: [];
    if ($code >= 300) {
        throw new \RuntimeException((string) ($decoded['error'] ?? "HTTP {$code}"));
    }
    return $decoded;
}

function ultrapanel_externalID(array $params): string
{
    return 'whmcs-' . (int) ($params['serviceid'] ?? 0);
}

function ultrapanel_TestConnection(array $params): array
{
    try {
        ultrapanel_apiRequest($params, 'GET', '/ping');
        return ['success' => true, 'error' => ''];
    } catch (\Throwable $e) {
        return ['success' => false, 'error' => $e->getMessage()];
    }
}

function ultrapanel_CreateAccount(array $params): string
{
    try {
        $optType = strtolower(trim((string) ($params['configoption2'] ?? 'account')));
        $type = $optType === 'reseller' ? 'reseller' : 'account';
        $payload = [
            'external_id' => ultrapanel_externalID($params),
            'type'        => $type,
            'username'    => (string) ($params['username'] ?? ''),
            'email'       => (string) ($params['clientsdetails']['email'] ?? ''),
            'password'    => (string) ($params['password'] ?? ''),
            'plan'        => (string) ($params['configoption1'] ?: 'default'),
        ];
        if ($type === 'account' && !empty($params['domain'])) {
            $payload['domain'] = (string) $params['domain'];
        }
        if (!empty($params['configoption3'])) {
            $payload['node'] = (string) $params['configoption3'];
        }
        ultrapanel_apiRequest($params, 'POST', '/accounts', $payload);
        return 'success';
    } catch (\Throwable $e) {
        return $e->getMessage();
    }
}

function ultrapanel_SuspendAccount(array $params): string
{
    try {
        ultrapanel_apiRequest($params, 'POST', '/accounts/' . rawurlencode(ultrapanel_externalID($params)) . '/suspend', [
            'reason' => (string) ($params['suspendreason'] ?? 'Suspended via WHMCS'),
        ]);
        return 'success';
    } catch (\Throwable $e) {
        return $e->getMessage();
    }
}

function ultrapanel_UnsuspendAccount(array $params): string
{
    try {
        ultrapanel_apiRequest($params, 'POST', '/accounts/' . rawurlencode(ultrapanel_externalID($params)) . '/unsuspend', []);
        return 'success';
    } catch (\Throwable $e) {
        return $e->getMessage();
    }
}

function ultrapanel_TerminateAccount(array $params): string
{
    try {
        ultrapanel_apiRequest($params, 'DELETE', '/accounts/' . rawurlencode(ultrapanel_externalID($params)));
        return 'success';
    } catch (\Throwable $e) {
        return $e->getMessage();
    }
}

function ultrapanel_ChangePackage(array $params): string
{
    try {
        ultrapanel_apiRequest($params, 'PUT', '/accounts/' . rawurlencode(ultrapanel_externalID($params)) . '/plan', [
            'plan' => (string) ($params['configoption1'] ?: 'default'),
        ]);
        return 'success';
    } catch (\Throwable $e) {
        return $e->getMessage();
    }
}

function ultrapanel_ChangePassword(array $params): string
{
    try {
        ultrapanel_apiRequest($params, 'PUT', '/accounts/' . rawurlencode(ultrapanel_externalID($params)) . '/password', [
            'password' => (string) ($params['password'] ?? ''),
        ]);
        return 'success';
    } catch (\Throwable $e) {
        return $e->getMessage();
    }
}

function ultrapanel_ServiceSingleSignOn(array $params): array
{
    try {
        $resp = ultrapanel_apiRequest($params, 'POST', '/accounts/' . rawurlencode(ultrapanel_externalID($params)) . '/login-link', []);
        return ['success' => true, 'redirectTo' => (string) ($resp['url'] ?? '')];
    } catch (\Throwable $e) {
        return ['success' => false, 'errorMsg' => $e->getMessage()];
    }
}
