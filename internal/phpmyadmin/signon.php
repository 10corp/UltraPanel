<?php
// Written by panel-agent for UltraPanel ephemeral phpMyAdmin containers.
//
// Single sign-on bridge: reads a one-time token file from /run/ultrapanel/pma,
// unlinks it immediately so it can never be replayed, and populates phpMyAdmin's
// signon session with the ephemeral tenant-scoped MySQL credentials.
declare(strict_types=1);

session_name('SignonSession');
session_set_cookie_params([
    'lifetime' => 1800,
    'path' => '/',
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

function ultrapanel_pma_claim(string $dir, string $token, int $now): ?array
{
    if ($dir === '' || !preg_match('/^[A-Za-z0-9_-]{43}$/', $token)) {
        return null;
    }
    $file = rtrim($dir, '/') . '/' . $token;
    $claimed = $file . '.used.' . bin2hex(random_bytes(8));
    if (!@rename($file, $claimed)) {
        return null;
    }
    $raw = @file_get_contents($claimed);
    @unlink($claimed);
    if ($raw === false) {
        return null;
    }
    $data = json_decode($raw, true);
    if (!is_array($data)) {
        return null;
    }
    $exp = isset($data['expires_at']) ? (int) $data['expires_at'] : 0;
    $user = isset($data['user']) ? (string) $data['user'] : '';
    $pass = isset($data['password']) ? (string) $data['password'] : '';
    $db = isset($data['database']) ? (string) $data['database'] : '';
    if ($exp < $now || $user === '' || $pass === '') {
        return null;
    }
    return [
        'user' => $user,
        'password' => $pass,
        'database' => $db,
    ];
}

if (php_sapi_name() !== 'cli') {
    $token = isset($_GET['ultrapanel_sso']) ? (string) $_GET['ultrapanel_sso'] : '';
    $creds = ultrapanel_pma_claim('/run/ultrapanel/pma', $token, time());
    if ($creds === null) {
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Launch phpMyAdmin from the UltraPanel control panel.';
        exit;
    }
    session_regenerate_id(true);
    $_SESSION['PMA_single_signon_user'] = $creds['user'];
    $_SESSION['PMA_single_signon_password'] = $creds['password'];
    $_SESSION['PMA_single_signon_host'] = 'localhost';
    $_SESSION['PMA_single_signon_port'] = 0;
    $_SESSION['PMA_single_signon_cfgupdate'] = [
        'verbose' => 'UltraPanel Ephemeral MySQL',
        'socket' => '/run/mysqld/mysqld.sock',
    ];
    session_write_close();

    $target = './index.php';
    if ($creds['database'] !== '' && preg_match('/^t[0-9]+_[a-z0-9_]{1,48}$/', $creds['database'])) {
        $target .= '?route=/database/structure&db=' . rawurlencode($creds['database']);
    }
    header('Location: ' . $target, true, 303);
    exit;
}
