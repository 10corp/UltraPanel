<?php
// Written by panel-agent. Changes here are lost.
//
// SnappyMail single sign-on bridge for UltraPanel.
// Reads single-use tokens written by panel-agent into /run/ultrapanel/webmail and signs
// in cleanly with Dovecot MasterUser authorization without exposing mailbox passwords.
class UltraPanelSnappySSO
{
    public static function claim($dir, $token, $now)
    {
        if (!is_string($dir) || $dir === '' || !preg_match('/^[A-Za-z0-9_-]{43}$/', (string) $token)) {
            return null;
        }
        $file = rtrim($dir, '/') . '/' . $token;
        $data = @file_get_contents($file);
        if ($data === false || !@unlink($file)) {
            return null;
        }
        $lines = explode("\n", $data);
        if (count($lines) < 2 || !ctype_digit($lines[1]) || (int) $lines[1] < (int) $now) {
            return null;
        }
        $addr = trim($lines[0]);
        return filter_var($addr, FILTER_VALIDATE_EMAIL) !== false ? $addr : null;
    }

    public static function handle($tokenDir, $masterUser, $masterPassword, $ssoKey)
    {
        $token = isset($_GET['ultrapanel_sso']) ? (string) $_GET['ultrapanel_sso'] : '';
        if ($token === '') {
            return false;
        }
        $email = self::claim($tokenDir, $token, time());
        if ($email === null) {
            http_response_code(403);
            header('Content-Type: text/plain; charset=utf-8');
            echo 'Open SnappyMail from the UltraPanel control panel.';
            return true;
        }
        if (class_exists('\RainLoop\Api')) {
            $ssoHash = \RainLoop\Api::GetUserSsoHash($email, $masterPassword, [
                'Login' => $email . '*' . $masterUser,
                'Password' => $masterPassword,
                'UseSso' => true,
                'SsoKey' => $ssoKey,
            ]);
            header('Location: ./?sso=' . rawurlencode($ssoHash), true, 303);
            return true;
        }
        http_response_code(503);
        echo 'SnappyMail runtime not loaded.';
        return true;
    }
}
