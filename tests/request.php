<?php
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
error_reporting(E_ALL);
set_error_handler(function ($severity, $message, $file, $line) {
    if (!(error_reporting() & $severity)) return false;
    throw new ErrorException($message, 0, $severity, $file, $line);
});
$_GET = json_decode($argv[1], true, 512, JSON_THROW_ON_ERROR);
$_POST = json_decode($argv[2], true, 512, JSON_THROW_ON_ERROR);
$_SERVER['REQUEST_METHOD'] = $argv[3] ?? 'GET';
$_SERVER['HTTPS'] = 'on';
chdir(dirname(__DIR__));
require_once 'lib/os_lib_auth.php';
os_auth_start(os_auth_paths()['state']);
$users = os_auth_users(os_auth_paths()['users']);
$_SESSION = [
    'user' => 'tester', 'revision' => $users['tester']['revision'],
    'started' => time(), 'seen' => time(), 'csrf' => bin2hex(random_bytes(32)),
];
$_POST['csrf'] = $_SESSION['csrf'];
session_write_close();
$_COOKIE[session_name()] = session_id();
require 'index.php';
