<?php
error_reporting(E_ALL);
set_error_handler(function ($severity, $message, $file, $line) {
    if (!(error_reporting() & $severity)) return false;
    throw new ErrorException($message, 0, $severity, $file, $line);
});
$_GET = json_decode($argv[1], true, 512, JSON_THROW_ON_ERROR);
$_POST = json_decode($argv[2], true, 512, JSON_THROW_ON_ERROR);
chdir(dirname(__DIR__));
require 'index.php';
