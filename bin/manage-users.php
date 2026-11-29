<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require dirname(__DIR__).'/lib/os_lib_auth.php';

function read_password(): string
{
    if (in_array('--password-stdin', $_SERVER['argv'], true)) {
        $password = fgets(STDIN);
        if ($password === false) {
            throw new RuntimeException('No password received on stdin.');
        }
        return rtrim($password, "\r\n");
    }
    if (!stream_isatty(STDIN)) {
        throw new RuntimeException('Use a terminal, or explicitly use --password-stdin.');
    }
    $process = proc_open(['stty', '-echo'], [0 => STDIN, 1 => STDOUT, 2 => STDERR], $pipes);
    if (!is_resource($process) || proc_close($process) !== 0) {
        throw new RuntimeException('Unable to disable terminal echo.');
    }
    try {
        fwrite(STDERR, 'Password: ');
        $password = fgets(STDIN);
        fwrite(STDERR, "\nConfirm password: ");
        $confirm = fgets(STDIN);
        fwrite(STDERR, "\n");
        if ($password === false || $password !== $confirm) {
            throw new RuntimeException('Passwords did not match.');
        }
        return rtrim($password, "\r\n");
    } finally {
        $process = proc_open(['stty', 'echo'], [0 => STDIN, 1 => STDOUT, 2 => STDERR], $pipes);
        if (!is_resource($process) || proc_close($process) !== 0) {
            throw new RuntimeException('Unable to restore terminal echo; run stty echo.');
        }
    }
}

try {
    $command = $argv[1] ?? '';
    $name = $argv[2] ?? '';
    if ($command === 'init') {
        $name = 'admin';
    }
    if (!in_array($command, ['init', 'set', 'delete'], true) ||
        !preg_match('/^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/D', $name)) {
        throw new RuntimeException('Usage: php bin/manage-users.php init | set|delete USERNAME [--password-stdin]');
    }
    $path = os_auth_paths()['users'];
    os_auth_private_path(dirname($path), true, 0027);
    if (is_link($path)) {
        throw new RuntimeException('Account file must not be a symbolic link.');
    }
    $hash = null;
    if ($command === 'init') {
        // Public bootstrap credentials never grant access to OSSEC data before replacement.
        $hash = password_hash('changemeasap', PASSWORD_BCRYPT, ['cost' => 12]);
    } elseif ($command === 'set') {
        $password = read_password();
        if (strlen($password) < 12 || strlen($password) > 72 || str_contains($password, "\0")) {
            throw new RuntimeException('Use a password between 12 and 72 bytes, without NUL characters.');
        }
        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
        unset($password);
    }
    os_auth_update_users($path, function (array $users) use ($command, $name, $hash, $path): array {
        if ($command === 'init' && file_exists($path)) {
            throw new RuntimeException('Account file already exists; bootstrap will not overwrite it.');
        }
        if ($command === 'delete') {
            if (!isset($users[$name])) {
                throw new RuntimeException('Account does not exist.');
            }
            unset($users[$name]);
        } else {
            $users[$name] = ['hash' => $hash, 'revision' => bin2hex(random_bytes(32)),
                'must_change' => $command === 'init'];
        }
        return $users;
    });
    echo "Account $command complete. Password changes and deletion invalidate existing sessions.\n";
} catch (RuntimeException | JsonException $error) {
    fwrite(STDERR, 'ERROR: '.$error->getMessage()."\n");
    exit(1);
}
