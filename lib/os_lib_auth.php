<?php
declare(strict_types=1);

function os_auth_paths(): array
{
    return [
        'users' => getenv('OSSEC_AUTH_FILE') ?: '/var/lib/ossec-wui/auth/users.json',
        'state' => getenv('OSSEC_AUTH_STATE_DIR') ?: '/var/lib/ossec-wui/state',
    ];
}

function os_auth_private_path(string $path, bool $directory, int $forbidden): string
{
    $resolved = realpath($path);
    $roots = [realpath(dirname(__DIR__))];
    if (isset($_SERVER['DOCUMENT_ROOT']) && realpath($_SERVER['DOCUMENT_ROOT']) !== false) {
        $roots[] = realpath($_SERVER['DOCUMENT_ROOT']);
    }
    if ($resolved === false || ($directory ? !is_dir($resolved) : !is_file($resolved)) ||
        (fileperms($resolved) & $forbidden) !== 0) {
        throw new RuntimeException('Authentication storage is missing, public, or has unsafe permissions.');
    }
    foreach ($roots as $root) {
        if ($resolved === $root || str_starts_with($resolved, $root.'/')) {
            throw new RuntimeException('Authentication storage must be outside the document root.');
        }
    }
    return $resolved;
}

function os_auth_users(string $path): array
{
    os_auth_private_path(dirname($path), true, 0027);
    $path = os_auth_private_path($path, false, 0027);
    $raw = @file_get_contents($path);
    if ($raw === false) {
        throw new RuntimeException('Unable to read authentication account file.');
    }
    $data = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
    if (!is_array($data) || ($data['version'] ?? null) !== 1 || !is_array($data['users'] ?? null)) {
        throw new RuntimeException('Invalid authentication account file.');
    }
    foreach ($data['users'] as $name => $user) {
        if (!is_string($name) || !preg_match('/^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/D', $name) ||
            !is_array($user) || !is_string($user['hash'] ?? null) ||
            (password_get_info($user['hash'])['algoName'] ?? 'unknown') === 'unknown' ||
            (isset($user['must_change']) && !is_bool($user['must_change'])) ||
            !is_string($user['revision'] ?? null) || !preg_match('/^[a-f0-9]{64}$/D', $user['revision'])) {
            throw new RuntimeException('Invalid authentication account record.');
        }
    }
    return $data['users'];
}

function os_auth_update_users(string $path, callable $update): void
{
    os_auth_private_path(dirname($path), true, 0027);
    if (is_link($path) || is_link($path.'.lock')) {
        throw new RuntimeException('Account files must not be symbolic links.');
    }
    $oldMask = umask(0077);
    $lock = @fopen($path.'.lock', 'c');
    if ($lock === false) {
        umask($oldMask);
        throw new RuntimeException('Unable to open account lock. Check account directory ownership.');
    }
    $temporary = null;
    try {
        // The private parent directory limits access; the lock is shared with the CLI administrator.
        if ((fileperms($path.'.lock') & 0777) !== 0660 && !chmod($path.'.lock', 0660)) {
            throw new RuntimeException('Unable to set account lock permissions.');
        }
        if (!flock($lock, LOCK_EX)) {
            throw new RuntimeException('Unable to lock account file.');
        }
        $users = $update(file_exists($path) ? os_auth_users($path) : []);
        $temporary = tempnam(dirname($path), '.users-');
        if ($temporary === false) {
            throw new RuntimeException('Unable to create temporary account file.');
        }
        $encoded = json_encode(['version' => 1, 'users' => (object)$users], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT);
        if (file_put_contents($temporary, $encoded) !== strlen($encoded) || !chmod($temporary, 0640) ||
            !rename($temporary, $path)) {
            throw new RuntimeException('Unable to save account file.');
        }
        $temporary = null;
    } finally {
        if ($temporary !== null && is_file($temporary)) {
            unlink($temporary);
        }
        fclose($lock);
        umask($oldMask);
    }
}

function os_auth_change_bootstrap(string $path, string $name, array $user, string $current,
    string $password, string $confirmation): ?string
{
    if (strlen($current) > 72 || str_contains($current, "\0") || !password_verify($current, $user['hash'])) {
        error_log('OSSEC WUI authentication: password change rejected');
        return 'The current password is incorrect.';
    }
    if ($password !== $confirmation || strlen($password) < 12 || strlen($password) > 72 ||
        str_contains($password, "\0") || password_verify($password, $user['hash'])) {
        return 'Choose a different password between 12 and 72 bytes and enter it twice.';
    }
    $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    os_auth_update_users($path, function (array $users) use ($name, $user, $hash): array {
        if (!isset($users[$name]) || !hash_equals($user['revision'], $users[$name]['revision'])) {
            throw new RuntimeException('Account changed during password update. Sign in again.');
        }
        $users[$name] = ['hash' => $hash, 'revision' => bin2hex(random_bytes(32)), 'must_change' => false];
        return $users;
    });
    return null;
}

function os_auth_secure_transport(array $server): bool
{
    if (in_array(strtolower($server['HTTPS'] ?? ''), ['on', '1'], true)) {
        return true;
    }
    $proxies = array_filter(array_map('trim', explode(',', getenv('OSSEC_AUTH_TRUSTED_PROXIES') ?: '')));
    return in_array($server['REMOTE_ADDR'] ?? '', $proxies, true) &&
        strtolower($server['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
}

function os_auth_start(string $state): void
{
    $state = os_auth_private_path($state, true, 0077);
    $sessions = os_auth_private_path($state.'/sessions', true, 0077);
    if (!is_writable($state) || !is_writable($sessions)) {
        throw new RuntimeException('Authentication state is not writable.');
    }
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_trans_sid', '0');
    ini_set('session.gc_maxlifetime', '28800');
    ini_set('session.gc_probability', '1');
    ini_set('session.gc_divisor', '100');
    session_save_path($sessions);
    session_name('__Host-ossec_session');
    session_set_cookie_params([
        'lifetime' => 0, 'path' => '/', 'secure' => true,
        'httponly' => true, 'samesite' => 'Strict',
    ]);
    if (!@session_start()) {
        throw new RuntimeException('Unable to start authentication session.');
    }
    if (!isset($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
}

function os_auth_clear(): void
{
    $_SESSION = [];
    if (!session_destroy()) {
        throw new RuntimeException('Unable to destroy authentication session.');
    }
    setcookie(session_name(), '', [
        'expires' => time() - 3600, 'path' => '/', 'secure' => true,
        'httponly' => true, 'samesite' => 'Strict',
    ]);
}

function os_auth_identity(array $users, int $now): ?string
{
    $name = $_SESSION['user'] ?? null;
    if (!is_string($name)) {
        return null;
    }
    if (!isset($users[$name]) || !is_string($_SESSION['revision'] ?? null) ||
        !hash_equals($users[$name]['revision'], $_SESSION['revision']) ||
        !is_int($_SESSION['started'] ?? null) || !is_int($_SESSION['seen'] ?? null) ||
        $now - $_SESSION['started'] >= 28800 || $now - $_SESSION['seen'] >= 1800) {
        $_SESSION = ['csrf' => bin2hex(random_bytes(32))];
        if (!session_regenerate_id(true)) {
            throw new RuntimeException('Unable to expire authentication session.');
        }
        return null;
    }
    $_SESSION['seen'] = $now;
    return $name;
}

function os_auth_csrf_valid(?string $token): bool
{
    return is_string($token) && isset($_SESSION['csrf']) && hash_equals($_SESSION['csrf'], $token);
}

function os_auth_csrf_field(): string
{
    return '<input type="hidden" name="csrf" value="'.htmlspecialchars($_SESSION['csrf'], ENT_QUOTES, 'UTF-8').'" />';
}

function os_auth_login(array $users, string $state, string $name, string $password, string $ip, int $now): string
{
    $path = $state.'/login-attempts.json';
    if (is_link($path) || (file_exists($path) && (fileperms($path) & 0077) !== 0)) {
        throw new RuntimeException('Unsafe login throttle storage.');
    }
    $previous = umask(0077);
    try {
        $fp = @fopen($path, 'c+');
    } finally {
        umask($previous);
    }
    if ($fp === false) {
        throw new RuntimeException('Unable to open login throttle storage.');
    }
    try {
        if (!flock($fp, LOCK_EX)) {
            throw new RuntimeException('Unable to lock login throttle storage.');
        }
        $raw = stream_get_contents($fp);
        $attempts = $raw === '' ? [] : json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
        if (!is_array($attempts)) {
            throw new RuntimeException('Invalid login throttle storage.');
        }
        foreach ($attempts as $key => $entry) {
            if (!is_array($entry) || !is_int($entry['start'] ?? null) || !is_int($entry['count'] ?? null)) {
                throw new RuntimeException('Invalid login throttle entry.');
            }
            if ($now - $entry['start'] >= 900) {
                unset($attempts[$key]);
            }
        }
        $keys = ['ip:'.hash('sha256', $ip) => 10, 'user:'.hash('sha256', strtolower($name)) => 10, 'global' => 100];
        foreach ($keys as $key => $limit) {
            if (($attempts[$key]['count'] ?? 0) >= $limit || count($attempts) > 4096) {
                return 'limited';
            }
        }
        foreach ($keys as $key => $limit) {
            $entry = $attempts[$key] ?? ['start' => $now, 'count' => 0];
            $entry['count']++;
            $attempts[$key] = $entry;
        }
        $encoded = json_encode($attempts, JSON_THROW_ON_ERROR);
        if (!rewind($fp) || !ftruncate($fp, 0) || fwrite($fp, $encoded) !== strlen($encoded) || !fflush($fp)) {
            throw new RuntimeException('Unable to persist login throttle.');
        }
    } finally {
        fclose($fp);
    }
    // Use a valid dummy hash so an unknown username still performs password verification.
    $hash = $users[$name]['hash'] ?? '$2y$12$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2uheWG/igi.';
    $verified = strlen($password) <= 72 && !str_contains($password, "\0") && password_verify($password, $hash);
    if (!$verified || !isset($users[$name])) {
        return 'invalid';
    }
    if (!session_regenerate_id(true)) {
        throw new RuntimeException('Unable to rotate authentication session.');
    }
    $_SESSION = [
        'user' => $name, 'revision' => $users[$name]['revision'],
        'started' => $now, 'seen' => $now, 'csrf' => bin2hex(random_bytes(32)),
    ];
    if (!session_write_close()) {
        throw new RuntimeException('Unable to persist authentication session.');
    }
    return 'ok';
}

function os_auth_gate(): string
{
    ini_set('display_errors', '0');
    header('Cache-Control: no-store');
    header('Pragma: no-cache');
    if (!os_auth_secure_transport($_SERVER)) {
        http_response_code(426);
        exit('HTTPS is required. Configure TLS or an explicitly trusted HTTPS reverse proxy.');
    }
    try {
        $paths = os_auth_paths();
        $users = os_auth_users($paths['users']);
        os_auth_start($paths['state']);
        $identity = os_auth_identity($users, time());
        $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        if (!in_array($method, ['GET', 'HEAD', 'POST'], true)) {
            header('Allow: GET, HEAD, POST');
            http_response_code(405);
            exit('Unsupported request method.');
        }
        if ($method === 'POST' && !os_auth_csrf_valid($_POST['csrf'] ?? null)) {
            http_response_code(403);
            exit('Invalid or expired form token. Reload the page and try again.');
        }
        $route = $_GET['f'] ?? 'm';
        if ($route === 'logout') {
            if ($method !== 'POST') {
                header('Allow: POST');
                http_response_code(405);
                exit('Sign out requires a POST request.');
            }
            os_auth_clear();
            error_log('OSSEC WUI authentication: logout succeeded');
            header('Location: index.php?f=login', true, 303);
            exit;
        }
        if ($identity !== null) {
            if ($users[$identity]['must_change'] ?? false) {
                $passwordError = '';
                if ($route === 'password' && $method === 'POST') {
                    $passwordError = os_auth_change_bootstrap($paths['users'], $identity, $users[$identity],
                        $_POST['current_password'] ?? '', $_POST['new_password'] ?? '', $_POST['confirmation'] ?? '');
                    if ($passwordError === null) {
                        error_log('OSSEC WUI authentication: bootstrap password changed');
                        os_auth_clear();
                        header('Location: index.php?f=login', true, 303);
                        exit;
                    }
                    http_response_code(400);
                } elseif ($route !== 'password') {
                    header('Location: index.php?f=password', true, 303);
                    exit;
                }
                require dirname(__DIR__).'/site/password.php';
                exit;
            }
            if ($route === 'login') {
                header('Location: index.php', true, 303);
                exit;
            }
            if (!session_write_close()) {
                throw new RuntimeException('Unable to persist authentication session.');
            }
            return $identity;
        }
        if ($route !== 'login') {
            header('Location: index.php?f=login', true, 303);
            exit;
        }
        $loginError = '';
        if ($method === 'POST') {
            $result = os_auth_login($users, $paths['state'], $_POST['username'] ?? '',
                $_POST['password'] ?? '', $_SERVER['REMOTE_ADDR'] ?? '', time());
            if ($result === 'ok') {
                error_log('OSSEC WUI authentication: login succeeded');
                $destination = ($users[$_POST['username']]['must_change'] ?? false)
                    ? 'index.php?f=password' : 'index.php';
                header('Location: '.$destination, true, 303);
                exit;
            }
            error_log('OSSEC WUI authentication: login '.$result);
            http_response_code($result === 'limited' ? 429 : 401);
            if ($result === 'limited') {
                header('Retry-After: 900');
            }
            $loginError = $result === 'limited'
                ? 'Too many login attempts. Please wait 15 minutes before trying again.'
                : 'Invalid username or password.';
        }
        require dirname(__DIR__).'/site/login.php';
        exit;
    } catch (RuntimeException | JsonException $error) {
        error_log('OSSEC WUI authentication unavailable: '.$error->getMessage());
        http_response_code(503);
        exit('Authentication is unavailable. Ask the administrator to check account storage, permissions and server logs.');
    }
}
