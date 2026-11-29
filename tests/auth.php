<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require __DIR__.'/../lib/os_lib_auth.php';

function auth_check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function auth_remove(string $path): void
{
    if (is_dir($path)) {
        foreach (new FilesystemIterator($path) as $entry) {
            auth_remove($entry->getPathname());
        }
        rmdir($path);
    } else {
        unlink($path);
    }
}

function auth_command(array $arguments, string $input = ''): array
{
    $process = proc_open(array_merge([PHP_BINARY, __DIR__.'/../bin/manage-users.php'], $arguments),
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    fwrite($pipes[0], $input);
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]).stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return [proc_close($process), $output];
}

$root = sys_get_temp_dir().'/ossec-auth-test-'.bin2hex(random_bytes(8));
mkdir($root, 0700);
mkdir($root.'/sessions', 0700);
putenv('OSSEC_AUTH_FILE='.$root.'/users.json');
putenv('OSSEC_AUTH_STATE_DIR='.$root);
putenv('OSSEC_AUTH_TRUSTED_PROXIES=127.0.0.1');
$server = null;
$socket = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
auth_check($socket !== false, 'Unable to reserve a test port.');
$address = stream_socket_get_name($socket, false);
fclose($socket);
$port = substr($address, strrpos($address, ':') + 1);
$base = 'http://localhost:'.$port;

function auth_request(string $route, ?array $post = null, bool $https = true, ?string $cookie = null): array
{
    global $base;
    $curl = curl_init($base.'/index.php'.$route);
    $headers = [];
    curl_setopt_array($curl, [
        CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10,
        CURLOPT_PROXY => '', CURLOPT_HTTPHEADER => $https ? ['X-Forwarded-Proto: https'] : [],
        CURLOPT_HEADERFUNCTION => function ($curl, string $line) use (&$headers): int {
            $headers[] = trim($line);
            return strlen($line);
        },
    ]);
    if ($cookie !== null) {
        curl_setopt($curl, CURLOPT_COOKIE, $cookie);
    }
    if ($post !== null) {
        curl_setopt($curl, CURLOPT_POSTFIELDS, http_build_query($post));
    }
    $body = curl_exec($curl);
    auth_check($body !== false, 'HTTP request failed: '.curl_error($curl));
    $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
    curl_close($curl);
    return ['status' => $status, 'headers' => implode("\n", $headers), 'body' => $body];
}

function auth_cookie(array $response): string
{
    auth_check((bool)preg_match('/Set-Cookie: (__Host-ossec_session=[^;]+)/i', $response['headers'], $match),
        'Session cookie was not set.');
    return $match[1];
}

function auth_token(array $response): string
{
    auth_check((bool)preg_match('/name="csrf" value="([a-f0-9]{64})"/', $response['body'], $match),
        'CSRF token missing.');
    return $match[1];
}

try {
    [$status, $output] = auth_command(['set', 'tester', '--password-stdin'], "test-only-long-password\n");
    auth_check($status === 0, 'CLI account creation failed: '.$output);
    $users = os_auth_users($root.'/users.json');
    auth_check(password_verify('test-only-long-password', $users['tester']['hash']) &&
        !str_contains(file_get_contents($root.'/users.json'), 'test-only-long-password'), 'Password storage is not hashed.');
    [$status] = auth_command(['set', 'short', '--password-stdin'], "short\n");
    auth_check($status === 1, 'CLI must reject short passwords.');

    $server = proc_open([PHP_BINARY, '-S', '127.0.0.1:'.$port, '-t', dirname(__DIR__)],
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', $root.'/server.log', 'a'],
            2 => ['file', $root.'/server.log', 'a']], $pipes);
    auth_check(is_resource($server), 'Unable to start PHP HTTP test server.');
    $ready = false;
    for ($i = 0; $i < 50; $i++) {
        $probe = @stream_socket_client('tcp://127.0.0.1:'.$port, $errno, $error, 0.1);
        if ($probe !== false) {
            fclose($probe);
            $ready = true;
            break;
        }
        usleep(100000);
    }
    auth_check($ready, 'HTTP test server did not become ready.');
    foreach (['/bin/manage-users.php', '/tests/auth.php', '/tests/run.php', '/tests/request.php'] as $path) {
        $curl = curl_init($base.$path);
        curl_setopt_array($curl, [CURLOPT_RETURNTRANSFER => true, CURLOPT_PROXY => '', CURLOPT_TIMEOUT => 5]);
        curl_exec($curl);
        auth_check(curl_getinfo($curl, CURLINFO_RESPONSE_CODE) === 404, 'CLI entry point must refuse HTTP: '.$path);
        curl_close($curl);
    }
    auth_check(auth_request('', null, false)['status'] === 426, 'Plain HTTP must be refused.');
    auth_check(!os_auth_secure_transport(['REMOTE_ADDR' => '192.0.2.20', 'HTTP_X_FORWARDED_PROTO' => 'https']),
        'Untrusted forwarded HTTPS header must be ignored.');
    auth_check(!os_auth_secure_transport(['REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_PROTO' => 'https,http']),
        'Ambiguous forwarded scheme must be refused.');
    foreach (['', '?f=s', '?f=i', '?f=t', '?f=ar', '?f=a', '?f=u', '?f=sf'] as $route) {
        $response = auth_request($route);
        auth_check($response['status'] === 303 && !str_contains($response['body'], 'Latest events'),
            'Unauthenticated route must be gated: '.$route);
    }
    $login = auth_request('?f=login', null, true, '__Host-ossec_session=fixedattackerid');
    $anonymousCookie = auth_cookie($login);
    auth_check(!str_contains($anonymousCookie, 'fixedattackerid'), 'Strict sessions must reject attacker-selected IDs.');
    foreach (['secure', 'HttpOnly', 'SameSite=Strict', 'path=/'] as $attribute) {
        auth_check(stripos($login['headers'], $attribute) !== false, 'Missing cookie attribute: '.$attribute);
    }
    auth_check(stripos($login['headers'], 'no-store') !== false, 'Login must not be cached.');
    $token = auth_token($login);
    auth_check(auth_request('?f=login', ['username' => 'tester', 'password' => 'test-only-long-password'],
        true, $anonymousCookie)['status'] === 403, 'Login must reject missing CSRF.');
    $bad = auth_request('?f=login', ['username' => 'tester', 'password' => 'wrong', 'csrf' => $token], true, $anonymousCookie);
    $unknown = auth_request('?f=login', ['username' => 'unknown', 'password' => 'wrong', 'csrf' => $token], true, $anonymousCookie);
    auth_check($bad['status'] === 401 && $unknown['status'] === 401 &&
        str_contains($bad['body'], 'Invalid username or password.') &&
        str_contains($unknown['body'], 'Invalid username or password.'), 'Login errors must not enumerate users.');
    $good = auth_request('?f=login', ['username' => 'tester', 'password' => 'test-only-long-password', 'csrf' => $token],
        true, $anonymousCookie);
    auth_check($good['status'] === 303, 'Correct login failed.');
    $cookie = auth_cookie($good);
    auth_check($cookie !== $anonymousCookie, 'Login must rotate the session ID.');
    auth_check(auth_request('?f=ar', null, true, $anonymousCookie)['status'] === 303,
        'Old anonymous session must not authenticate after login.');
    $page = auth_request('?f=ar', null, true, $cookie);
    auth_check($page['status'] === 200 && str_contains($page['body'], 'Signed in as tester'), 'Authenticated page missing.');
    $authenticatedToken = auth_token($page);
    auth_check($authenticatedToken !== $token, 'Login must rotate CSRF tokens.');
    auth_check(auth_request('?f=s', ['search' => 'Search'], true, $cookie)['status'] === 403,
        'Authenticated POST must reject missing CSRF.');
    auth_check(auth_request('?f=logout', null, true, $cookie)['status'] === 405, 'GET logout must not change state.');
    $logout = auth_request('?f=logout', ['csrf' => $authenticatedToken], true, $cookie);
    auth_check($logout['status'] === 303 && str_contains($logout['headers'], 'Max-Age=0'), 'Logout must expire cookie.');
    auth_check(auth_request('?f=ar', null, true, $cookie)['status'] === 303, 'Logout must invalidate session.');

    $login = auth_request('?f=login');
    $good = auth_request('?f=login', ['username' => 'tester', 'password' => 'test-only-long-password',
        'csrf' => auth_token($login)], true, auth_cookie($login));
    $cookie = auth_cookie($good);
    [$status, $output] = auth_command(['set', 'tester', '--password-stdin'], "new-test-only-password\n");
    auth_check($status === 0, 'Password reset failed: '.$output);
    auth_check(auth_request('?f=ar', null, true, $cookie)['status'] === 303, 'Password reset must revoke sessions.');

    $login = auth_request('?f=login');
    $good = auth_request('?f=login', ['username' => 'tester', 'password' => 'new-test-only-password',
        'csrf' => auth_token($login)], true, auth_cookie($login));
    $cookie = auth_cookie($good);
    $id = substr($cookie, strpos($cookie, '=') + 1);
    session_save_path($root.'/sessions');
    session_id($id);
    session_start();
    $_SESSION['seen'] = time() - 1801;
    session_write_close();
    auth_check(auth_request('?f=ar', null, true, $cookie)['status'] === 303, 'Idle sessions must expire.');

    $login = auth_request('?f=login');
    $good = auth_request('?f=login', ['username' => 'tester', 'password' => 'new-test-only-password',
        'csrf' => auth_token($login)], true, auth_cookie($login));
    $cookie = auth_cookie($good);
    $id = substr($cookie, strpos($cookie, '=') + 1);
    session_id($id);
    session_start();
    $_SESSION['started'] = time() - 28801;
    $_SESSION['seen'] = time();
    session_write_close();
    auth_check(auth_request('?f=ar', null, true, $cookie)['status'] === 303,
        'Absolute session timeout must apply even with recent activity.');

    $login = auth_request('?f=login');
    $good = auth_request('?f=login', ['username' => 'tester', 'password' => 'new-test-only-password',
        'csrf' => auth_token($login)], true, auth_cookie($login));
    $cookie = auth_cookie($good);
    [$status, $output] = auth_command(['delete', 'tester']);
    auth_check($status === 0, 'Account deletion failed: '.$output);
    auth_check(auth_request('?f=ar', null, true, $cookie)['status'] === 303, 'Deleted accounts must lose access.');

    $login = auth_request('?f=login');
    for ($i = 0; $i < 12; $i++) {
        $response = auth_request('?f=login', ['username' => 'unknown', 'password' => 'wrong',
            'csrf' => auth_token($login)], true, auth_cookie($login));
        if ($response['status'] === 429) {
            break;
        }
    }
    auth_check($response['status'] === 429 && str_contains($response['headers'], 'Retry-After: 900'),
        'Repeated attempts must be throttled across sessions.');
    chmod($root.'/users.json', 0644);
    auth_check(auth_request('?f=login')['status'] === 503, 'World-readable credentials must be refused.');
    chmod($root.'/users.json', 0640);
    file_put_contents($root.'/users.json', '{broken');
    auth_check(auth_request('?f=login')['status'] === 503, 'Corrupt credentials must fail closed.');
    unlink($root.'/users.json');
    auth_check(auth_request('?f=ar')['status'] === 503, 'Missing credentials must fail closed.');
    unlink($root.'/login-attempts.json');
    [$status, $output] = auth_command(['init']);
    auth_check($status === 0, 'Bootstrap initialization failed: '.$output);
    $bootstrap = os_auth_users($root.'/users.json');
    auth_check(isset($bootstrap['admin']) && $bootstrap['admin']['must_change'] === true &&
        password_verify('changemeasap', $bootstrap['admin']['hash']), 'Default bootstrap account is incorrect.');
    [$status] = auth_command(['init']);
    auth_check($status === 1 && os_auth_users($root.'/users.json') === $bootstrap,
        'Bootstrap initialization must not overwrite accounts.');
    $login = auth_request('?f=login');
    $good = auth_request('?f=login', ['username' => 'admin', 'password' => 'changemeasap',
        'csrf' => auth_token($login)], true, auth_cookie($login));
    auth_check($good['status'] === 303 && str_contains($good['headers'], 'Location: index.php?f=password'),
        'Default login must require a password change.');
    $cookie = auth_cookie($good);
    $secondLogin = auth_request('?f=login');
    $secondBootstrap = auth_request('?f=login', ['username' => 'admin', 'password' => 'changemeasap',
        'csrf' => auth_token($secondLogin)], true, auth_cookie($secondLogin));
    $secondCookie = auth_cookie($secondBootstrap);
    foreach (['', '?f=ar', '?f=s', '?f=i', '?f=t', '?f=a', '?f=u', '?f=sf'] as $route) {
        $response = auth_request($route, null, true, $cookie);
        auth_check($response['status'] === 303 && str_contains($response['headers'], 'index.php?f=password'),
            'Bootstrap account must not access data before password replacement: '.$route);
    }
    $change = auth_request('?f=password', null, true, $cookie);
    $token = auth_token($change);
    auth_check(auth_request('?f=password', ['current_password' => 'changemeasap',
        'new_password' => 'replacement-test-password', 'confirmation' => 'replacement-test-password'],
        true, $cookie)['status'] === 403, 'Password change must require CSRF.');
    auth_check(auth_request('?f=password', ['current_password' => 'wrong',
        'new_password' => 'replacement-test-password', 'confirmation' => 'replacement-test-password', 'csrf' => $token],
        true, $cookie)['status'] === 400, 'Password change must verify current password.');
    auth_check(auth_request('?f=password', ['current_password' => 'changemeasap',
        'new_password' => 'changemeasap', 'confirmation' => 'changemeasap', 'csrf' => $token],
        true, $cookie)['status'] === 400, 'Bootstrap password cannot be reused.');
    $changed = auth_request('?f=password', ['current_password' => 'changemeasap',
        'new_password' => 'replacement-test-password', 'confirmation' => 'replacement-test-password', 'csrf' => $token],
        true, $cookie);
    auth_check($changed['status'] === 303 && str_contains($changed['headers'], 'index.php?f=login'),
        'Password change must require reauthentication.');
    auth_check(auth_request('?f=ar', null, true, $cookie)['status'] === 303, 'Bootstrap session must be revoked.');
    $secondSession = auth_request('?f=ar', null, true, $secondCookie);
    auth_check($secondSession['status'] === 303 &&
        str_contains($secondSession['headers'], 'Location: index.php?f=login'),
        'Replacing the bootstrap password must revoke other bootstrap sessions.');
    $login = auth_request('?f=login');
    auth_check(auth_request('?f=login', ['username' => 'admin', 'password' => 'changemeasap',
        'csrf' => auth_token($login)], true, auth_cookie($login))['status'] === 401,
        'Bootstrap password must stop working after replacement.');
    $good = auth_request('?f=login', ['username' => 'admin', 'password' => 'replacement-test-password',
        'csrf' => auth_token($login)], true, auth_cookie($login));
    auth_check($good['status'] === 303 &&
        auth_request('?f=ar', null, true, auth_cookie($good))['status'] === 200,
        'Replacement password must unlock authenticated data access.');
    echo "Authentication HTTP and CLI checks passed.\n";
} finally {
    if (is_resource($server)) {
        proc_terminate($server);
        proc_close($server);
    }
    auth_remove($root);
}
