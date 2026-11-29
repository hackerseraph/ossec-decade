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
chdir(dirname(__DIR__));
set_include_path(get_include_path() . PATH_SEPARATOR . __DIR__ . '/../lib');
require 'lib/os_lib_handle.php';
require 'lib/os_lib_alerts.php';
require 'lib/os_lib_syscheck.php';
require 'lib/os_lib_firewall.php';
require 'lib/os_lib_mapping.php';

function check($condition, $message) {
    if (!$condition) throw new RuntimeException($message);
}
function write_fixture($path, $contents) {
    if (!is_dir(dirname($path))) mkdir(dirname($path), 0700, true);
    file_put_contents($path, $contents);
}
function remove_fixture($path) {
    if (is_dir($path)) {
        foreach (new FilesystemIterator($path) as $entry) remove_fixture($entry->getPathname());
        rmdir($path);
    } else unlink($path);
}
function request($get, $post = [], $method = 'GET') {
    $process = proc_open([PHP_BINARY, __DIR__.'/request.php', json_encode($get), json_encode($post), $method],
        [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $status = proc_close($process);
    check($status === 0, "Request failed: $stderr");
    check($stderr === '', "Request emitted diagnostics: $stderr");
    return $stdout;
}

$root = sys_get_temp_dir().'/ossec-wui-test-'.bin2hex(random_bytes(8));
mkdir($root, 0700);
try {
    $ossec = $root.'/ossec';
    $ossec_cache_dir = $root.'/cache';
    mkdir($ossec_cache_dir, 0700);
    $auth = $root.'/auth';
    mkdir($auth, 0700);
    mkdir($auth.'/sessions', 0700);
    write_fixture($auth.'/users.json', json_encode(['version' => 1, 'users' => [
        'tester' => ['hash' => password_hash('test-only-password', PASSWORD_BCRYPT, ['cost' => 12]),
            'revision' => bin2hex(random_bytes(32))],
    ]]));
    chmod($auth.'/users.json', 0600);
    putenv('OSSEC_AUTH_FILE='.$auth.'/users.json');
    putenv('OSSEC_AUTH_STATE_DIR='.$auth);
    mkdir($ossec.'/queue/agent-info', 0700, true);
    $now = time();
    $timestamp = date('Y M d H:i:s', $now);
    $attack = '<img src=x onerror=alert(1)>';
    $alert = "** Alert $now.123: - syslog,\n$timestamp host->$attack\nRule: 1001 (level 8) -> 'Test $attack'\nSrc IP: 192.0.2.1\nUser: alice\nMessage $attack & test\n\n";
    $alert2 = "** Alert ".($now+1).".456: - syslog,\n$timestamp host->other\nRule: 1002 (level 9) -> 'Second'\nMessage second\n\n";
    $truncated = "** Alert ".($now+2).".789: - syslog,\n$timestamp host->broken\nRule: 1003\n";
    write_fixture($ossec.'/logs/alerts/alerts.log', $alert.$alert2.$truncated);
    $archive = $ossec.'/logs/alerts/'.date('Y/M').'/ossec-alerts-'.date('d').'.log';
    write_fixture($archive, $alert.$alert2.$truncated);
    write_fixture($ossec.'/queue/agent-info/agent-192.0.2.2', "System $attack\n");
    write_fixture($ossec.'/queue/syscheck/syscheck', "abc123:644:0:0:md5:sha1 !$now /tmp/$attack\n");
    write_fixture($ossec.'/queue/fts/fts-queue', "sshd alice server\nsshd SYSTEM server\n");
    write_fixture($ossec.'/stats/totals/'.date('Y/M').'/ossec-totals-'.date('d').'.log', "1--2--4--1--1\n1-1001-8-2\n");
    write_fixture($ossec.'/logs/firewall/'.date('Y/M').'/ossec-firewall-'.date('d').'.log',
        date('Y M d H:i:s', $now)." host>firewall DROP TCP 192.0.2.1:123->192.0.2.2:80\n");
    putenv('OSSEC_DIR='.$ossec);
    putenv('OSSEC_CACHE_DIR='.$ossec_cache_dir);

    $home = request(['f' => 'm']);
    check(str_contains($home, 'Latest events') && str_contains($home, '1001'), 'Dashboard did not render alerts');
    check(str_contains($home, 'OSSEC setup needs review') && str_contains($home, 'could not be inspected'),
        'Dashboard must show an honest setup notice when manager configuration is unavailable');
    preg_match_all('/<dt>Level (\\d+)<\\/dt>/', $home, $levelLabels);
    check(array_map('intval', $levelLabels[1]) === range(0, 15), 'Dashboard should show all severity levels');
    check(!str_contains($home, $attack) && str_contains($home, '&lt;img'), 'Dashboard must escape log and agent data');
    check(str_contains($home, '/tmp/&lt;img'), 'Small integrity databases should be read');
    $maliciousAgent = $ossec.'/queue/agent-info/<img src=x onerror=alert(1)>-192.0.2.3';
    write_fixture($maliciousAgent, "System\n");
    $activeResponse = request(['f' => 'ar']);
    check(str_contains($activeResponse, 'Drafts only') && str_contains($activeResponse, 'agent (192.0.2.2)'),
        'Active response must show the agent inventory and draft-only warning');
    check(str_contains($activeResponse, 'Unlock OSSEC features') && str_contains($activeResponse, 'could not be inspected'),
        'Active response must include configuration guidance and unknown-status notice');
    check(!str_contains($activeResponse, $attack) && str_contains($activeResponse, '&lt;img'),
        'Active response must escape agent names');
    check(!str_contains($activeResponse, 'ossec-server (127.0.0.1)'),
        'The synthetic manager must not be presented as an agent');
    unlink($maliciousAgent);
    check(str_contains(request(['f' => 'ar'], [], 'POST'), 'cannot be applied'),
        'Active response must reject requests to apply server-side changes');
    $missingInventory = $root.'/missing-inventory';
    mkdir($missingInventory, 0700);
    putenv('OSSEC_DIR='.$missingInventory);
    check(str_contains(request(['f' => 'ar']), 'Unable to read the OSSEC agent inventory'),
        'Active response must report a missing agent inventory');
    mkdir($missingInventory.'/queue/agent-info', 0700, true);
    check(str_contains(request(['f' => 'ar']), 'No agents found'),
        'Active response must distinguish an empty inventory');
    putenv('OSSEC_DIR='.$ossec);
    foreach (['s', 'sf', 'i', 't', 'a', 'u'] as $page) {
        $rendered = request(['f' => $page]);
        if (in_array($page, ['s', 'sf', 'i', 't'], true)) {
            check((bool)preg_match('/name="csrf" value="[a-f0-9]{64}"/', $rendered),
                'Existing forms must render a CSRF token');
        }
    }
    check(str_contains(request(['f' => ['s']]), 'Invalid request.'), 'Array-valued request parameters should be rejected');
    $dump = request(['f' => 'i'], ['agentpattern' => 'ossec-server', 'ss' => 'Dump database']);
    check(str_contains($dump, 'Integrity Checking database') && !str_contains($dump, $attack), 'Integrity database output must escape filenames');
    $search = request(['f' => 's'], ['search' => 'Search', 'level' => '1',
        'initdate' => date('Y-m-d H:i', $now - 3600),
        'finaldate' => date('Y-m-d H:i', $now + 3600)]);
    check(str_contains($search, 'Total alerts found: </b>2'), 'Search did not return both alerts');
    check(!str_contains($search, $attack), 'Search output must escape alert data');
    $invalidPattern = request(['f' => 's'], ['search' => 'Search', 'level' => '1',
        'initdate' => date('Y-m-d H:i', $now - 3600),
        'finaldate' => date('Y-m-d H:i', $now + 3600), 'rulepattern' => '(']);
    check(str_contains($invalidPattern, 'Invalid search pattern'), 'Malformed regexes should be rejected');
    $firewall = request(['f' => 'sf'], ['initdate' => date('Y-m-d H:i', $now - 3600),
        'finaldate' => date('Y-m-d H:i', $now + 3600), 'dstportpattern' => '80']);
    check(str_contains($firewall, 'Total entries found: </b>1'), 'Firewall search did not render a matching event');
    $firewall = request(['f' => 'sf'], ['initdate' => date('Y-m-d H:i', $now - 3600),
        'finaldate' => date('Y-m-d H:i', $now + 3600), 'dstportpattern' => '443']);
    check(str_contains($firewall, 'Nothing returned'), 'Firewall search should handle no matches');
    $handle = ['dir' => $ossec];
    $id = str_repeat('a', 32);
    $result = os_searchalerts($handle, $id, $now - 3600, $now + 3600, 1, 1, null, null, null, null, null, null, null);
    check($result[0]['count'] === 2 && $result[0]['pg'] === 2 && $result[0][1] === 1 && $result[0][2] === 1, 'Pagination counts are incorrect');
    $stored = os_getstoredalerts($handle, $id);
    check($stored[0]['count'] === 2 && $stored[0]['pg'] === 2 && is_file($stored[1]) && is_file($stored[2]), 'Stored pages did not round-trip');
    write_fixture($archive.'.gz', gzencode($alert.$alert2));
    unlink($archive);
    $compressed = os_searchalerts($handle, str_repeat('c', 32), $now - 3600, $now + 3600, 10, 1, null, null, null, null, null, null, null);
    check($compressed[0]['count'] === 2, 'Compressed historical alerts should be searchable');
    check(os_getstoredalerts($handle, '*') === null, 'Invalid search IDs must be rejected');
    $empty = os_searchalerts($handle, str_repeat('b', 32), $now - 3600, $now + 3600, 1, 15, null, null, null, null, null, null, null);
    check(!isset($empty[0]['count']), 'Empty searches should not create pages');
    $mapping = os_getusermapping($handle);
    check(count($mapping['ossec-server->server']) === 1, 'Ignored mapping users should be filtered');
    $originalTimezone = date_default_timezone_get();
    date_default_timezone_set('America/New_York');
    $days = iterator_to_array(os_day_starts(strtotime('2026-03-07 23:00'), strtotime('2026-03-09 01:00')));
    check(array_map(fn($day) => date('Y-m-d', $day), $days) === ['2026-03-07', '2026-03-08', '2026-03-09'], 'Date iteration must include every calendar day across DST');
    date_default_timezone_set('UTC');
    write_fixture($ossec.'/logs/firewall/2026/Jan/ossec-firewall-31.log',
        "2026 Jan 31 23:59:00 host>firewall DROP TCP 192.0.2.1:123->192.0.2.2:80\n");
    write_fixture($ossec.'/logs/firewall/2026/Feb/ossec-firewall-01.log',
        "2026 Feb 01 00:01:00 host>firewall DROP TCP 192.0.2.1:123->192.0.2.2:80\n");
    $acrossMonths = os_searchfw($handle, null, strtotime('2026-01-31 23:00'), strtotime('2026-02-01 01:00'), 10,
        null, null, null, null, null, null, null);
    check(count($acrossMonths) === 3 && date('m', $acrossMonths[1]['time']) === '01' &&
        date('m', $acrossMonths[2]['time']) === '02', 'Firewall search must use each archive date across months');
    date_default_timezone_set($originalTimezone);
    $fp = fopen('php://temp', 'w+');
    fwrite($fp, date('Y M d H:i:s', $now)." host>firewall DROP TCP 192.0.2.1:123->192.0.2.2:80\n");
    rewind($fp);
    check(__os_parsefw($fp, (int)date('n'), $now, 0, 0, null, null, null, null, '443', null, null) === null, 'Firewall filters must reject nonmatching entries');
    fclose($fp);
    echo "All regression checks passed.\n";
} finally {
    remove_fixture($root);
}
