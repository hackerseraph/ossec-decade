<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require __DIR__.'/../lib/os_lib_capabilities.php';

function capability_check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$directory = sys_get_temp_dir().'/ossec-capability-test-'.bin2hex(random_bytes(8));
mkdir($directory, 0700);
mkdir($directory.'/etc', 0700);
$path = $directory.'/etc/ossec.conf';
try {
    capability_check(str_contains(implode(' ', os_capability_warnings($directory)), 'could not be inspected'),
        'An unreadable configuration must be reported as unknown.');
    if (!class_exists('DOMDocument')) {
        echo "Config inspection reports unknown without PHP DOM; XML cases require PHP DOM.\n";
    } else {
        $enabled = '<ossec_config><global><allow_list>192.0.2.1</allow_list>'.
            '<jsonout_output>yes</jsonout_output></global>'.
            '<command><name>firewall-drop</name></command>'.
            '<active-response><command>firewall-drop</command><disabled>no</disabled></active-response></ossec_config>';
        file_put_contents($path, $enabled);
        capability_check(os_capability_warnings($directory) === [], 'Configured capabilities should not produce a warning.');
        file_put_contents($path, '<ossec_config><!-- <white_list>192.0.2.1</white_list> -->'.
            '<command><name>firewall-drop</name></command>'.
            '<active-response><command>missing-command</command></active-response></ossec_config>');
        $warnings = implode(' ', os_capability_warnings($directory));
        capability_check(str_contains($warnings, 'No active-response allowlist') &&
            str_contains($warnings, 'JSON alert output') && str_contains($warnings, 'No usable manager'),
            'Missing settings and unmatched commands must be reported, not comments.');
        file_put_contents($path, str_replace('</ossec_config>',
            '<active-response><disabled>yes</disabled></active-response></ossec_config>', $enabled));
        capability_check(str_contains(implode(' ', os_capability_warnings($directory)), 'active response is disabled'),
            'A disabled executor must not be reported as ready.');
        file_put_contents($path, '<?xml version="1.0"?><ossec_config><global><white_list>192.0.2.1</white_list>'.
            '<jsonout_output>yes</jsonout_output></global></ossec_config>'.
            '<ossec_config><command><name>x</name></command><active-response><command>x</command></active-response></ossec_config>');
        capability_check(os_capability_warnings($directory) === [], 'Multiple OSSEC configuration sections must be supported.');
        foreach (['<ossec_config>', '<!DOCTYPE ossec_config [<!ENTITY x SYSTEM "file:///etc/passwd">]>'.
            '<ossec_config>&x;</ossec_config>'] as $invalid) {
            file_put_contents($path, $invalid);
            $warnings = implode(' ', os_capability_warnings($directory));
            capability_check(str_contains($warnings, 'could not be inspected') && !str_contains($warnings, 'root:'),
                'Malformed or entity-bearing XML must remain unknown without exposing file contents.');
        }
        echo "OSSEC configuration guidance checks passed.\n";
    }
} finally {
    if (file_exists($path)) unlink($path);
    rmdir($directory.'/etc');
    rmdir($directory);
}
