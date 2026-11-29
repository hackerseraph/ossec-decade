<?php
declare(strict_types=1);

function os_capability_warnings(string $directory): array
{
    $unknown = ['Manager configuration could not be inspected. Check the setup guide; settings and agent execution are unknown.'];
    $path = rtrim($directory, '/').'/etc/ossec.conf';
    if (!class_exists('DOMDocument') || !is_readable($path)) {
        return $unknown;
    }
    $xml = @file_get_contents($path, false, null, 0, 1048577);
    if ($xml === false || strlen($xml) > 1048576 ||
        preg_match('/<!\s*(?:DOCTYPE|ENTITY)\b/i', $xml)) {
        return $unknown;
    }
    $xml = preg_replace('/^\xEF\xBB\xBF/', '', $xml);
    $xml = preg_replace('/^\s*<\?xml\s+[^?]*\?>/i', '', $xml);
    $previous = libxml_use_internal_errors(true);
    try {
        $document = new DOMDocument();
        if (!$document->loadXML('<wui_config>'.$xml.'</wui_config>', LIBXML_NONET)) {
            return $unknown;
        }
        $xpath = new DOMXPath($document);
        $configs = $xpath->query('/wui_config/ossec_config');
        $roots = $xpath->query('/wui_config/*');
        if ($configs === false || $roots === false || $configs->length === 0 || $configs->length !== $roots->length) {
            return $unknown;
        }
        $warnings = [];
        $allow = $xpath->query('/wui_config/ossec_config/global/white_list | /wui_config/ossec_config/global/allow_list');
        $hasAllow = false;
        foreach ($allow as $entry) {
            $hasAllow = $hasAllow || trim($entry->textContent) !== '';
        }
        if (!$hasAllow) {
            $warnings[] = 'No active-response allowlist entries were found. Review protection for administrator and VPN addresses.';
        }
        $json = $xpath->query('/wui_config/ossec_config/global/jsonout_output');
        $jsonValues = [];
        foreach ($json as $entry) {
            $jsonValues[] = strtolower(trim($entry->textContent));
        }
        if (!in_array('yes', $jsonValues, true) || in_array('no', $jsonValues, true)) {
            $warnings[] = 'JSON alert output is not explicitly enabled or has conflicting settings; defaults vary by OSSEC version. This UI uses alerts.log.';
        }
        $commands = [];
        foreach ($xpath->query('/wui_config/ossec_config/command/name') as $entry) {
            $commands[] = trim($entry->textContent);
        }
        $hasBinding = false;
        $disabled = false;
        foreach ($xpath->query('/wui_config/ossec_config/active-response') as $response) {
            foreach ($xpath->query('./disabled', $response) as $entry) {
                $disabled = $disabled || strtolower(trim($entry->textContent)) === 'yes';
            }
            foreach ($xpath->query('./command', $response) as $entry) {
                $hasBinding = $hasBinding || in_array(trim($entry->textContent), $commands, true);
            }
        }
        if (!$hasBinding || $disabled) {
            $warnings[] = 'No usable manager active-response binding was detected, or active response is disabled. Review commands and policies before enabling.';
        }
        return $warnings;
    } finally {
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
    }
}
