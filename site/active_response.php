<?php
if (!function_exists('os_handle_start')) {
    http_response_code(403);
    exit('Direct access is not allowed.');
}
$agents = array();
$inventoryError = null;
if (!is_dir($ossec_dir) || !is_readable($ossec_dir)) {
    $inventoryError = 'The OSSEC data directory is unavailable or unreadable.';
} else {
    $handle = os_handle_start($ossec_dir);
    $inventory = $handle ? os_getagents($handle) : null;
    if ($inventory === null) {
        $inventoryError = 'Unable to read the OSSEC agent inventory.';
    } else {
        $agents = array_slice($inventory, 1);
    }
}
$options = '';
foreach ($agents as $agent) {
    $id = hash('sha256', $agent['name']."\0".$agent['ip']);
    $label = $agent['name'].' ('.$agent['ip'].')';
    $options .= '<option value="'.os_html($id).'">'.os_html($label).'</option>';
}
?>
<section class="active-response" id="active-response"
         data-storage-key="ossec-active-response-drafts-<?php echo hash('sha256', $ossec_dir); ?>">
    <h1>Active response</h1>
    <div class="ar-notice" role="note">
        <strong>Drafts only &mdash; no live controls.</strong>
        Nothing on this page changes OSSEC, verifies active-response status, or blocks traffic.
        Drafts and groups are stored in this browser only, not on the manager or agents.
    </div>
    <p>Organize agents and plan desired response settings. Configure OSSEC directly to apply changes.</p>
    <section id="configuration-guide" class="ar-card">
        <h2>Unlock OSSEC features</h2>
        <ol>
            <li>In the manager's <code>ossec.conf</code>, review <code>white_list</code> entries for administrator,
                LAN and VPN addresses before enabling blocking. Confirm they protect your actual access paths.</li>
            <li>Define installed response commands and matching <code>active-response</code> bindings.
                Review the command, alert level, recipient and timeout before restarting the manager.</li>
            <li>On each Windows agent, enable <code>&lt;active-response&gt;&lt;disabled&gt;no&lt;/disabled&gt;&lt;/active-response&gt;</code>
                in its local configuration and restart OssecSvc. This page cannot verify agent execution.</li>
            <li>Optional: set <code>jsonout_output</code> to <code>yes</code> in the manager's <code>global</code>
                section for JSON alerts; this UI reads <code>alerts.log</code>.</li>
            <li>Use the manager's <code>etc/shared/agent.conf</code> for supported centralized file-integrity,
                rootcheck and log-collection settings; confirm agents receive them.</li>
        </ol>
        <p>Back up configuration, validate it and restart OSSEC through your administrator process.
           The WUI neither edits configuration nor verifies whitelist coverage, manager reloads, or endpoint readiness.</p>
        <p><a href="https://www.ossec.net/docs/docs/manual/ar/ar-windows.html">Windows active response</a> |
           <a href="https://www.ossec.net/docs/docs/manual/agent/agent-configuration.html">Centralized agent configuration</a></p>
    </section>
    <?php if ($inventoryError !== null): ?>
        <p class="red" role="alert"><?php echo os_html($inventoryError); ?></p>
    <?php elseif (!$agents): ?>
        <p>No agents found. The manager is not listed as an agent.</p>
    <?php else: ?>
        <p><?php echo count($agents); ?> agent(s) found in OSSEC's agent-info directory.
           Agent names and addresses are used for draft identification, not OSSEC agent IDs.</p>
    <?php endif; ?>
    <noscript><p class="red">JavaScript is required to manage local drafts.</p></noscript>
    <p id="ar-message" class="ar-message" role="status" aria-live="polite">Draft controls are unavailable until JavaScript loads.</p>

    <div class="ar-grid">
        <section class="ar-card" aria-labelledby="ar-group-title">
            <h2 id="ar-group-title">Machine groups <small>browser drafts</small></h2>
            <form id="ar-group-form">
                <fieldset disabled>
                    <label for="ar-group-select">Existing group</label>
                    <select id="ar-group-select" class="formText">
                        <option value="">New group</option>
                    </select>
                    <label for="ar-group-name">Group name</label>
                    <input id="ar-group-name" class="formText" type="text" maxlength="64" required />
                    <label for="ar-members">Agents in group</label>
                    <select id="ar-members" class="formText" multiple size="7"><?php echo $options; ?></select>
                    <p class="ar-hint">Use Ctrl or Command to select multiple agents. Groups do not configure OSSEC.</p>
                    <div class="ar-actions">
                        <button class="button" type="submit">Save group draft</button>
                        <button class="button" type="button" id="ar-group-delete">Delete group draft</button>
                    </div>
                </fieldset>
            </form>
        </section>

        <section class="ar-card" aria-labelledby="ar-policy-title">
            <h2 id="ar-policy-title">Response policy <small>browser drafts</small></h2>
            <form id="ar-policy-form">
                <fieldset disabled>
                    <label for="ar-target-type">Draft for</label>
                    <select id="ar-target-type" class="formText">
                        <option value="node">Individual agent</option>
                        <option value="group">Machine group</option>
                    </select>
                    <label for="ar-target">Agent or group</label>
                    <select id="ar-target" class="formText" required></select>
                    <label for="ar-desired-state">Desired state <small>(not current state)</small></label>
                    <select id="ar-desired-state" class="formText" required>
                        <option value="">Choose a state</option>
                        <option value="enabled">Enabled</option>
                        <option value="disabled">Disabled</option>
                    </select>
                    <label for="ar-level">Minimum alert level <small>(draft only)</small></label>
                    <select id="ar-level" class="formText" required>
                        <option value="">Choose a level</option>
                        <?php for ($level = 1; $level <= 15; $level++): ?>
                            <option value="<?php echo $level; ?>"><?php echo $level; ?> and higher</option>
                        <?php endfor; ?>
                    </select>
                    <label for="ar-action">Candidate response <small>(verify availability in OSSEC)</small></label>
                    <select id="ar-action" class="formText" required>
                        <option value="">Choose a response</option>
                        <option value="firewall-drop">Firewall drop</option>
                        <option value="host-deny">Host deny</option>
                    </select>
                    <div class="ar-actions">
                        <button class="button" type="submit">Save policy draft</button>
                        <button class="button" type="button" id="ar-policy-delete">Delete policy draft</button>
                    </div>
                    <p id="ar-policy-status" class="ar-hint" aria-live="polite"></p>
                </fieldset>
            </form>
        </section>
    </div>
    <p class="ar-hint">These are independent planning drafts; group and agent drafts do not inherit
       or override one another. Saving here does not enable, disable or configure active response.</p>
    <p><a href="https://www.ossec.net/docs/docs/syntax/head_ossec_config.active-response.html">OSSEC active-response documentation</a></p>
</section>
<script src="js/active-response.js"></script>
