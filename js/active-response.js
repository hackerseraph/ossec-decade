(function () {
    'use strict';

    var root = document.getElementById('active-response');
    var message = document.getElementById('ar-message');
    var groupForm = document.getElementById('ar-group-form');
    var groupSelect = document.getElementById('ar-group-select');
    var groupName = document.getElementById('ar-group-name');
    var members = document.getElementById('ar-members');
    var policyForm = document.getElementById('ar-policy-form');
    var targetType = document.getElementById('ar-target-type');
    var target = document.getElementById('ar-target');
    var desiredState = document.getElementById('ar-desired-state');
    var level = document.getElementById('ar-level');
    var action = document.getElementById('ar-action');
    var policyStatus = document.getElementById('ar-policy-status');
    var storageKey = root.dataset.storageKey;
    var agents = Array.from(members.options).map(function (option) {
        return { id: option.value, label: option.textContent };
    });
    var state;

    function notify(text, error) {
        message.textContent = text;
        message.classList.toggle('red', !!error);
    }

    function option(select, value, label) {
        var element = document.createElement('option');
        element.value = value;
        element.textContent = label;
        select.appendChild(element);
    }

    function validState(data) {
        if (!data || data.version !== 1 || !Array.isArray(data.groups) || !Array.isArray(data.policies)) return false;
        if (data.groups.length > 200 || data.policies.length > 5000) return false;
        var groupIds = new Set();
        var groupNames = new Set();
        var policyKeys = new Set();
        return data.groups.every(function (group) {
            if (!group || typeof group.id !== 'string' || !/^group-[0-9]+$/.test(group.id) ||
                typeof group.name !== 'string' || !group.name.trim() || group.name.length > 64 ||
                /[\x00-\x1f\x7f]/.test(group.name) || !Array.isArray(group.members) ||
                group.members.length > 5000 || groupIds.has(group.id) || groupNames.has(group.name.toLowerCase())) return false;
            groupIds.add(group.id);
            groupNames.add(group.name.toLowerCase());
            return group.members.every(function (id) { return typeof id === 'string' && /^[a-f0-9]{64}$/.test(id); }) &&
                new Set(group.members).size === group.members.length;
        }) && data.policies.every(function (policy) {
            if (!policy || (policy.kind !== 'node' && policy.kind !== 'group') ||
                typeof policy.target !== 'string' ||
                (policy.kind === 'node' ? !/^[a-f0-9]{64}$/.test(policy.target) : !groupIds.has(policy.target)) ||
                !['enabled', 'disabled'].includes(policy.state) ||
                !Number.isInteger(policy.level) || policy.level < 1 || policy.level > 15 ||
                !['firewall-drop', 'host-deny'].includes(policy.action)) return false;
            var key = policy.kind + ':' + policy.target;
            if (policyKeys.has(key)) return false;
            policyKeys.add(key);
            return true;
        });
    }

    function serialize(data) {
        // Prototype.js adds Array#toJSON, which otherwise turns arrays into strings.
        return JSON.stringify(data, function (key, value) {
            return Array.isArray(this[key]) ? this[key].slice() : value;
        });
    }

    function copyState() {
        return JSON.parse(serialize(state));
    }

    function save(next, success) {
        if (!validState(next)) {
            notify('Draft limit or validation error. Nothing was saved.', true);
            return false;
        }
        try {
            localStorage.setItem(storageKey, serialize(next));
        } catch (error) {
            notify('Unable to save browser drafts: ' + error.message, true);
            return false;
        }
        state = next;
        notify(success + ' Stored in this browser only; not applied to OSSEC.', false);
        return true;
    }

    function selectedGroup() {
        return state.groups.find(function (group) { return group.id === groupSelect.value; });
    }

    function renderGroups(selectedId) {
        groupSelect.replaceChildren();
        option(groupSelect, '', 'New group');
        state.groups.forEach(function (group) { option(groupSelect, group.id, group.name); });
        groupSelect.value = selectedId || '';
    }

    function renderMembers(group) {
        members.replaceChildren();
        agents.forEach(function (agent) { option(members, agent.id, agent.label); });
        if (group) {
            group.members.forEach(function (id) {
                if (!agents.some(function (agent) { return agent.id === id; })) {
                    option(members, id, 'Unavailable agent (' + id.slice(0, 12) + ')');
                }
            });
        }
        Array.from(members.options).forEach(function (entry) {
            entry.selected = !!group && group.members.includes(entry.value);
        });
    }

    function renderPolicy() {
        var policy = state.policies.find(function (entry) {
            return entry.kind === targetType.value && entry.target === target.value;
        });
        desiredState.value = policy ? policy.state : '';
        level.value = policy ? String(policy.level) : '';
        action.value = policy ? policy.action : '';
        policyStatus.textContent = policy
            ? 'A local draft exists for this target. It is not applied.'
            : 'No local draft for this target. The actual OSSEC state is unknown.';
    }

    function renderTargets(selectedId) {
        target.replaceChildren();
        option(target, '', targetType.value === 'node' ? 'Choose an agent' : 'Choose a group');
        var items = targetType.value === 'node' ? agents : state.groups;
        items.forEach(function (item) { option(target, item.id, item.label || item.name); });
        target.value = selectedId || '';
        renderPolicy();
    }

    try {
        var raw = localStorage.getItem(storageKey);
        state = raw === null ? { version: 1, groups: [], policies: [] } : JSON.parse(raw);
        if (!validState(state)) throw new Error('Stored drafts have an invalid format.');
    } catch (error) {
        notify('Unable to load browser drafts; editing is disabled. ' + error.message, true);
        return;
    }

    renderGroups();
    renderMembers();
    renderTargets();
    groupForm.querySelector('fieldset').disabled = false;
    policyForm.querySelector('fieldset').disabled = false;
    notify('Draft controls ready. Nothing is applied to OSSEC.', false);

    groupSelect.addEventListener('change', function () {
        var group = selectedGroup();
        groupName.value = group ? group.name : '';
        renderMembers(group);
    });

    groupForm.addEventListener('submit', function (event) {
        event.preventDefault();
        var name = groupName.value.trim();
        var selected = Array.from(members.selectedOptions).map(function (entry) { return entry.value; });
        var current = selectedGroup();
        if (!name || name.length > 64 || /[\x00-\x1f\x7f]/.test(name) || selected.length === 0) {
            notify('Enter a group name and select at least one agent.', true);
            return;
        }
        if (state.groups.some(function (group) {
            return group.name.toLowerCase() === name.toLowerCase() && (!current || group.id !== current.id);
        })) {
            notify('A group with that name already exists.', true);
            return;
        }
        var next = copyState();
        var id = current ? current.id : 'group-' + Date.now();
        while (!current && next.groups.some(function (group) { return group.id === id; })) {
            id = 'group-' + (Number(id.slice(6)) + 1);
        }
        var replacement = { id: id, name: name, members: selected };
        var index = next.groups.findIndex(function (group) { return group.id === id; });
        if (index < 0) next.groups.push(replacement);
        else next.groups[index] = replacement;
        if (save(next, 'Group draft saved.')) {
            renderGroups(id);
            renderMembers(selectedGroup());
            renderTargets(target.value);
        }
    });

    document.getElementById('ar-group-delete').addEventListener('click', function () {
        var group = selectedGroup();
        if (!group) {
            notify('Select a group draft to delete.', true);
            return;
        }
        if (!confirm('Delete this browser-only group draft and its policy draft?')) return;
        var next = copyState();
        next.groups = next.groups.filter(function (entry) { return entry.id !== group.id; });
        next.policies = next.policies.filter(function (entry) { return entry.kind !== 'group' || entry.target !== group.id; });
        if (save(next, 'Group draft deleted.')) {
            renderGroups();
            groupName.value = '';
            renderMembers();
            renderTargets();
        }
    });

    targetType.addEventListener('change', function () { renderTargets(); });
    target.addEventListener('change', renderPolicy);
    policyForm.addEventListener('submit', function (event) {
        event.preventDefault();
        if (!target.value || !desiredState.value || !level.value || !action.value) {
            notify('Choose a target, desired state, alert level and response.', true);
            return;
        }
        var next = copyState();
        next.policies = next.policies.filter(function (entry) {
            return entry.kind !== targetType.value || entry.target !== target.value;
        });
        next.policies.push({
            kind: targetType.value, target: target.value, state: desiredState.value,
            level: Number(level.value), action: action.value
        });
        if (save(next, 'Policy draft saved.')) renderPolicy();
    });

    document.getElementById('ar-policy-delete').addEventListener('click', function () {
        if (!target.value) {
            notify('Select a target with a policy draft to delete.', true);
            return;
        }
        var next = copyState();
        var previousCount = next.policies.length;
        next.policies = next.policies.filter(function (entry) {
            return entry.kind !== targetType.value || entry.target !== target.value;
        });
        if (next.policies.length === previousCount) {
            notify('There is no policy draft for this target.', true);
            return;
        }
        if (save(next, 'Policy draft deleted.')) renderPolicy();
    });

    window.addEventListener('storage', function (event) {
        if (event.key === storageKey || event.key === null) {
            groupForm.querySelector('fieldset').disabled = true;
            policyForm.querySelector('fieldset').disabled = true;
            notify('Drafts changed in another tab. Reload this page before editing.', true);
        }
    });
}());
