'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

class Element {
    constructor(tag) {
        this.tag = tag;
        this.options = [];
        this.events = {};
        this.textContent = '';
        this._value = '';
        this.selected = false;
        this.disabled = false;
        this.dataset = {};
        this.classList = { toggle() {} };
    }
    get value() {
        if (this.tag === 'select') {
            const selected = this.options.find(option => option.selected);
            return selected ? selected.value : '';
        }
        return this._value;
    }
    set value(value) {
        if (this.tag === 'select') {
            this.options.forEach(option => { option.selected = option.value === value; });
        } else {
            this._value = value;
        }
    }
    get selectedOptions() {
        return this.options.filter(option => option.selected);
    }
    appendChild(option) {
        this.options.push(option);
    }
    replaceChildren() {
        this.options = [];
    }
    querySelector(selector) {
        assert.equal(selector, 'fieldset');
        return this.fieldset;
    }
    addEventListener(type, handler) {
        this.events[type] = handler;
    }
    trigger(type) {
        this.events[type]({ preventDefault() {} });
    }
}

const source = fs.readFileSync(path.join(__dirname, '../js/active-response.js'), 'utf8');
const storage = new Map();
const agentId = 'a'.repeat(64);

function openPage(failWrite = false) {
    const ids = [
        'active-response', 'ar-message', 'ar-group-form', 'ar-group-select', 'ar-group-name',
        'ar-members', 'ar-policy-form', 'ar-target-type', 'ar-target', 'ar-desired-state',
        'ar-level', 'ar-action', 'ar-policy-status', 'ar-group-delete', 'ar-policy-delete'
    ];
    const selects = new Set(['ar-group-select', 'ar-members', 'ar-target-type', 'ar-target',
        'ar-desired-state', 'ar-level', 'ar-action']);
    const elements = Object.fromEntries(ids.map(id => [id, new Element(selects.has(id) ? 'select' : 'element')]));
    elements['active-response'].dataset.storageKey = 'test-drafts';
    for (const id of ['ar-group-form', 'ar-policy-form']) {
        elements[id].fieldset = new Element('fieldset');
        elements[id].fieldset.disabled = true;
    }
    function addOption(id, value, label) {
        const option = new Element('option');
        option.value = value;
        option.textContent = label;
        elements[id].appendChild(option);
    }
    addOption('ar-members', agentId, 'Test agent');
    for (const [id, values] of Object.entries({
        'ar-target-type': ['node', 'group'],
        'ar-desired-state': ['', 'enabled', 'disabled'],
        'ar-level': ['', '8'],
        'ar-action': ['', 'firewall-drop', 'host-deny']
    })) {
        values.forEach(value => addOption(id, value, value));
        elements[id].value = values[0];
    }

    const context = vm.createContext({
        document: {
            getElementById: id => elements[id],
            createElement: tag => new Element(tag)
        },
        window: { addEventListener() {} },
        localStorage: {
            getItem: key => storage.has(key) ? storage.get(key) : null,
            setItem: (key, value) => {
                if (failWrite) throw new Error('Storage unavailable');
                storage.set(key, value);
            }
        },
        confirm: () => true
    });
    // Match the legacy Prototype.js overrides that affect draft persistence.
    vm.runInContext(`
        Array.from = function(items) {
            var result = [];
            for (var i = 0; i < items.length; i++) result.push(items[i]);
            return result;
        };
        Array.prototype.toJSON = function() { return 'legacy array JSON'; };
    `, context);
    vm.runInContext(source, context);
    return elements;
}

let page = openPage();
page['ar-target'].value = agentId;
page['ar-target'].trigger('change');
page['ar-desired-state'].value = 'disabled';
page['ar-level'].value = '8';
page['ar-action'].value = 'firewall-drop';
page['ar-policy-form'].trigger('submit');
assert.match(page['ar-message'].textContent, /not applied to OSSEC/);

page['ar-group-name'].value = 'Production';
page['ar-members'].options[0].selected = true;
page['ar-group-form'].trigger('submit');
let saved = JSON.parse(storage.get('test-drafts'));
assert.deepEqual(saved.groups[0].members, [agentId]);
assert.equal(saved.policies[0].state, 'disabled');

page = openPage();
page['ar-target'].value = agentId;
page['ar-target'].trigger('change');
assert.equal(page['ar-desired-state'].value, 'disabled');
assert.equal(page['ar-level'].value, '8');
page['ar-group-select'].value = saved.groups[0].id;
page['ar-group-select'].trigger('change');
assert.equal(page['ar-members'].selectedOptions.length, 1);
page['ar-group-delete'].trigger('click');
saved = JSON.parse(storage.get('test-drafts'));
assert.equal(saved.groups.length, 0);
assert.equal(saved.policies.length, 1);

storage.set('test-drafts', '{invalid');
page = openPage();
assert.equal(page['ar-group-form'].fieldset.disabled, true);
assert.match(page['ar-message'].textContent, /Unable to load browser drafts/);

storage.clear();
page = openPage(true);
page['ar-group-name'].value = 'Production';
page['ar-members'].options[0].selected = true;
page['ar-group-form'].trigger('submit');
assert.match(page['ar-message'].textContent, /Unable to save browser drafts/);
assert.equal(storage.size, 0);
console.log('Active response draft checks passed.');
