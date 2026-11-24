const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

function setup(state) {
    const nodes = new Map();
    const calls = { enroll: 0, refresh: 0, dialog: 0 };
    function node(id) {
        if (!nodes.has(id)) nodes.set(id, {
            hidden: false, disabled: false, dataset: {}, listeners: {},
            addEventListener(event, handler) { this.listeners[event] = handler; },
            showModal() { calls.dialog++; },
        });
        return nodes.get(id);
    }
    const agent = {
        async inspect() { return { state, version: '0.4.0' }; },
        async enroll() { calls.enroll++; state = 'ready'; },
        verificationMessage() {},
    };
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../src/static/js/crypto-agent-setup.js'), 'utf8'), {
        window: { cpqaCryptoAgent: agent, loadKeys() { calls.refresh++; } },
        document: { getElementById: node }, navigator: {},
    });
    return { node, calls };
}

test('the signing card button registers through agent and refreshes keys', async () => {
    const { node, calls } = setup('enrollment_required');
    await node('btn-add-pqc-key').listeners.click();
    assert.equal(calls.enroll, 1);
    assert.equal(calls.refresh, 1);
    assert.equal(node('btn-add-pqc-key').hidden, true);
    assert.equal(node('btn-add-pqc-key').disabled, false);
});

test('connection check does not register a key', async () => {
    const { node, calls } = setup('enrollment_required');
    await node('crypto-agent-check').listeners.click();
    assert.equal(calls.enroll, 0);
    assert.equal(node('btn-add-pqc-key').hidden, false);
});

test('existing passkey key opens migration choices without creating another key', async () => {
    const { node, calls } = setup('migration_required');
    await node('btn-add-pqc-key').listeners.click();
    assert.equal(calls.enroll, 0);
    assert.equal(calls.dialog, 1);
});

test('an existing agent key cannot be registered again', async () => {
    const { node, calls } = setup('ready');
    await node('btn-add-pqc-key').listeners.click();
    assert.equal(calls.enroll, 0);
    assert.equal(node('btn-add-pqc-key').hidden, true);
});
