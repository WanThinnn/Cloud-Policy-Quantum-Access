const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

function element() {
    const classes = new Set(['hidden']);
    return { textContent: '', disabled: false, classList: {
        add: value => classes.add(value), remove: value => classes.delete(value),
        toggle: (value, condition) => condition ? classes.add(value) : classes.delete(value),
        contains: value => classes.has(value)
    }, focus() { this.focused = true; }, addEventListener(type, callback) { this[type] = callback; } };
}

async function testSave() {
    const html = fs.readFileSync('src/templates/admin/user_types.html', 'utf8');
    const handler = html.slice(html.indexOf('    // Form submit'), html.indexOf('    // Init with permission check'));
    const form = element(), save = element(), error = element(), modal = element();
    Object.assign(form, { code: {value: 'soc_analyst'}, name: {value: 'SOC Analyst'}, description: {value: ''},
        is_active: {checked: true}, querySelector: () => save });
    const elements = {'user-type-form': form, 'user-type-error': error, modal};
    let calls = [], fail = false, refreshed = 0;
    const context = vm.createContext({document: {getElementById: id => elements[id]}, editingId: null,
        API_BASE: '/api/admin/user-types/', headers: {}, showAlert() {}, loadUserTypes() {},
        window: {refreshCoverCryptStatus() { refreshed++; }},
        fetch: async (url, options) => { calls.push({url, options}); return {ok: !fail, status: fail ? 400 : 201,
            json: async () => fail ? {code: ['Already exists.']} : {id: 1}}; }
    });
    vm.runInContext(handler, context);
    await form.submit({preventDefault() {}, target: form});
    assert.equal(calls.length, 1);
    assert.equal(JSON.parse(calls[0].options.body).code, 'soc_analyst');
    assert.equal('permissions' in JSON.parse(calls[0].options.body), false);
    assert.equal(refreshed, 1);
    assert.equal(save.disabled, false);
    fail = true;
    await form.submit({preventDefault() {}, target: form});
    assert.match(error.textContent, /Already exists/);
    assert.equal(error.classList.contains('hidden'), false);
    assert.equal(error.focused, true);
}

async function testExplicitGrowthOnly() {
    const elements = Object.fromEntries(['covercrypt-sync', 'covercrypt-sync-button', 'covercrypt-sync-message'].map(id => [id, element()]));
    const calls = [], timers = [];
    let running = false;
    const context = vm.createContext({document: {cookie: 'csrftoken=fixture', getElementById: id => elements[id]},
        window: {addEventListener() {}}, setTimeout: callback => {timers.push(callback); return timers.length;}, clearTimeout() {},
        fetch: async (url, options={}) => {
            calls.push(options.method || 'GET');
            if (options.method === 'POST') running = true;
            return {ok: true, json: async () => ({enabled: true, pending: true, running,
                message: running ? 'Applying saved attribute definitions and values…' : 'Saved changes pending.'})};
        }
    });
    vm.runInContext(fs.readFileSync('src/static/js/covercrypt-sync.js', 'utf8'), context);
    await new Promise(resolve => setImmediate(resolve));
    await context.window.refreshCoverCryptStatus();
    assert.deepEqual(calls, ['GET', 'GET']);
    assert.equal(elements['covercrypt-sync'].classList.contains('hidden'), false);
    await elements['covercrypt-sync-button'].click();
    assert.deepEqual(calls, ['GET', 'GET', 'POST']);
    assert.equal(elements['covercrypt-sync-button'].disabled, true);
    assert.ok(timers.length > 0, 'running job must be polled');
}

(async () => { await testSave(); await testExplicitGrowthOnly(); console.log('Save errors and explicit attribute synchronization: OK'); })()
    .catch(error => { console.error(error); process.exitCode = 1; });
