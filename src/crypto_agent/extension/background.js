/* Origin and the extension identity are provisioned with the deployment. */
import { origin, safari } from './deployment.js';

const protocol = 'cpqa-crypto/v1';
const host = 'com.cpqa.crypto_agent';
const runtime = safari ? globalThis.browser.runtime : globalThis.chrome.runtime;

function validCommand(command) {
    if (!command || typeof command !== 'object') return false;
    const fields = Object.keys(command).sort().join(',');
    switch (command.operation) {
        case 'get_capabilities':
            return fields === 'device_id,operation,user_id'
                && Number.isSafeInteger(command.user_id) && command.user_id > 0
                && (command.device_id === null || /^[0-9a-f-]{36}$/.test(command.device_id));
        case 'enroll_signing_key':
        case 'sign_document':
            return fields === 'operation,payload'
                && typeof command.payload === 'string' && command.payload.length <= 4096;
        case 'import_signing_key':
            return fields === 'operation,payload,public_key,secret_key'
                && typeof command.payload === 'string' && command.payload.length <= 4096
                && typeof command.public_key === 'string' && command.public_key.length === 3456
                && typeof command.secret_key === 'string' && command.secret_key.length === 6528;
        default:
            return false;
    }
}

const requests = safari ? runtime.onMessage : runtime.onMessageExternal;
requests.addListener((message, sender, reply) => {
    if (!sender.url || sender.frameId !== 0) return false;
    if (safari && sender.id !== runtime.id) return false;
    let siteOrigin;
    try {
        const site = new URL(sender.url);
        siteOrigin = site.origin;
        if (site.protocol !== 'https:' || (origin && siteOrigin !== origin)) return false;
        if ((!safari || sender.origin !== undefined) && sender.origin !== siteOrigin) return false;
    } catch {
        return false;
    }
    if (message?.protocol === protocol && message.command?.operation === 'probe_extension') {
        reply({ ok: true, result: { protocol } });
        return false;
    }
    if (message?.protocol !== protocol || !validCommand(message.command)) {
        reply({ ok: false, code: 'invalid_request' });
        return false;
    }
    // Universal packages derive the caller from browser metadata. The native
    // agent enforces the exact origin written by setup; page input cannot pick it.
    runtime.sendNativeMessage(host, { protocol, origin: siteOrigin, command: message.command }, response => {
        if (runtime.lastError || !response) {
            reply({ ok: false, code: 'host_unreachable' });
            return;
        }
        reply(response);
    });
    return true;
});
