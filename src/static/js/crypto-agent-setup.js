(() => {
    const agent = window.cpqaCryptoAgent;
    if (!agent) return;
    const check = document.getElementById('crypto-agent-check');
    const enroll = document.getElementById('btn-add-pqc-key');
    const extension = document.getElementById('crypto-agent-extension');
    const downloads = document.getElementById('crypto-agent-downloads');
    const status = document.getElementById('crypto-agent-status');
    const platformSelect = document.getElementById('agent-platform');
    const switchDialog = document.getElementById('agent-switch-dialog');
    const switchConfirm = document.getElementById('agent-switch-confirm');
    const setupToggle = document.getElementById('agent-setup-toggle');
    const setupInstructions = document.getElementById('agent-setup-instructions');
    const bundledSetup = downloads?.dataset.bundledSetup === 'true';
    if (agent.extensionUrl) extension.href = agent.extensionUrl;
    setupToggle?.addEventListener('click', () => {
        const open = setupInstructions.hidden;
        setupInstructions.hidden = !open;
        setupToggle.setAttribute('aria-expanded', String(open));
    });

    function selectPackage(target) {
        downloads?.querySelectorAll('[data-agent-target]').forEach(item => {
            item.hidden = item.dataset.agentTarget !== target;
        });
        setupInstructions?.querySelectorAll('[data-agent-instructions]').forEach(item => {
            item.hidden = item.dataset.agentInstructions !== target;
        });
    }
    platformSelect?.addEventListener('change', () => selectPackage(platformSelect.value));

    async function suggestPackage() {
        const hints = await navigator.userAgentData?.getHighEntropyValues(['architecture', 'platform']).catch(() => null);
        const platform = hints?.platform || navigator.userAgentData?.platform || navigator.platform || '';
        const architecture = hints?.architecture;
        let target;
        if (/windows|^win/i.test(platform) && architecture !== 'arm') target = 'windows-x86_64';
        if (/linux/i.test(platform) && !/android/i.test(navigator.userAgent) && architecture !== 'arm') {
            target = 'linux-x86_64';
        }
        if (/mac/i.test(platform) && architecture) target = architecture === 'arm' ? 'macos-arm64' : 'macos-x86_64';
        if (!target) return;
        const preferred = downloads.querySelector(`[data-agent-target="${target}"]`);
        if (preferred) {
            platformSelect.value = target;
            selectPackage(target);
        }
    }

    function display(state, version) {
        extension.hidden = bundledSetup || !agent.extensionUrl
            || !['extension_unreachable', 'extension_outdated'].includes(state);
        if (['ready', 'key_unavailable', 'enrollment_required', 'migration_required'].includes(state)) {
            enroll.hidden = ['ready', 'key_unavailable'].includes(state);
            enroll.textContent = state === 'migration_required' ? 'Switch to Crypto Agent' : 'Create with agent';
        }
        const messages = {
            ready: `Crypto Agent ${version} is ready to sign on this device.`,
            enrollment_required: `Crypto Agent ${version} is connected. Choose Create with agent below to set up signing.`,
            migration_required: 'Your current key uses passkey signing. Choose how to switch to Crypto Agent.',
            key_unavailable: 'Your signing key belongs to another device or is missing here. Use the device where it was registered.',
            extension_unconfigured: 'Your administrator has not configured the Crypto Agent browser extension.',
            extension_unreachable: agent.isSafari
                ? 'Install the macOS package. In Safari, allow unsigned extensions, enable CPQA, and allow access to this site.'
                : bundledSetup
                    ? 'Run setup from the ZIP and load the installed extension folder in your Chromium browser.'
                    : 'Install or enable the CPQA extension in your Chromium browser, then check again.',
            extension_outdated: 'Update the browser extension, then check again.',
            agent_outdated: 'Update Crypto Agent, then check again.',
            host_unreachable: 'The browser extension responded, but could not open Crypto Agent. Install or repair the agent, then check again.',
            invalid_installation: 'Crypto Agent could not read its installation configuration. Install the package again.',
            upstream_library_unavailable: 'Crypto Agent could not load its cryptographic library. Install the package again.',
            upstream_abi_unavailable: 'The installed cryptographic library is incompatible. Install the package again.',
            local_key_store_unavailable: 'Unlock your system credential store, then check again.',
            server_rejected_request: 'CPQA could not complete the request. Check your session and try again.',
            enrollment_expired: 'The registration request expired. Try registering again.',
            agent_timeout: 'Crypto Agent timed out. Check for a system credential prompt, then try again.',
        };
        status.textContent = agent.verificationMessage(state) || messages[state]
            || 'Crypto Agent could not complete this request. Check the installation settings.';
    }

    async function update(register) {
        if (check.disabled) return;
        check.disabled = enroll.disabled = true;
        status.textContent = register ? 'Confirm device registration in the system prompt…' : 'Checking Crypto Agent…';
        try {
            if (register) {
                const current = await agent.inspect();
                if (current.state === 'migration_required') {
                    display(current.state, current.version);
                    switchDialog.showModal();
                    return;
                }
                if (current.state !== 'enrollment_required') {
                    display(current.state, current.version);
                    return;
                }
                await agent.enroll();
            }
            const result = await agent.inspect();
            display(result.state, result.version);
            if (register && result.state === 'ready') {
                status.textContent = 'Signing device registered. Confirm each signature in the system prompt.';
                window.loadKeys?.();
            }
        } catch (error) {
            const wasVisible = !enroll.hidden;
            display(error.code);
            if (register && wasVisible) enroll.hidden = false;
        } finally {
            check.disabled = enroll.disabled = false;
        }
    }
    check.addEventListener('click', () => update(false));
    enroll.addEventListener('click', () => update(true));
    switchConfirm.addEventListener('click', async () => {
        const keep = switchDialog.querySelector('input[name="agent-key-choice"]:checked').value === 'keep';
        switchConfirm.disabled = true;
        switchDialog.close();
        status.textContent = keep ? 'Unlock your existing key, then confirm the move in the system prompt…'
            : 'Confirm the new agent key in the system prompt…';
        try {
            if (keep) await agent.transferExistingKey();
            else await agent.enroll(true);
            const result = await agent.inspect();
            display(result.state, result.version);
            window.loadKeys?.();
        } catch (error) {
            status.textContent = agent.verificationMessage(error.code) || error.message;
        } finally {
            switchConfirm.disabled = false;
        }
    });
    suggestPackage().catch(() => {});
})();
