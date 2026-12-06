/* Attribute saves never trigger growth; the operator applies a completed batch. */
(() => {
    const panel = document.getElementById('covercrypt-sync');
    if (!panel) return;
    const button = document.getElementById('covercrypt-sync-button');
    const message = document.getElementById('covercrypt-sync-message');
    const endpoint = '/api/admin/covercrypt/catalog-sync/';
    let pending = false;
    let busy = false;
    let pollTimer;
    function render(data) {
        pending = Boolean(data.enabled && data.pending);
        busy = Boolean(data.running);
        panel.classList.toggle('hidden', !data.enabled || (!pending && !data.message));
        button.classList.toggle('hidden', !pending);
        button.disabled = busy;
        message.textContent = data.message || '';
        clearTimeout(pollTimer);
        if (busy) pollTimer = setTimeout(refresh, 3000);
    }
    async function refresh() {
        try {
            const response = await fetch(endpoint, { credentials: 'same-origin', cache: 'no-store' });
            if (!response.ok) return; // Existing endpoint permissions control visibility.
            const data = await response.json();
            render(data);
        } catch (_) {
            if (pending) message.textContent = 'Attribute synchronization status could not be checked. Your saved changes still need verification.';
            if (busy) pollTimer = setTimeout(refresh, 5000);
        }
    }
    button.addEventListener('click', async () => {
        if (busy) return;
        busy = true;
        button.disabled = true;
        message.textContent = 'Applying saved attribute definitions and values to CoverCrypt…';
        try {
            const csrf = document.cookie.split('; ').find(value => value.startsWith('csrftoken='));
            const response = await fetch(endpoint, {
                method: 'POST', credentials: 'same-origin',
                headers: { 'X-CSRFToken': csrf ? decodeURIComponent(csrf.slice('csrftoken='.length)) : '' }
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.message || 'Attribute synchronization could not start. Please retry.');
            render(data);
        } catch (_) {
            pending = true;
            busy = false;
            message.textContent = 'The response was interrupted. Recheck status before retrying attribute synchronization.';
            refresh();
        } finally {
            button.disabled = busy;
        }
    });
    // Saving a form only refreshes the warning; growth needs the button.
    window.refreshCoverCryptStatus = refresh;
    window.addEventListener('beforeunload', event => {
        if (pending && !busy) { event.preventDefault(); event.returnValue = ''; }
    });
    window.addEventListener('focus', refresh);
    refresh();
})();
