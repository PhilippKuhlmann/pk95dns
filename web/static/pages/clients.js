// Clients: add, edit and delete clients (devices and networks with their own settings), and
// the searches of both tables. The tables come from the server (page_clients.go); a change goes
// through /api/clients and reloads the page part. The searches filter in the browser
// (data-pk-filter of pk95-ui.js) and stand in the address (search, seen).
(() => {
    'use strict';
    const { $, $$, api, busy, fail, clearErrors, swap, toast, confirm, onStart } = window.dns;

    const dialog = () => $('[data-client-dialog]');
    const rowClient = (el) => JSON.parse(el.closest('tr').dataset.client);
    let editing = null; // null: a new client, else the client being edited

    // lines: one entry per line, commas separate as well
    const lines = (text) => String(text || '').split(/[\r\n,]+/).map((v) => v.trim()).filter((v) => v !== '');

    // the options of a client show only where they apply
    function showOwn(form) {
        const el = form.elements;
        $('[data-client-own="settings"]', form).hidden = el.use_global_settings.checked;
        $('[data-client-own="engines"]', form).hidden = !el['safesearch.enabled'].checked;
        $('[data-client-own="services"]', form).hidden = el.use_global_services.checked;
    }

    function open(title, c) {
        const d = dialog();
        const form = $('form', d);
        form.reset();
        clearErrors(form);
        $('#client-dialog-title', d).textContent = title;
        const el = form.elements;
        el.name.value = c.name || '';
        el.ids.value = (c.ids || []).join('\n');
        el.use_global_settings.checked = c.use_global_settings !== false;
        el.filtering_enabled.checked = c.filtering_enabled !== false;
        const ss = c.safesearch || {};
        for (const box of $$('input[name^="safesearch."]', form)) {
            const key = box.name.slice('safesearch.'.length);
            box.checked = key === 'enabled' ? !!ss.enabled : ss[key] !== false; // an engine the client does not name is on
        }
        el.use_global_services.checked = c.use_global_services !== false;
        const blocked = new Set(c.blocked_services || []);
        for (const box of $$('input[name="blocked_services"]', form)) box.checked = blocked.has(box.value);
        showOwn(form);
        delete d.dataset.dirty;
        d.showModal();
        el.name.focus();
    }

    async function save(form, button) {
        clearErrors(form);
        const el = form.elements;
        const safesearch = {};
        for (const box of $$('input[name^="safesearch."]', form)) safesearch[box.name.slice('safesearch.'.length)] = box.checked;
        const boxes = $$('input[name="blocked_services"]', form);
        const body = {
            name: el.name.value.trim(), ids: lines(el.ids.value), use_global_settings: el.use_global_settings.checked,
            filtering_enabled: el.filtering_enabled.checked, safesearch, use_global_services: el.use_global_services.checked,
            // without the list of services the stored ones stay
            blocked_services: boxes.length ? boxes.filter((b) => b.checked).map((b) => b.value) : [...(editing?.blocked_services || [])],
        };
        await busy(button, async () => {
            try {
                if (editing === null) await api('/api/clients', { method: 'POST', body });
                else await api('/api/clients/' + editing.id, { method: 'PUT', body });
                delete dialog().dataset.dirty;
                dialog().close();
                toast('success', 'Gespeichert.');
                swap();
            } catch (e) {
                dialog().dataset.dirty = '1'; // pk95-ui forgot the changes on submit; they are not saved
                // "ids.3" belongs to the text field, "safesearch.google" to the block of SafeSearch
                fail(e, form, (k) => k.replace(/^(ids|safesearch|blocked_services)\..*$/, '$1'));
            }
        });
    }

    async function remove(button) {
        const c = rowClient(button);
        const yes = await confirm({ title: 'Client „' + c.name + '“ löschen?', button: 'Löschen',
            text: c.name + ' wird gelöscht. Für seine Adressen gelten danach die globalen Einstellungen.' });
        if (!yes) return;
        try {
            // body: the API wants application/json on every write (requireJSON), also without content
            await api('/api/clients/' + c.id, { method: 'DELETE', body: {} });
            toast('success', c.name + ' gelöscht.');
            swap();
        } catch (e) { fail(e); }
    }

    // ------------------------------------------------------------------ searches

    // the search of a table into the address, without a new history entry
    function remember(input) {
        const u = new URL(location.href);
        const v = input.value.trim();
        if (v) u.searchParams.set(input.name, v); else u.searchParams.delete(input.name);
        history.replaceState(null, '', u);
    }

    // what the search found: the count in the foot, or the note that nothing matches
    document.addEventListener('pk-filtered', (e) => {
        const panel = e.target.closest('section');
        if (!panel || !panel.closest('[data-clients]')) return;
        const total = e.target.tBodies[0].rows.length;
        const shown = e.detail.shown;
        $('[data-search-none]', panel).hidden = shown > 0;
        $('.pk-tablewrap', panel).hidden = shown === 0;
        const count = $('[data-search-count]', panel);
        count.textContent = shown === total ? count.dataset.searchCount : shown + ' von ' + total;
    });

    // after a load: the search of the address filters again
    onStart(() => {
        for (const input of $$('[data-clients-search]')) {
            if (input.value.trim() !== '') input.dispatchEvent(new Event('input', { bubbles: true }));
        }
    });

    document.addEventListener('input', (e) => {
        const input = e.target.closest?.('[data-clients-search]');
        if (input) remember(input);
        const box = e.target.closest?.('[data-client-toggle]');
        if (box) showOwn(box.form);
    });

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-client-new]'))) {
            editing = null;
            open('Client hinzufügen', { name: el.dataset.name || '', ids: el.dataset.ip ? [el.dataset.ip] : [] });
        } else if ((el = hit('[data-client-edit]'))) {
            editing = rowClient(el);
            open('Client bearbeiten', editing);
        } else if ((el = hit('[data-client-delete]'))) remove(el);
        else if ((el = hit('[data-search-clear]'))) {
            const input = $('[data-clients-search]', el.closest('section'));
            if (input) {
                input.value = '';
                input.dispatchEvent(new Event('input', { bubbles: true }));
                input.focus();
            }
        }
    });

    document.addEventListener('submit', (e) => {
        if (!e.target.matches('[data-client-form]')) return;
        e.preventDefault();
        save(e.target, e.submitter);
    });
})();
