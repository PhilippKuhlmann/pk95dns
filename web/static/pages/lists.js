// Blocklisten: add (with the known lists), edit, switch, update and remove lists. The table
// comes from the server (page_lists.go); this changes the lists through /api/lists and reloads
// the page part. While a list downloads, the page refreshes itself every 2 s (data-refresh).
(() => {
    'use strict';
    const { $, api, busy, fail, clearErrors, swap, toast, confirm } = window.dns;

    const rowList = (el) => JSON.parse(el.closest('tr').dataset.list);
    const dialog = () => $('[data-list-dialog]');
    let editing = null; // null: a new list, else its id

    function open(title, values, withCatalog) {
        const d = dialog();
        const form = $('form', d);
        form.reset();
        clearErrors(form);
        $('#list-dialog-title', d).textContent = title;
        form.elements.name.value = values.name || '';
        form.elements.url.value = values.url || '';
        form.elements.kind.value = values.kind || 'block';
        form.elements.enabled.checked = values.enabled !== false;
        const catalog = $('[data-catalog]', d);
        if (catalog) catalog.hidden = !withCatalog;
        d.querySelectorAll('[data-pick]').forEach((b) => b.setAttribute('aria-pressed', 'false'));
        delete d.dataset.dirty;
        d.showModal();
        form.elements.name.focus();
    }

    async function save(form, button) {
        clearErrors(form);
        const body = { name: form.elements.name.value.trim(), url: form.elements.url.value.trim(), kind: form.elements.kind.value,
            enabled: form.elements.enabled.checked };
        await busy(button, async () => {
            try {
                if (editing === null) await api('/api/lists', { method: 'POST', body });
                else await api('/api/lists/' + editing, { method: 'PUT', body });
                delete dialog().dataset.dirty;
                dialog().close();
                toast('success', body.enabled ? 'Gespeichert. Die Liste wird geladen.' : 'Gespeichert.');
                swap();
            } catch (e) { fail(e, form); }
        });
    }

    async function toggle(sw) {
        const l = rowList(sw);
        const enabled = sw.getAttribute('aria-checked') === 'true';
        try {
            await api('/api/lists/' + l.id, { method: 'PUT', body: { name: l.name, url: l.url, kind: l.kind, enabled } });
            toast('success', l.name + (enabled ? ' ist aktiv.' : ' ist aus.'));
        } catch (e) {
            sw.setAttribute('aria-checked', String(!enabled)); // refused: back to what is stored
            fail(e);
        }
        swap();
    }

    async function refresh(button, id) {
        await busy(button, async () => {
            try {
                await api(id ? '/api/lists/' + id + '/refresh' : '/api/lists/refresh', { method: 'POST' });
                toast('success', id ? 'Die Liste wird neu geladen.' : 'Alle aktiven Listen werden neu geladen.');
                swap();
            } catch (e) { fail(e); }
        });
    }

    async function remove(button) {
        const l = rowList(button);
        const yes = await confirm({ title: 'Liste „' + l.name + '“ entfernen?', button: 'Entfernen',
            text: 'Die Liste wird entfernt. Ihre Regeln gelten danach nicht mehr.' });
        if (!yes) return;
        try {
            await api('/api/lists/' + l.id, { method: 'DELETE' });
            toast('success', l.name + ' entfernt.');
            swap();
        } catch (e) { fail(e); }
    }

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-list-new]'))) {
            editing = null;
            open('Liste hinzufügen', { kind: el.dataset.listNew }, true);
        } else if ((el = hit('[data-list-edit]'))) {
            const l = rowList(el);
            editing = l.id;
            open('Liste bearbeiten', l, false);
        } else if ((el = hit('[data-pick]'))) {
            const c = JSON.parse(el.dataset.pick);
            const form = $('[data-list-form]');
            form.elements.name.value = c.name;
            form.elements.url.value = c.url;
            form.elements.kind.value = c.kind;
            form.elements.enabled.checked = true;
            clearErrors(form);
            el.closest('[data-catalog]').querySelectorAll('[data-pick]').forEach((b) => b.setAttribute('aria-pressed', String(b === el)));
            dialog().dataset.dirty = '1';
        } else if ((el = hit('[data-list-refresh]'))) refresh(el, rowList(el).id);
        else if ((el = hit('[data-refresh-all]'))) refresh(el, 0);
        else if ((el = hit('[data-list-delete]'))) remove(el);
    });

    document.addEventListener('pk-change', (e) => {
        const sw = e.target.closest?.('[data-list-toggle]');
        if (sw) toggle(sw);
    });

    document.addEventListener('submit', (e) => {
        if (!e.target.matches('[data-list-form]')) return;
        e.preventDefault();
        save(e.target, e.submitter);
    });
})();
