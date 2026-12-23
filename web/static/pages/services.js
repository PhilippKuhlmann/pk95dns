// Dienste: the check boxes of all groups are one form; "Alle"/"Keinen" switch a group, "Speichern"
// replaces the stored selection through PUT /api/services. The save bar counts the selection and
// says when it differs from the stored one (data-saved).
(() => {
    'use strict';
    const { $, $$, api, busy, fail, clearErrors, saved, toast, onStart } = window.dns;

    const count = (n) => (n === 0 ? 'Kein Dienst ausgewählt' : n === 1 ? '1 Dienst ausgewählt' : n + ' Dienste ausgewählt');
    const chosen = (form) => $$('input[name="blocked"]:checked', form).map((i) => i.value);
    const same = (a, b) => a.length === b.length && [...a].sort().join('\n') === [...b].sort().join('\n');

    // update: the counts of the groups, their buttons and the save bar
    function update(form) {
        for (const group of $$('[data-group]', form)) {
            const boxes = $$('input[name="blocked"]', group);
            const on = boxes.filter((b) => b.checked).length;
            const all = on === boxes.length;
            $('[data-group-count]', group).textContent = on + ' von ' + boxes.length + ' gesperrt';
            const button = $('[data-group-toggle]', group);
            const label = button.dataset.label;
            button.textContent = all ? 'Keinen' : 'Alle';
            button.setAttribute('aria-label', all ? 'Keinen Dienst in ' + label + ' sperren' : 'Alle Dienste in ' + label + ' sperren');
        }
        const now = chosen(form);
        const changed = !same(now, JSON.parse(form.dataset.saved || '[]'));
        if (!changed) saved(form); // back to the stored selection: nothing to keep
        $('[data-services-count]', form).textContent = count(now.length) + (changed ? ' · nicht gespeichert' : '');
    }

    function toggleGroup(button) {
        const form = button.form;
        const boxes = $$('input[name="blocked"]', button.closest('[data-group]'));
        const all = boxes.every((b) => b.checked);
        boxes.forEach((b) => { b.checked = !all; });
        form.dataset.dirty = '1';
        update(form);
    }

    async function save(form, button) {
        clearErrors(form);
        await busy(button, async () => {
            try {
                const v = await api('/api/services', { method: 'PUT', body: { blocked: chosen(form) } });
                const blocked = v?.blocked || [];
                $$('input[name="blocked"]', form).forEach((b) => { b.checked = blocked.includes(b.value); });
                form.dataset.saved = JSON.stringify(blocked);
                saved(form);
                update(form);
                const n = blocked.length;
                toast('success', n === 0 ? 'Keine Dienste blockiert.' : n === 1 ? '1 Dienst blockiert.' : n + ' Dienste blockiert.');
            } catch (e) { fail(e, form, (k) => k.replace(/^blocked\..*$/, 'blocked')); }
        });
    }

    document.addEventListener('change', (e) => {
        const form = e.target.closest?.('[data-services-form]');
        if (form && e.target.name === 'blocked') update(form);
    });

    document.addEventListener('click', (e) => {
        const button = e.target.closest?.('[data-group-toggle]');
        if (button) toggleGroup(button);
    });

    document.addEventListener('submit', (e) => {
        if (!e.target.matches?.('[data-services-form]')) return;
        e.preventDefault();
        save(e.target, e.submitter);
    });

    onStart(() => $$('[data-services-form]').forEach(update));
})();
