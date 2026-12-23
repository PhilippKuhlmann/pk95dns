// Einstellungen: each form [data-form] saves only its own keys through PUT /api/settings (the field
// names are the API's keys), then reloads the page part; unsaved forms elsewhere stay as they are.
// Also: the upstream test, the conditional forwarding rows, clearing cache, log and statistics, and
// the password change of the standalone app (POST /api/password).
(() => {
    'use strict';
    const { $, $$, api, busy, fail, fieldError, clearErrors, saved, swap, toast, confirm, onStart } = window.dns;

    const NOTICES = {
        upstreams: 'Upstreams gespeichert.', routing: 'Weiterleitungen gespeichert.', access: 'Zugriff gespeichert.',
        blocking: 'Antworten gespeichert.', cache: 'Cache-Einstellungen gespeichert.', log: 'Log und Statistik gespeichert.',
        safesearch: 'SafeSearch gespeichert.', lists: 'Aktualisierung der Listen gespeichert.',
    };
    // one entry per line (commas separate as well), trimmed, empty ones dropped
    const lines = (text) => String(text ?? '').split(/[\r\n,]+/).map((v) => v.trim()).filter((v) => v !== '');
    const nf = (min, max) => new Intl.NumberFormat('de-DE', { minimumFractionDigits: min, maximumFractionDigits: max });
    const ms = (v) => (v < 0.1 ? '<0,1 ms' : v < 10 ? nf(0, 1).format(v) + ' ms' : v < 1000 ? Math.round(v) + ' ms' : nf(0, 2).format(v / 1000) + ' s');

    // the API's field keys on the page: entries of a list and the engines at their field,
    // a whole forwarding row at its domain
    function fieldOf(key) {
        const list = key.match(/^(upstreams|fallback|bootstrap|private_upstreams|allowed_clients|disallowed_clients|safesearch)\..+$/);
        if (list) return list[1];
        return /^conditional\.\d+$/.test(key) ? key + '.domain' : key;
    }

    // body: the form's fields as the API wants them (checkbox: bool, number: int, textarea: list,
    // "a.b": nested, conditional rows: a list in their order)
    function body(form) {
        const out = {};
        const rows = [];
        for (const el of form.elements) {
            if (!el.name || el.disabled || el.name === 'username' || ['button', 'submit'].includes(el.type)) continue;
            const v = el.type === 'checkbox' ? el.checked : el.type === 'number' ? parseInt(el.value, 10) || 0
                : el.tagName === 'TEXTAREA' ? lines(el.value) : el.value.trim();
            const row = el.name.match(/^conditional\.(\d+)\.(domain|upstream)$/);
            if (row) (rows[+row[1]] ||= { domain: '', upstream: '' })[row[2]] = v;
            else if (el.name.includes('.')) {
                const [group, key] = el.name.split('.');
                (out[group] ||= {})[key] = v;
            } else out[el.name] = v;
        }
        if ($('[data-forwards]', form)) out.conditional = rows.filter(Boolean);
        return out;
    }

    async function save(form, button) {
        const section = form.dataset.form;
        clearErrors(form);
        if (section === 'routing') dropBlankRows(form);
        await busy(button, async () => {
            try {
                await api('/api/settings', { method: 'PUT', body: body(form) });
                saved(form);
                toast('success', NOTICES[section]);
                swap(); // the stored (normalised) values and the new state
            } catch (e) { fail(e, form, fieldOf); }
        });
    }

    // ------------------------------------------------------------------ upstream test

    let results = null; // the last test, shown again after a swap

    function showResults() {
        const box = $('[data-test-results]');
        if (!box) return;
        box.hidden = !results;
        if (!results) return;
        $('[data-test-list]', box).replaceChildren(...results.map((r) => {
            const li = document.createElement('li');
            li.className = 'pk-actions';
            const add = (cls, text) => {
                const span = document.createElement('span');
                span.className = cls;
                span.textContent = text;
                li.append(span);
                return span;
            };
            add('pk-mono dns-addr', r.upstream);
            if (r.ok) {
                add('pk-state pk-state--green', 'Erreichbar');
                add('pk-muted', ms(r.ms));
            } else {
                add('pk-state pk-state--red', 'Fehler');
                add('pk-error dns-addr', ' ' + (r.error || 'Keine Antwort')).insertAdjacentHTML('afterbegin', window.dns.icon('warn'));
            }
            return li;
        }));
    }

    async function test(button) {
        const form = button.form;
        clearErrors(form);
        results = null;
        showResults();
        const upstreams = [...new Set([...lines(form.elements.upstreams.value), ...lines(form.elements.fallback.value)])].slice(0, 20);
        if (!upstreams.length) {
            fieldError(form, 'upstreams', 'Bitte mindestens einen Upstream eintragen.');
            form.elements.upstreams.focus();
            return;
        }
        await busy(button, async () => {
            try {
                const res = await api('/api/upstreams/test', { method: 'POST', body: { upstreams, bootstrap: lines(form.elements.bootstrap.value) } });
                results = res?.results || [];
                showResults();
            } catch (e) { fail(e, form, fieldOf); }
        });
    }

    // ------------------------------------------------------------------ conditional forwarding

    // renumber: names and error slots follow the order of the rows (the API's errors are by index)
    function renumber(form) {
        const box = $('[data-forwards]', form);
        const rows = $$('[data-forward]', box);
        rows.forEach((row, i) => {
            for (const field of ['domain', 'upstream']) {
                $('input[name$=".' + field + '"]', row).name = 'conditional.' + i + '.' + field;
                $('[data-error$=".' + field + '"]', row).dataset.error = 'conditional.' + i + '.' + field;
            }
        });
        $('[data-forward-head]', box).hidden = rows.length === 0;
        clearErrors(box); // an error would now sit on another row
    }

    function addRow(button) {
        const form = button.form;
        const box = $('[data-forwards]', form);
        const row = $('[data-forward-template]', form).content.firstElementChild.cloneNode(true);
        box.insertBefore(row, $('[data-error="conditional"]', box));
        renumber(form);
        form.dataset.dirty = '1';
        $('input', row).focus();
    }

    function removeRow(button) {
        const form = button.form;
        const row = button.closest('[data-forward]');
        const next = row.nextElementSibling?.matches('[data-forward]') ? row.nextElementSibling : null;
        row.remove();
        renumber(form);
        form.dataset.dirty = '1';
        ($('input', next || form) || $('[data-forward-add]', form)).focus();
    }

    function dropBlankRows(form) {
        $$('[data-forward]', form).forEach((row) => {
            if ($$('input', row).every((i) => i.value.trim() === '')) row.remove();
        });
        renumber(form);
    }

    // ------------------------------------------------------------------ clear cache, log, statistics

    const CLEAR = {
        cache: { path: '/api/cache', done: 'Cache geleert.', title: 'Cache von PK95 DNS leeren?', button: 'Cache leeren',
            text: 'Alle zwischengespeicherten Antworten werden verworfen. Die nächsten Anfragen gehen wieder an die Upstreams.' },
        querylog: { path: '/api/querylog', done: 'Abfragelog geleert.', title: 'Abfragelog leeren?', button: 'Log leeren',
            text: 'Alle gespeicherten Abfragen im Abfragelog werden gelöscht. Das lässt sich nicht rückgängig machen.' },
        stats: { path: '/api/stats', done: 'Statistik zurückgesetzt.', title: 'Statistik zurücksetzen?', button: 'Zurücksetzen',
            text: 'Alle Zahlen der Statistik auf der Übersicht beginnen wieder bei null. Das lässt sich nicht rückgängig machen.' },
    };

    async function clear(button) {
        const c = CLEAR[button.dataset.clear];
        if (!c || !(await confirm({ title: c.title, text: c.text, button: c.button }))) return;
        await busy(button, async () => {
            try {
                await api(c.path, { method: 'DELETE', body: {} }); // a write needs the JSON content type
                toast('success', c.done);
                swap();
            } catch (e) { fail(e); }
        });
    }

    // ------------------------------------------------------------------ password (standalone only)

    async function changePassword(form, button) {
        clearErrors(form);
        const f = form.elements;
        if ([...f.new.value].length < 12) {
            fieldError(form, 'new', 'Das neue Passwort braucht mindestens 12 Zeichen.');
            return;
        }
        if (f.new.value !== f.repeat.value) {
            fieldError(form, 'repeat', 'Die beiden Passwörter stimmen nicht überein.');
            f.repeat.focus();
            return;
        }
        await busy(button, async () => {
            try {
                await api('/api/password', { method: 'POST', body: { current: f.current.value, new: f.new.value } });
                form.reset(); // write-only: nothing is kept
                toast('success', 'Dein Passwort wurde geändert.');
            } catch (e) { fail(e, form); }
        });
    }

    // ------------------------------------------------------------------ events

    // fields that show or hide others, also after a swap kept an unsaved form
    function sync() {
        const allow = $('[name="allowed_clients"]');
        const note = $('[data-open-resolver]');
        if (allow && note) note.hidden = allow.value.trim() !== '';
        const mode = $('[data-blocking-mode]');
        if (mode) $$('[data-custom-ip]').forEach((f) => { f.hidden = mode.value !== 'custom_ip'; });
        const ss = $('[data-safesearch-on]');
        const engines = $('[data-safesearch-engines]');
        if (ss && engines) engines.hidden = !ss.checked;
    }

    for (const name of ['input', 'change']) {
        document.addEventListener(name, (e) => {
            if (e.target.closest?.('[name="allowed_clients"], [data-blocking-mode], [data-safesearch-on]')) sync();
        });
    }

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-upstream-test]'))) test(el);
        else if ((el = hit('[data-forward-add]'))) addRow(el);
        else if ((el = hit('[data-forward-remove]'))) removeRow(el);
        else if ((el = hit('[data-clear]'))) clear(el);
    });

    document.addEventListener('submit', (e) => {
        const form = e.target;
        if (!form.matches?.('[data-page] form[data-form]')) return;
        e.preventDefault();
        if (form.matches('[data-password-form]')) changePassword(form, e.submitter);
        else if (NOTICES[form.dataset.form]) save(form, e.submitter);
    });

    onStart(() => {
        sync();
        showResults();
    });
})();
