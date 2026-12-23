// Eigene Regeln: save the rules text (PUT /api/rules, Ctrl/Cmd+S too), say when it is not saved,
// check what would happen to a domain (GET /api/check) and block or allow it from there
// (POST /api/rules/quick). The text and the ignored lines come from the server (page_rules.go).
// The check is kept here, so a reload of the page part after saving shows it again.
(() => {
    'use strict';
    const { $, api, busy, fail, clearErrors, saved, swap, toast, icon, onStart } = window.dns;

    const STATUSES = {
        ok: 'Weitergeleitet', allowed: 'Erlaubt', blocked: 'Blockiert', blocked_service: 'Dienst blockiert',
        blocked_country: 'Land blockiert', safesearch: 'SafeSearch', rewrite: 'Eigener Eintrag', refused: 'Abgelehnt', error: 'Fehler',
    };
    const REASONS = {
        list: 'Liste', custom: 'Eigene Regel', service: 'Dienst', safesearch: 'SafeSearch', record: 'DNS-Eintrag', zone: 'Eigene Zone',
        access: 'Zugriff nicht erlaubt', any: 'ANY-Anfrage', ratelimit: 'Ratenlimit', upstream: 'Upstream nicht erreichbar', country: 'Länderfilter',
    };
    const isBlocked = (s) => s === 'blocked' || s === 'blocked_service' || s === 'blocked_country';
    // the colour of a state (site/bausteine/badges.html): blocked and errors red, allowed green,
    // refused yellow, everything else grey
    const tone = (s) => (isBlocked(s) || s === 'error' ? 'red' : s === 'allowed' ? 'green' : s === 'refused' ? 'yellow' : '');
    const plural = (n, one, many) => n.toLocaleString('de-DE') + ' ' + (n === 1 ? one : many);
    // a name the quick rules accept (the domain check of the app)
    const quickable = (name) => {
        const n = String(name || '').toLowerCase().replace(/\.$/, '');
        const label = '(?!-)[a-z0-9_-]{1,63}(?<!-)';
        return n.length <= 253 && new RegExp('^' + label + '(?:\\.' + label + ')*$').test(n);
    };
    // the answer comes from an own record or zone: there is nothing to block or allow
    const ownAnswer = (r) => r.reason === 'record' || r.reason === 'zone';

    const rulesForm = () => $('[data-rules-form]');
    const dirty = () => {
        const area = rulesForm()?.elements.text;
        return !!area && area.value !== area.defaultValue;
    };
    let question = null; // the last check: { name, type, client }
    let result = null; // and its answer

    // ------------------------------------------------------------------ the rules

    // marked: the form notes unsaved changes only while the text differs from the stored one
    function marked() {
        const form = rulesForm();
        if (!form) return;
        const changed = dirty();
        if (changed) form.dataset.dirty = '1'; else delete form.dataset.dirty;
        $('[data-rules-unsaved]', form).hidden = !changed;
        if (result) render();
    }

    async function save(form, button) {
        clearErrors(form);
        await busy(button, async () => {
            try {
                const d = await api('/api/rules', { method: 'PUT', body: { text: form.elements.text.value } });
                let text = 'Gespeichert: ' + plural(d.rule_count, 'Regel', 'Regeln') + ' aktiv.';
                if (d.invalid?.length) text += ' ' + plural(d.invalid.length, 'Zeile wird', 'Zeilen werden') + ' ignoriert.';
                saved(form);
                toast('success', text);
                const typed = checkInput();
                await swap();
                fillCheck(typed);
            } catch (e) { fail(e, form); }
        });
    }

    document.addEventListener('input', (e) => { if (e.target.closest?.('[data-rules-form]')) marked(); });

    document.addEventListener('keydown', (e) => {
        const form = rulesForm();
        if (!form || !(e.ctrlKey || e.metaKey) || e.altKey || String(e.key).toLowerCase() !== 's') return;
        if (document.querySelector('dialog[open]')) return;
        e.preventDefault();
        form.requestSubmit();
    });

    // unsaved rules are not lost by leaving the page
    window.addEventListener('beforeunload', (e) => {
        if (!dirty()) return;
        e.preventDefault();
        e.returnValue = '';
    });

    // ------------------------------------------------------------------ the check

    function checkInput() {
        const form = $('[data-check-form]');
        return form && { name: form.elements.name.value, type: form.elements.type.value, client: form.elements.client.value };
    }
    function fillCheck(v) {
        const form = $('[data-check-form]');
        if (!form || !v) return;
        form.elements.name.value = v.name;
        form.elements.type.value = v.type;
        form.elements.client.value = v.client;
    }

    function render() {
        const box = $('[data-check-result]');
        if (!box) return;
        box.hidden = !result;
        if (!result) { box.replaceChildren(); return; }
        const r = result;
        const head = document.createElement('div');
        head.className = 'pk-actions';
        head.innerHTML = '<span class="pk-mono"></span><span class="pk-badge"></span>';
        head.firstChild.textContent = r.name;
        const badge = head.lastChild;
        if (tone(r.status)) badge.classList.add('pk-badge--' + tone(r.status));
        badge.textContent = r.status === 'ok' ? 'Keine Regel greift' : STATUSES[r.status] || r.status;

        const facts = document.createElement('dl');
        facts.className = 'pk-kv';
        const fact = (label, value, mono) => {
            if (!value) return;
            const row = document.createElement('div');
            row.innerHTML = '<dt></dt><dd></dd>';
            row.firstChild.textContent = label;
            row.lastChild.textContent = value;
            if (mono) row.lastChild.className = 'pk-mono';
            facts.append(row);
        };
        fact('Client', r.client_name ? r.client_name + ' (' + r.client_ip + ')' : r.client_ip);
        fact('Grund', r.reason ? (REASONS[r.reason] || r.reason) + (r.list_name ? ': ' + r.list_name : '') + (r.service ? ': ' + r.service : '') : '');
        fact('Regel', r.rule, true);
        fact('Antwort', r.answer, true);

        const next = document.createElement('div');
        next.className = 'pk-actions';
        const domain = r.name.replace(/\.$/, '');
        if (ownAnswer(r)) {
            next.innerHTML = '<a class="pk-link"></a>';
            next.firstChild.href = '/records?q=' + encodeURIComponent(domain);
            next.firstChild.textContent = 'In den DNS-Einträgen ansehen';
        } else if (dirty() && rulesForm()) {
            next.innerHTML = '<span class="pk-muted">Speichere die Regeln, um von hier aus zu blockieren oder zu erlauben.</span>';
        } else if (quickable(r.name) && rulesForm()) {
            const allow = isBlocked(r.status);
            next.innerHTML = '<button type="button" class="pk-btn pk-btn--plain pk-btn--small" data-quick>' + icon(allow ? 'check' : 'shield') + '<span></span></button>';
            next.firstChild.dataset.quick = allow ? 'allow' : 'block';
            next.querySelector('span').textContent = domain + (allow ? ' erlauben' : ' blockieren');
        }
        box.replaceChildren(head, ...(facts.children.length ? [facts] : []), ...(next.children.length ? [next] : []));
    }

    async function check(form, button) {
        clearErrors(form);
        question = { name: form.elements.name.value.trim(), type: form.elements.type.value, client: form.elements.client.value.trim() };
        result = null;
        render();
        const q = new URLSearchParams();
        for (const [k, v] of Object.entries(question)) if (v !== '') q.set(k, v);
        await busy(button, async () => {
            try {
                result = await api('/api/check?' + q);
                render();
            } catch (e) { fail(e, form); }
        });
    }

    async function quick(button) {
        const domain = result.name.replace(/\.$/, '');
        const action = button.dataset.quick;
        await busy(button, async () => {
            try {
                await api('/api/rules/quick', { method: 'POST', body: { domain, action } });
            } catch (e) {
                const fields = e?.data?.fields || {};
                toast('error', Object.values(fields)[0] || e.message);
                return;
            }
            toast('success', action === 'block' ? domain + ' wird blockiert.' : domain + ' ist erlaubt.');
            await swap();
            const form = $('[data-check-form]');
            if (form) await check(form, $('button[type="submit"]', form));
        });
    }

    document.addEventListener('click', (e) => {
        const b = e.target.closest?.('[data-quick]');
        if (b) quick(b);
    });

    document.addEventListener('submit', (e) => {
        if (e.target.matches('[data-rules-form]')) {
            e.preventDefault();
            save(e.target, e.submitter || $('button[type="submit"]', e.target));
        } else if (e.target.matches('[data-check-form]')) {
            e.preventDefault();
            check(e.target, e.submitter || $('button[type="submit"]', e.target));
        }
    });

    // after a reload of the page part: the check as it was
    onStart(() => {
        fillCheck(question);
        marked();
        render();
    });
})();
