// Abfragen: the query log. The rows come from the server (page_log.go) for the filters in the
// address (search, client, status); a filter changes the address and reloads the page part.
// "Mehr laden" fetches the rows before the last one from the same address and appends them.
// The live view refreshes every 5 s while it is on; it starts off on every load, as before, and
// "Mehr laden" turns it off (the newest rows would push the older ones away). The quick rules
// of a row (block, allow, remove) change the buttons of every row of that domain in place.
(() => {
    'use strict';
    const { $, $$, api, busy, swap, navigate, toast, confirm, onStart } = window.dns;

    const LIVE = 5; // seconds between two refreshes of the live view
    let auto = false;
    const typed = {}; // filter text typed while the page part reloads: it stays in the field
    const timers = {};

    let regions = null;
    try { regions = new Intl.DisplayNames(['de'], { type: 'region' }); } catch { /* names stay codes */ }
    const countryName = (code) => {
        if (!code) return 'Unbekannt';
        if (code === 'LAN') return 'Lokales Netz';
        try { return regions?.of(code.toUpperCase()) || code; } catch { return code; }
    };
    const flag = (code) => (/^[A-Z]{2}$/.test(code) ? String.fromCodePoint(...[...code].map((c) => 0x1f1a5 + c.charCodeAt(0))) : '');
    const count = new Intl.NumberFormat('de-DE');
    const loaded = (n) => (n === 1 ? '1 Abfrage geladen' : count.format(n) + ' Abfragen geladen');

    // the state of the live view: the button and data-refresh of the page part (dns.js)
    function showAuto() {
        const page = $('[data-page]');
        const button = $('[data-log-auto]');
        if (!page || !button) return;
        if (auto) page.dataset.refresh = String(LIVE); else delete page.dataset.refresh;
        button.setAttribute('aria-pressed', String(auto));
        const label = $('[data-log-auto-label]', button);
        label.classList.toggle('pk-state--green', auto);
        label.textContent = 'Automatisch aktualisieren: ' + (auto ? 'an' : 'aus');
    }

    // the German names of the countries (the server knows only the codes)
    function countries(root = document) {
        $$('[data-country]', root).forEach((el) => { el.textContent = (flag(el.dataset.country) + ' ' + countryName(el.dataset.country)).trim(); });
        $$('[data-country-flag]', root).forEach((el) => {
            const name = countryName(el.dataset.countryFlag);
            el.dataset.pkTip = name;
            const sr = $('.pk-sr', el);
            if (sr) sr.textContent = name + ': ';
        });
    }

    onStart(() => {
        if (!$('[data-log]')) return;
        showAuto();
        countries();
        for (const input of $$('[data-log-filter]')) {
            if (typed[input.name] !== undefined && input.value !== typed[input.name]) input.value = typed[input.name];
        }
    });

    // filter: new filters into the address (typing replaces the entry, a choice adds one)
    async function filter(params, replace) {
        $('[data-log-body]')?.setAttribute('aria-busy', 'true');
        await navigate(params, { replace });
        $('[data-log-body]')?.removeAttribute('aria-busy');
        for (const [k, v] of Object.entries(params)) if ((typed[k] ?? '').trim() === v) delete typed[k];
    }

    // the quick rule a row offers (page_log.go: logOffer)
    function offer(row) {
        const own = row.dataset.own || '';
        const blocked = row.dataset.blocked === 'true';
        const what = row.dataset.quickable !== 'true' || (own === 'allow' && blocked) ? '' : blocked || own === 'block' ? 'allow' : 'block';
        for (const b of $$('[data-log-quick]', row)) {
            const kind = b.dataset.logQuick;
            b.hidden = kind === 'remove' ? !own : kind !== what;
            if (kind === 'remove') b.dataset.pkTip = 'Eigene Regel (' + (own === 'allow' ? 'erlaubt' : 'blockiert') + ') entfernen';
        }
    }

    async function quick(button) {
        const row = button.closest('tr');
        const domain = row.dataset.domain;
        const action = button.dataset.logQuick;
        await busy(button, async () => {
            try {
                await api('/api/rules/quick', { method: 'POST', body: { domain, action } });
            } catch (e) {
                // no field for these errors on this page: the message carries the reason
                const fields = e?.data && typeof e.data === 'object' ? e.data.fields : null;
                toast('error', (fields && Object.values(fields)[0]) || e?.message || 'PK95 DNS antwortet nicht.');
                return;
            }
            toast('success', action === 'block' ? domain + ' wird blockiert.' : action === 'allow' ? domain + ' ist erlaubt.' : 'Eigene Regel für ' + domain + ' entfernt.');
            const own = action === 'remove' ? '' : action;
            for (const r of $$('[data-log-rows] tr[data-domain]')) {
                if (r.dataset.domain !== domain) continue;
                r.dataset.own = own;
                offer(r);
            }
        });
        if (button.hidden) $('[data-log-quick]:not([hidden])', row)?.focus();
    }

    // more: the rows before the last one, appended (as many as the first page)
    async function more(button) {
        if (auto) {
            auto = false;
            showAuto();
            await swap(); // ends the refresh that is already planned
            button = $('[data-log-more]');
            if (!button) return;
        }
        await busy(button, async () => {
            const u = new URL(location.href);
            u.searchParams.set('before', button.dataset.logMore);
            let res;
            try {
                res = await fetch(u.pathname + u.search, { credentials: 'same-origin', headers: { Accept: 'text/html' } });
            } catch {
                window.pk95ui.checkConnection();
                toast('error', 'PK95 DNS ist gerade nicht erreichbar.');
                return;
            }
            if (res.redirected && new URL(res.url).pathname === '/login') {
                swap(); // signed out: dns.js says so or goes to the login
                return;
            }
            if (!res.ok) {
                toast('error', 'Die Abfragen ließen sich nicht laden (Fehler ' + res.status + ').');
                return;
            }
            const doc = new DOMParser().parseFromString(await res.text(), 'text/html');
            const failed = doc.querySelector('[data-load-error] > div');
            if (failed) {
                failed.querySelector('b')?.remove();
                toast('error', failed.textContent.trim() || 'PK95 DNS antwortet nicht.');
                return;
            }
            const body = $('[data-log-rows]');
            const rows = [...doc.querySelectorAll('[data-log-rows] > tr')].map((r) => document.adoptNode(r));
            body.append(...rows);
            rows.forEach((r) => countries(r));
            $('[data-log-count]').textContent = loaded(body.rows.length);
            const next = doc.querySelector('[data-log-more]');
            if (next) button.dataset.logMore = next.dataset.logMore;
            else button.remove();
        });
    }

    async function clear() {
        const yes = await confirm({ title: 'Abfragelog leeren?', button: 'Leeren',
            text: 'Alle gespeicherten Abfragen werden gelöscht. Die Statistik bleibt erhalten.' });
        if (!yes) return;
        try {
            // body: the API wants application/json on every write (requireJSON), also without content
            await api('/api/querylog', { method: 'DELETE', body: {} });
            toast('success', 'Abfragelog geleert.');
            swap();
        } catch (e) { toast('error', e?.message || 'PK95 DNS antwortet nicht.'); }
    }

    document.addEventListener('input', (e) => {
        const input = e.target.closest?.('[data-log-filter]');
        if (!input) return;
        typed[input.name] = input.value;
        clearTimeout(timers[input.name]);
        timers[input.name] = setTimeout(() => filter({ [input.name]: input.value.trim() }, true), 400);
    });

    document.addEventListener('change', (e) => {
        const select = e.target.closest?.('[data-log-status]');
        if (select) filter({ status: select.value === 'all' ? '' : select.value }, false);
    });

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-log-auto]'))) {
            auto = !auto;
            showAuto();
            swap(); // on: the newest now; off: no refresh planned any more
        } else if ((el = hit('[data-log-reload]'))) busy(el, () => swap());
        else if ((el = hit('[data-log-clear]'))) clear();
        else if ((el = hit('[data-log-more]'))) more(el);
        else if ((el = hit('[data-log-quick]'))) quick(el);
        else if ((el = hit('[data-log-client]'))) {
            const input = $('#log-client');
            if (input) input.value = el.dataset.logClient;
            delete typed.client;
            filter({ client: el.dataset.logClient }, false);
        } else if ((el = hit('[data-log-reset]'))) {
            for (const k of ['search', 'client']) { delete typed[k]; clearTimeout(timers[k]); }
            filter({ search: '', client: '', status: '' }, false);
        }
    });
})();
