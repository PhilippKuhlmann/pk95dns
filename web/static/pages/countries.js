// Länder: search and "Nur geblockte" filter the table here (?q=, ?geblockt=1 in the address), the
// period reloads the page part (?hours=). The country filter is chosen with the boxes in the table
// and the mode below it; the choice stays, also across a reload of the page part, until
// "Speichern" (PUT /api/geo). "Länder geblockter Domains ermitteln" is saved at once.
(() => {
    'use strict';
    const { $, $$, api, busy, fail, clearErrors, saved, swap, toast, onStart } = window.dns;

    // mode and chosen countries as edited; saved: as stored; names of countries added here
    let state = null;

    const page = () => $('[data-page]');
    const form = () => $('[data-geo-form]');
    const rows = () => $$('#countries tbody tr[data-country]');
    const lands = (n) => (n === 1 ? '1 Land' : n.toLocaleString('de-DE') + ' Länder');
    const modeLine = (mode, n) => (mode === 'block' ? 'blockiert ' + lands(n) : mode === 'allow' ? 'erlaubt nur ' + lands(n) : 'aus');

    function badgeOf(code, passed) {
        const listed = state.selected.has(code);
        const badge = state.mode === 'block' && listed ? 'blockiert' : state.mode === 'allow' && !listed ? 'nicht erlaubt' : '';
        return { badge, cut: state.mode === 'allow' && passed > 0 && !listed };
    }

    function changed() {
        state.dirty = true;
        const f = form();
        if (f) f.dataset.dirty = '1';
        apply();
    }

    // apply: the edited filter onto the page (boxes, badges, columns, warning, count)
    function apply() {
        const f = form();
        if (!f) return;
        const toggle = $('[data-filter-toggle]', f);
        toggle.setAttribute('aria-expanded', String(state.show));
        $('span', toggle).textContent = state.show ? 'Ausblenden' : 'Einrichten';
        $('[data-filter-body]', f).hidden = !state.show;
        for (const radio of $$('input[name="mode"]', f)) radio.checked = radio.value === state.mode;

        let cut = 0;
        let filtered = false;
        for (const tr of rows()) {
            const code = tr.dataset.country;
            const box = $('[data-pick]', tr);
            box.hidden = !state.show;
            box.checked = state.selected.has(code);
            const b = badgeOf(code, Number(tr.dataset.passed));
            const badge = $('[data-badge]', tr);
            badge.textContent = b.badge;
            badge.hidden = b.badge === '';
            badge.classList.toggle('pk-badge--red', b.cut || b.badge === 'blockiert');
            if (b.cut) cut++;
            filtered ||= Number($('td[data-col-filter]', tr)?.dataset.value || 0) > 0;
        }
        const column = state.mode !== 'off' || filtered;
        $$('[data-col-filter]').forEach((cell) => { cell.hidden = !column; });

        $('[data-allow-warning]', f).hidden = state.mode !== 'allow';
        $('[data-cut-text]', f).textContent = cut === 0 ? ''
            : (cut === 1 ? '1 Land mit Anfragen wäre' : cut + ' Länder mit Anfragen wären') + ' dann blockiert (rot markiert: „nicht erlaubt“).';
        $('[data-selected-count]', f).textContent = state.mode === 'off'
            ? 'Ausgewählt: ' + lands(state.selected.size) + ' (Filter aus)'
            : 'Länderfilter: ' + modeLine(state.mode, state.selected.size);
        $('[data-saved-line]', f).textContent = modeLine(state.saved.mode, state.saved.countries.length);
    }

    // addRow: a country nobody asked for, so it can be chosen (or taken out again)
    function addRow(code, name, flag) {
        if ($('#countries tbody tr[data-country="' + CSS.escape(code) + '"]')) return;
        const tr = $('[data-row-template]').content.querySelector('tr').cloneNode(true);
        tr.dataset.country = code;
        tr.dataset.search = (code + ' ' + name).toLowerCase();
        tr.hidden = false;
        tr.cells[0].dataset.value = name;
        const box = $('[data-pick]', tr);
        box.name = 'country.' + code;
        box.value = code;
        box.setAttribute('aria-label', name + ' für den Länderfilter auswählen');
        $('[data-name]', tr).textContent = name;
        $('[aria-hidden="true"]', tr).textContent = flag;
        $('[data-error]', tr).dataset.error = 'country.' + code;
        $('#countries tbody').append(tr);
        $('[data-no-countries]')?.remove();
        filterRows();
    }

    // filterRows: search and "Nur geblockte"; the address keeps both
    function filterRows() {
        const search = $('[data-country-search]');
        const only = $('[data-blocked-only]');
        if (!search || !only) return;
        const text = search.value.trim();
        const needle = text.toLowerCase();
        let shown = 0;
        const all = rows();
        for (const tr of all) {
            tr.hidden = (needle !== '' && !tr.dataset.search.includes(needle)) || (only.checked && Number(tr.dataset.blocked) === 0);
            if (!tr.hidden) shown++;
        }
        $('[data-table-wrap]').hidden = shown === 0;
        const empty = $('[data-search-empty]');
        empty.hidden = all.length === 0 || shown > 0;
        $('[data-search-empty-text]', empty).textContent = text !== '' ? 'Keine Länder für „' + text + '“ gefunden.' : 'Keine geblockten Anfragen in diesem Zeitraum.';
        const u = new URL(location.href);
        if (text) u.searchParams.set('q', text); else u.searchParams.delete('q');
        if (only.checked) u.searchParams.set('geblockt', '1'); else u.searchParams.delete('geblockt');
        if (u.href !== location.href) history.replaceState(null, '', u);
    }

    async function save(f, button) {
        const sent = [...new Set([...state.selected].map((c) => c.toUpperCase()))].sort();
        clearErrors(page());
        await busy(button, async () => {
            try {
                await api('/api/geo', { method: 'PUT', body: { mode: state.mode, countries: sent, resolve_blocked: state.resolve } });
                state.dirty = false;
                saved(f);
                toast('success', 'Länderfilter gespeichert: ' + modeLine(state.mode, sent.length) + '.');
                swap();
            } catch (e) {
                // "countries.N" → the row of that country
                fail(e, page(), (k) => {
                    const m = k.match(/^countries\.(\d+)$/);
                    return m && sent[+m[1]] ? 'country.' + sent[+m[1]] : k;
                });
            }
        });
    }

    // the switch works at once and sends the filter as it is stored: what is chosen but not saved stays
    async function resolve(sw) {
        const on = sw.getAttribute('aria-checked') === 'true';
        try {
            const g = await api('/api/geo', { method: 'PUT', body: { mode: state.saved.mode, countries: state.saved.countries, resolve_blocked: on } });
            state.resolve = g && 'resolve_blocked' in g ? !!g.resolve_blocked : on;
            sw.setAttribute('aria-checked', String(state.resolve));
            toast('success', on ? 'PK95 DNS ermittelt jetzt die Länder geblockter Domains.' : 'Länder geblockter Domains werden nicht mehr ermittelt.');
        } catch (e) {
            sw.setAttribute('aria-checked', String(!on)); // refused: back to what is stored
            fail(e, page());
        }
    }

    document.addEventListener('change', (e) => {
        const t = e.target;
        if (!(t instanceof Element) || !t.closest('[data-page]')) return;
        if (t.matches('[data-pick]')) {
            const tr = t.closest('tr');
            state.names[t.value] = { name: $('[data-name]', tr).textContent, flag: $('[aria-hidden="true"]', tr).textContent };
            if (t.checked) state.selected.add(t.value); else state.selected.delete(t.value);
            changed();
        } else if (t.matches('[data-geo-form] input[name="mode"]')) {
            state.mode = t.value;
            changed();
        } else if (t.matches('[data-country-add]')) {
            const option = t.selectedOptions[0];
            const code = t.value;
            if (!code || !option) return;
            const name = option.dataset.name || code;
            const flag = option.textContent.replace(name, '').trim();
            state.names[code] = { name, flag };
            state.selected.add(code);
            addRow(code, name, flag);
            option.remove();
            t.value = '';
            t.dispatchEvent(new Event('pk-sync'));
            changed();
        } else if (t.matches('[data-blocked-only]')) {
            filterRows();
        }
    });

    let typing = null;
    document.addEventListener('input', (e) => {
        if (!e.target.matches?.('[data-country-search]')) return;
        clearTimeout(typing);
        typing = setTimeout(filterRows, 150);
    });

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        if (hit('[data-filter-toggle]')) {
            state.show = !state.show;
            apply();
        } else if (hit('[data-search-reset]')) {
            $('[data-country-search]').value = '';
            $('[data-blocked-only]').checked = false;
            filterRows();
        }
    });

    document.addEventListener('pk-change', (e) => {
        const sw = e.target.closest?.('[data-resolve-switch]');
        if (sw) resolve(sw);
    });

    document.addEventListener('submit', (e) => {
        if (!e.target.matches('[data-geo-form]')) return;
        e.preventDefault();
        save(e.target, e.submitter);
    });

    // after every load of the page part: the stored filter, and what is being edited on top
    onStart(() => {
        const table = $('[data-country-table]');
        if (!table) return;
        const g = JSON.parse(table.dataset.geo);
        if (!state) state = { show: g.mode !== 'off', dirty: false, names: {} };
        state.saved = { mode: g.mode, countries: g.countries || [] };
        state.resolve = !!g.resolve_blocked;
        if (!state.dirty) {
            state.mode = g.mode;
            state.selected = new Set(state.saved.countries);
        } else {
            for (const code of state.selected) {
                const known = state.names[code];
                if (known) addRow(code, known.name, known.flag);
            }
        }
        apply();
        filterRows();
    });
})();
