// DNS-Einträge: zones (add, edit, switch, remove) and records (add, edit, switch, delete) with the
// filters zone, type and search in the address (?zone=, ?type=, ?q=). The tables come from the
// server (page_records.go); this changes them through /api/zones and /api/records and reloads
// the page part.
(() => {
    'use strict';
    const { $, $$, api, busy, fail, fieldError, clearErrors, swap, navigate, toast, confirm } = window.dns;

    const DEFAULT_TTL = 300;
    const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'PTR'];
    const PRIVATE = ['lan', 'home', 'internal', 'local', 'localdomain', 'home.arpa', 'test', 'example', 'invalid',
        'intranet', 'corp', 'private', 'in-addr.arpa', 'ip6.arpa'];
    const VALUE_HELP = {
        A: 'IPv4-Adresse, etwa 192.0.2.10.',
        AAAA: 'IPv6-Adresse, etwa 2001:db8::10.',
        CNAME: 'Der Name, auf den dieser Name zeigt, etwa nas.muster.internal. Neben einem CNAME darf es für denselben Namen keinen anderen Eintrag geben.',
        MX: 'Hostname des Mailservers, etwa mail.muster.internal (keine IP-Adresse).',
        TXT: 'Beliebiger Text, höchstens 4000 Zeichen, etwa für SPF oder Verifizierungen.',
        SRV: 'Hostname des Servers, der den Dienst anbietet (keine IP-Adresse).',
        PTR: 'Der Hostname, den die Rückwärtsauflösung liefern soll.',
    };
    const PLACEHOLDER = { A: '192.0.2.10', AAAA: '2001:db8::10', CNAME: 'nas.muster.internal', MX: 'mail.muster.internal',
        SRV: 'ldap.muster.internal', PTR: 'nas.muster.internal' };
    const NOT_A_NUMBER = 'Bitte eine ganze Zahl angeben.';

    const plural = (n, one, many) => n.toLocaleString('de-DE') + ' ' + (n === 1 ? one : many);
    const clean = (s) => String(s || '').trim().toLowerCase().replace(/\.+$/, '');
    const isPublic = (name) => {
        const n = clean(name);
        return n !== '' && !PRIVATE.some((s) => n === s || n.endsWith('.' + s));
    };
    const rowData = (el, key) => JSON.parse(el.closest('tr').dataset[key]);
    // DELETE with an empty JSON body: the API wants Content-Type application/json on every write,
    // and dns.api() sends it only with a body
    const remove = (path) => api(path, { method: 'DELETE', body: {} });

    // the reverse name of an IPv4 or IPv6 address, or null (an address typed as PTR name)
    function reverseName(ip) {
        const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
        if (v4) return v4.slice(1).every((p) => +p <= 255) ? v4.slice(1).reverse().map((p) => String(+p)).join('.') + '.in-addr.arpa' : null;
        if (!/^[0-9a-f:]+$/i.test(ip) || !ip.includes(':')) return null;
        const halves = ip.split('::');
        if (halves.length > 2) return null;
        const left = halves[0] ? halves[0].split(':') : [];
        const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
        const missing = 8 - left.length - right.length;
        if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;
        const groups = [...left, ...Array(missing).fill('0'), ...right];
        if (groups.some((g) => g.length < 1 || g.length > 4)) return null;
        return groups.map((g) => g.padStart(4, '0')).join('').split('').reverse().join('.') + '.ip6.arpa';
    }

    // whole numbers of a form: { field: [raw, default] } → values, or null with the errors at the fields
    function numbers(form, fields) {
        const out = {};
        let ok = true;
        for (const [name, def] of Object.entries(fields)) {
            let raw = form.elements[name].value.trim();
            if (raw === '') raw = def;
            if (!/^\d+$/.test(raw)) {
                fieldError(form, name, NOT_A_NUMBER);
                ok = false;
                continue;
            }
            out[name] = parseInt(raw, 10);
        }
        return ok ? out : null;
    }

    // ------------------------------------------------------------------ filters

    let typing = null;
    document.addEventListener('change', (e) => {
        const f = e.target.closest?.('select[data-filter]');
        if (f) navigate({ [f.dataset.filter]: f.value });
    });
    document.addEventListener('input', (e) => {
        const f = e.target.closest?.('input[data-filter="q"]');
        if (!f) return;
        clearTimeout(typing);
        typing = setTimeout(() => navigate({ q: f.value.trim() }, { replace: true }), 400);
    });

    // ------------------------------------------------------------------ zones

    const zoneDialog = () => $('[data-zone-dialog]');
    let zoneEditing = null; // null: a new zone, else its id

    function zonePublic(form) {
        const name = clean(form.elements.name.value);
        const note = $('[data-zone-public]', form);
        note.hidden = !isPublic(name);
        $('[data-zone-public-text]', note).textContent = name + ' gibt es im Internet. Solange die Zone aktiv ist, beantwortet PK95 DNS alle Namen darunter selbst. ' +
            'Namen, die nur im öffentlichen DNS stehen (etwa www oder mail), sind im Netz dann nicht mehr erreichbar. Für einzelne Namen reichen Einträge ohne Zone.';
        form.elements.primary_ns.placeholder = 'ns.' + (name || 'muster.internal');
    }

    function openZone(z) {
        const d = zoneDialog();
        const form = $('form', d);
        form.reset();
        clearErrors(form);
        zoneEditing = z ? z.id : null;
        $('#zone-dialog-title', d).textContent = z ? 'Zone bearbeiten' : 'Zone hinzufügen';
        form.elements.name.value = z ? z.name : '';
        form.elements.ttl.value = String(z ? z.ttl : DEFAULT_TTL);
        form.elements.primary_ns.value = z ? z.primary_ns : '';
        form.elements.enabled.checked = z ? z.enabled : true;
        zonePublic(form);
        delete d.dataset.dirty;
        d.showModal();
        form.elements.name.focus();
    }

    async function saveZone(form, button) {
        clearErrors(form);
        const n = numbers(form, { ttl: String(DEFAULT_TTL) });
        if (!n) { zoneDialog().dataset.dirty = '1'; return; }
        const body = { name: clean(form.elements.name.value), ttl: n.ttl, primary_ns: clean(form.elements.primary_ns.value), enabled: form.elements.enabled.checked };
        await busy(button, async () => {
            try {
                const res = zoneEditing === null ? await api('/api/zones', { method: 'POST', body }) : await api('/api/zones/' + zoneEditing, { method: 'PUT', body });
                const moved = zoneEditing === null ? +(res && res.record_count) || 0 : 0;
                delete zoneDialog().dataset.dirty;
                zoneDialog().close();
                toast('success', moved > 0 ? 'Zone angelegt. ' + plural(moved, 'vorhandener Eintrag gehört', 'vorhandene Einträge gehören') + ' jetzt zu ihr.' : 'Gespeichert.');
                swap();
            } catch (e) {
                zoneDialog().dataset.dirty = '1'; // pk95-ui forgot the changes on submit: still not saved
                fail(e, form);
            }
        });
    }

    async function toggleZone(sw) {
        const z = rowData(sw, 'zone');
        const enabled = sw.getAttribute('aria-checked') === 'true';
        try {
            await api('/api/zones/' + z.id, { method: 'PUT', body: { name: z.name, ttl: z.ttl, primary_ns: z.primary_ns, enabled } });
            toast('success', 'Zone ' + z.name + (enabled ? ' ist aktiv.' : ' ist aus.'));
        } catch (e) {
            sw.setAttribute('aria-checked', String(!enabled)); // refused: back to what is stored
            fail(e);
        }
        swap();
    }

    async function removeZone(button) {
        const z = rowData(button, 'zone');
        const count = +z.record_count || 0;
        const gone = count > 0 ? ' und ' + (count === 1 ? 'ihr Eintrag' : 'ihre ' + count.toLocaleString('de-DE') + ' Einträge') : '';
        const yes = await confirm({ title: 'Zone „' + z.name + '“ entfernen?', button: 'Entfernen', text: 'Die Zone ' + z.name + gone + ' werden gelöscht.' });
        if (!yes) return;
        try {
            await remove('/api/zones/' + z.id);
            toast('success', 'Zone ' + z.name + ' entfernt.');
            if (new URLSearchParams(location.search).get('zone') === String(z.id)) navigate({ zone: '' });
            else swap();
        } catch (e) { fail(e); }
    }

    // ------------------------------------------------------------------ records

    const recordDialog = () => $('[data-record-dialog]');
    let editing = null; // null: a new record, else its id
    let managedBy = '';

    // showType: the fields of the type, the others hidden and left out of the form
    function showType(form) {
        const type = form.elements.type.value;
        for (const el of $$('[data-types]', form)) {
            const on = el.dataset.types.split(' ').includes(type);
            el.hidden = !on;
            for (const c of el.matches('input, textarea, select') ? [el] : $$('input, textarea, select', el)) c.disabled = !on;
        }
        const label = $('[data-value-label]', form);
        label.textContent = type === 'TXT' ? 'Text' : type === 'A' || type === 'AAAA' ? 'Adresse' : 'Ziel';
        label.htmlFor = type === 'TXT' ? 'r-text' : 'r-value';
        $('#r-value', form).placeholder = PLACEHOLDER[type] || '';
        $('[data-value-help]', form).textContent = VALUE_HELP[type] || '';
        const name = form.elements.name;
        if (type === 'SRV') {
            name.placeholder = '_ldap._tcp.muster.internal';
            $('[data-name-help]', form).textContent = 'Dienst, Protokoll und Domain, etwa _ldap._tcp.muster.internal.';
        } else if (type === 'PTR') {
            name.placeholder = '10.2.0.192.in-addr.arpa';
            $('[data-name-help]', form).textContent = 'Rückwärts-Name, etwa 10.2.0.192.in-addr.arpa. Für A/AAAA-Einträge geht das einfacher mit „Rückwärtsauflösung“.';
        } else {
            name.placeholder = 'nas.muster.internal';
            $('[data-name-help]', form).textContent = 'Voller Hostname wie nas.muster.internal oder *.muster.internal für alle Namen darunter. Liegt der Name in einer Zone, gehört der Eintrag zu ihr.';
        }
    }

    const valueControl = (form) => (form.elements.type.value === 'TXT' ? $('#r-text', form) : $('#r-value', form));

    function openRecord(r) {
        const d = recordDialog();
        const form = $('form', d);
        form.reset();
        clearErrors(form);
        editing = r ? r.id : null;
        managedBy = r ? r.managed_by || '' : '';
        $('[data-record-title]', d).textContent = r ? 'Eintrag bearbeiten' : 'Eintrag hinzufügen';
        $$('[data-record-core]', d).forEach((el) => { el.hidden = managedBy !== 'core'; });
        const filter = new URLSearchParams(location.search).get('type');
        const type = r ? r.type : TYPES.includes(filter) ? filter : 'A';
        const f = form.elements;
        f.type.value = TYPES.includes(type) ? type : 'A';
        f.name.value = r ? r.name : '';
        f.ttl.value = String(r ? r.ttl : DEFAULT_TTL);
        f.priority.value = String(r && (r.type === 'MX' || r.type === 'SRV') ? r.priority : 10);
        f.weight.value = String(r && r.type === 'SRV' ? r.weight : 0);
        f.port.value = r && r.type === 'SRV' ? String(r.port) : '';
        $('#r-value', form).value = r && r.type !== 'TXT' ? r.value : '';
        $('#r-text', form).value = r && r.type === 'TXT' ? r.value : '';
        f.ptr.checked = !!(r && r.ptr);
        f.enabled.checked = r ? r.enabled : true;
        showType(form);
        delete d.dataset.dirty;
        d.showModal();
        f.name.focus();
    }

    // recordBody: the body of POST/PUT /api/records, or null with the errors at the fields
    function recordBody(form) {
        const f = form.elements;
        const type = TYPES.includes(f.type.value) ? f.type.value : 'A';
        const fields = { ttl: String(DEFAULT_TTL) };
        if (type === 'MX' || type === 'SRV') fields.priority = '0';
        if (type === 'SRV') Object.assign(fields, { weight: '0', port: '' });
        const n = numbers(form, fields);
        if (!n) return null;
        let name = clean(f.name.value);
        if (type === 'PTR') name = reverseName(name) || name;
        const raw = valueControl(form).value;
        return {
            name, type, value: type === 'TXT' ? raw.replace(/^[\r\n]+|[\r\n]+$/g, '') : raw.trim(),
            ttl: n.ttl, priority: n.priority || 0, weight: n.weight || 0, port: n.port || 0,
            ptr: (type === 'A' || type === 'AAAA') && f.ptr.checked, enabled: f.enabled.checked, managed_by: managedBy,
        };
    }

    async function saveRecord(form, button) {
        clearErrors(form);
        const body = recordBody(form);
        if (!body) { recordDialog().dataset.dirty = '1'; return; }
        await busy(button, async () => {
            try {
                if (editing === null) await api('/api/records', { method: 'POST', body });
                else await api('/api/records/' + editing, { method: 'PUT', body });
                delete recordDialog().dataset.dirty;
                recordDialog().close();
                toast('success', 'Gespeichert.');
                swap();
            } catch (e) {
                recordDialog().dataset.dirty = '1';
                fail(e, form);
            }
        });
    }

    async function toggleRecord(sw) {
        const r = rowData(sw, 'record');
        const enabled = sw.getAttribute('aria-checked') === 'true';
        const body = { name: r.name, type: r.type, value: r.value, ttl: r.ttl, priority: r.priority, weight: r.weight, port: r.port,
            ptr: r.ptr, enabled, managed_by: r.managed_by || '' };
        try {
            await api('/api/records/' + r.id, { method: 'PUT', body });
            toast('success', r.name + ' (' + r.type + ')' + (enabled ? ' ist aktiv.' : ' ist aus.'));
        } catch (e) {
            sw.setAttribute('aria-checked', String(!enabled));
            fail(e);
        }
        swap();
    }

    async function removeRecord(button) {
        const r = rowData(button, 'record');
        let ask;
        if (r.managed_by === 'core') {
            ask = { title: 'Eintrag „' + r.name + '“ von Core löschen?', text: r.name + ' (' + r.type + ') hat PK95 Core für eine ausgerollte App angelegt. ' +
                'Core kann ihn wieder anlegen, etwa beim DNS-Abgleich nach einer neuen LAN-IP. Dauerhaft abschalten lässt sich das unter Automatik.' };
        } else {
            const value = r.value.length > 60 ? r.value.slice(0, 60) + '...' : r.value;
            ask = { title: 'Eintrag „' + r.name + '“ löschen?', text: r.name + ' (' + r.type + ' → ' + value + ') wird gelöscht.' };
        }
        if (!(await confirm({ ...ask, button: 'Löschen' }))) return;
        try {
            await remove('/api/records/' + r.id);
            toast('success', 'Eintrag gelöscht.');
            swap();
        } catch (e) { fail(e); }
    }

    // ------------------------------------------------------------------ events

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if (hit('[data-zone-new]')) openZone(null);
        else if ((el = hit('[data-zone-edit]'))) openZone(rowData(el, 'zone'));
        else if ((el = hit('[data-zone-delete]'))) removeZone(el);
        else if ((el = hit('a[data-zone-show]')) && !e.metaKey && !e.ctrlKey && !e.shiftKey && e.button === 0) {
            e.preventDefault();
            navigate({ zone: el.dataset.zoneShow });
        } else if (hit('[data-record-new]')) openRecord(null);
        else if ((el = hit('[data-record-edit]'))) openRecord(rowData(el, 'record'));
        else if ((el = hit('[data-record-delete]'))) removeRecord(el);
        else if (hit('[data-filter-reset]')) {
            clearTimeout(typing);
            navigate({ zone: '', type: '', q: '' });
        }
    });

    document.addEventListener('pk-change', (e) => {
        let sw;
        if ((sw = e.target.closest?.('[data-zone-toggle]'))) toggleZone(sw);
        else if ((sw = e.target.closest?.('[data-record-toggle]'))) toggleRecord(sw);
    });

    document.addEventListener('input', (e) => {
        if (e.target.matches?.('[data-zone-form] [name="name"]')) zonePublic(e.target.form);
    });
    document.addEventListener('change', (e) => {
        if (e.target.matches?.('[data-record-form] [name="type"]')) showType(e.target.form);
    });

    document.addEventListener('submit', (e) => {
        if (e.target.matches('[data-zone-form]')) {
            e.preventDefault();
            saveZone(e.target, e.submitter);
        } else if (e.target.matches('[data-record-form]')) {
            e.preventDefault();
            saveRecord(e.target, e.submitter);
        }
    });
})();
