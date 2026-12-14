package demo

// The sample data of PK95 Core's demo (app/Demo/Apps/DnsDemo.php, Core v1.39.0), taken over
// 1:1: the names, numbers and states of the Muster GmbH network.

const (
	quad9      = "https://dns.quad9.net/dns-query"
	cloudflare = "https://cloudflare-dns.com/dns-query"
	adUpstream = "127.0.0.1:5300"
	routerIP   = "192.168.10.1"
	proxyIP    = "192.168.10.5"
	printerEG  = "192.168.10.40"

	// printerDown: seconds since drucker-eg (down in PK95 Uptime) last asked.
	printerDown = 3*3600 + 14*60
	// uptime the status reports: the sample server has been running for a while.
	uptime = 9*86400 + 4*3600 + 1260
)

// device kinds
const (
	kindPC     = 'c'
	kindPhone  = 'm'
	kindServer = 's'
	kindIoT    = 'i'
)

// device: reverse-DNS host name, share of the queries, share blocked, kind.
type device struct {
	ip      string
	host    string
	weight  float64
	blocked float64
	kind    byte
}

var devices = []device{
	{"192.168.10.114", "mac-becker.fritz.box", 13.0, 0.11, kindPC},
	{"192.168.10.101", "nb-schmidt.fritz.box", 9.0, 0.16, kindPC},
	{"192.168.10.103", "nb-wagner.fritz.box", 8.0, 0.19, kindPC},
	{"192.168.10.102", "nb-weber.fritz.box", 7.5, 0.21, kindPC},
	{"192.168.10.104", "nb-hoffmann.fritz.box", 7.0, 0.13, kindPC},
	{"192.168.10.105", "nb-koch.fritz.box", 6.5, 0.14, kindPC},
	{"192.168.10.110", "pc-empfang.fritz.box", 5.5, 0.23, kindPC},
	{"192.168.10.113", "pc-technik1.fritz.box", 5.5, 0.12, kindPC},
	{"192.168.10.111", "pc-buchhaltung1.fritz.box", 5.0, 0.15, kindPC},
	{"192.168.10.112", "pc-buchhaltung2.fritz.box", 4.5, 0.16, kindPC},
	{"192.168.10.150", "iphone-schmidt.fritz.box", 4.5, 0.27, kindPhone},
	{"192.168.10.151", "iphone-weber.fritz.box", 4.0, 0.31, kindPhone},
	{"192.168.10.153", "iphone-wagner.fritz.box", 3.5, 0.26, kindPhone},
	{"192.168.10.152", "pixel-becker.fritz.box", 3.0, 0.24, kindPhone},
	{"192.168.10.60", "homeassistant.fritz.box", 4.0, 0.07, kindIoT},
	{"192.168.10.10", "srv-dc01.fritz.box", 3.5, 0.02, kindServer},
	{"192.168.10.51", "nextcloud.fritz.box", 2.5, 0.01, kindServer},
	{"192.168.10.12", "srv-file01.fritz.box", 1.8, 0.01, kindServer},
	{"192.168.10.20", "nas01.fritz.box", 1.6, 0.03, kindServer},
	{"192.168.10.2", "pve1.fritz.box", 1.4, 0.0, kindServer},
	{"192.168.10.3", "pve2.fritz.box", 1.2, 0.0, kindServer},
	{"192.168.10.53", "gitea.fritz.box", 0.9, 0.0, kindServer},
	{"192.168.10.55", "paperless.fritz.box", 0.8, 0.01, kindServer},
	{"192.168.10.41", "drucker-og.fritz.box", 0.5, 0.04, kindIoT},
	{printerEG, "drucker-eg.fritz.box", 0.2, 0.04, kindIoT},
}

// unfiltered: the Proxmox hosts (client "Proxmox-Hosts" without filtering).
var unfiltered = map[string]bool{"192.168.10.2": true, "192.168.10.3": true}

// answered is a name that gets an answer: weight, country, IPv4 and IPv6 answer, the device
// kinds that ask for it, and how: "" upstream, "record"/"zone" own entries, "ad" forwarded
// to PK95 AD, "allow" an allow list.
type answered struct {
	name    string
	weight  float64
	country string
	v4, v6  string
	kinds   string
	via     string
}

var allowedNames = []answered{
	{"outlook.office365.com", 62, "IE", "52.97.183.146, 52.97.201.226", "2603:1026:c0b::2", "cm", ""},
	{"login.microsoftonline.com", 48, "IE", "20.190.159.68, 40.126.31.69", "2603:1026:3000:c0::5", "cm", ""},
	{"teams.microsoft.com", 41, "NL", "52.113.194.132", "", "cm", ""},
	{"www.google.com", 36, "DE", "142.250.185.68", "2a00:1450:4001:829::2004", "cm", ""},
	{"nextcloud.muster.example", 33, "", proxyIP, "", "cm", "record"},
	{"ad.muster.example", 28, "", "192.168.10.10", "", "cs", "ad"},
	{"graph.microsoft.com", 24, "IE", "20.190.160.20", "", "cm", ""},
	{"api.datev.de", 21, "DE", "193.27.50.164", "", "c", ""},
	{"clients4.google.com", 18, "DE", "142.250.186.142", "2a00:1450:4001:80b::200e", "cm", ""},
	{"portal.office.com", 16, "NL", "52.109.76.240", "", "c", ""},
	{"update.googleapis.com", 15, "DE", "172.217.16.195", "", "c", ""},
	{"ocsp.digicert.com", 14, "US", "192.229.211.108", "", "cs", ""},
	{"fonts.gstatic.com", 13, "DE", "142.250.185.99", "", "cm", ""},
	{"git.muster.example", 12, "", proxyIP, "", "cs", "record"},
	{"web.whatsapp.com", 11, "DE", "157.240.0.53", "", "cm", ""},
	{"www.youtube.com", 11, "DE", "142.250.181.238", "2a00:1450:4001:81c::200e", "cm", ""},
	{"wiki.muster.example", 10, "", proxyIP, "", "c", "record"},
	{"gateway.icloud.com", 10, "US", "17.248.211.67", "", "m", ""},
	{"de.wikipedia.org", 9, "NL", "185.15.59.224", "2a02:ec80:300:ed1a::1", "cm", ""},
	{"www.amazon.de", 9, "IE", "52.95.115.255", "", "cm", ""},
	{"deb.debian.org", 8, "US", "151.101.38.132", "", "s", ""},
	{"download.proxmox.com", 7, "AT", "212.224.123.70", "", "s", ""},
	{"vault.muster.example", 7, "", proxyIP, "", "cm", "record"},
	{"_ldap._tcp.dc._msdcs.ad.muster.example", 6, "", "SRV 0 100 389 srv-dc01.ad.muster.example", "", "c", "ad"},
	{"api.github.com", 6, "DE", "140.82.121.6", "", "cs", ""},
	{"www.elster.de", 6, "DE", "193.109.238.75", "", "c", ""},
	{"paperless.muster.example", 6, "", proxyIP, "", "c", "record"},
	{"connectivitycheck.gstatic.com", 6, "DE", "142.250.185.67", "", "m", ""},
	{"nas01.muster.internal", 5, "", "192.168.10.20", "", "cs", "zone"},
	{"www.tagesschau.de", 5, "DE", "23.62.226.181", "", "cm", ""},
	{"mtalk.google.com", 4, "DE", "142.250.102.188", "", "m", ""},
	{"services.home-assistant.io", 4, "US", "104.26.4.238", "", "i", ""},
	{"de.pool.ntp.org", 4, "DE", "178.63.9.212", "", "is", ""},
	{"api.spotify.com", 4, "US", "35.186.224.25", "", "m", ""},
	{"www.googleadservices.com", 3, "DE", "142.250.186.66", "", "cm", "allow"},
	{"drucker-og.muster.internal", 2, "", "192.168.10.41", "", "c", "zone"},
}

// blockedName is a name that is blocked: weight, reason, list id or service id, rule,
// country and the device kinds that ask for it.
type blockedName struct {
	name    string
	weight  float64
	reason  string // "list", "custom", "service"
	list    int64
	service string
	rule    string
	country string
	kinds   string
}

var blockedNames = []blockedName{
	{"self.events.data.microsoft.com", 40, "list", 2, "", "||data.microsoft.com^", "US", "c"},
	{"settings-win.data.microsoft.com", 26, "custom", 0, "", "||settings-win.data.microsoft.com^", "US", "c"},
	{"app-measurement.com", 24, "list", 1, "", "||app-measurement.com^", "US", "m"},
	{"www.googletagmanager.com", 22, "list", 1, "", "||googletagmanager.com^", "DE", "cm"},
	{"googleads.g.doubleclick.net", 19, "list", 1, "", "||doubleclick.net^", "DE", "cm"},
	{"mobile.events.data.microsoft.com", 17, "list", 2, "", "||data.microsoft.com^", "IE", "cm"},
	{"www.google-analytics.com", 15, "list", 1, "", "||google-analytics.com^", "DE", "cm"},
	{"incoming.telemetry.mozilla.org", 12, "list", 2, "", "||telemetry.mozilla.org^", "US", "c"},
	{"connect.facebook.net", 11, "list", 1, "", "||connect.facebook.net^", "DE", "cm"},
	{"metrics.icloud.com", 10, "list", 2, "", "||metrics.icloud.com^", "US", "m"},
	{"pagead2.googlesyndication.com", 9, "list", 1, "", "||googlesyndication.com^", "DE", "cm"},
	{"browser.events.data.msn.com", 8, "list", 2, "", "||events.data.msn.com^", "US", "c"},
	{"bat.bing.com", 7, "list", 1, "", "||bat.bing.com^", "US", "c"},
	{"px.ads.linkedin.com", 6, "list", 1, "", "||ads.linkedin.com^", "US", "cm"},
	{"c.amazon-adsystem.com", 6, "list", 1, "", "||amazon-adsystem.com^", "US", "cm"},
	{"www.tiktok.com", 5, "service", 0, "tiktok", "||tiktok.com^", "DE", "m"},
	{"sb.scorecardresearch.com", 5, "list", 1, "", "||scorecardresearch.com^", "US", "cm"},
	{"api.mixpanel.com", 4, "list", 2, "", "||mixpanel.com^", "US", "m"},
	{"www.temu.com", 4, "service", 0, "temu", "||temu.com^", "US", "cm"},
	{"api.segment.io", 3, "list", 2, "", "||segment.io^", "US", "ci"},
	{"analytics.tiktok.com", 3, "service", 0, "tiktok", "||tiktok.com^", "SG", "m"},
	{"vortex.data.microsoft.com", 3, "custom", 0, "", "||vortex.data.microsoft.com^", "US", "cs"},
	{"de.shein.com", 2, "service", 0, "shein", "||shein.com^", "US", "m"},
	{"cdn-telemetry.example-updater.top", 2, "list", 3, "", "||example-updater.top^", "RU", "c"},
	{"dhl-zustellung-paket.info", 1, "list", 4, "", "||dhl-zustellung-paket.info^", "NL", "cm"},
}

// countryBlockedNames are answered, but every address is in a blocked country.
var countryBlockedNames = []struct{ name, country, kinds string }{
	{"www.aliyun.com", "CN", "c"},
	{"hm.baidu.com", "CN", "cm"},
	{"yandex.ru", "RU", "c"},
}

// sampleList: name, url, kind, enabled, rules, updated (minutes ago). Ids 1–6 in this order.
type sampleList struct {
	name, url, kind string
	enabled         bool
	rules           int
	minutes         int
}

var sampleLists = []sampleList{
	{"AdGuard DNS filter", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt", "block", true, 71482, 197},
	{"HaGeZi Multi Normal", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt", "block", true, 248316, 197},
	{"HaGeZi Threat Intelligence Feeds", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt", "block", true, 612047, 196},
	{"Phishing Army", "https://phishing.army/download/phishing_army_blocklist.txt", "block", true, 151302, 196},
	{"OISD Big", "https://big.oisd.nl/", "block", false, 0, 0},
	{"HaGeZi Allowlist Referral", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/whitelist-referral.txt", "allow", true, 2184, 197},
}

// blockedServices are blocked for everybody.
var blockedServices = []string{"tiktok", "temu", "shein", "aliexpress", "deepseek", "roblox", "9gag", "tinder"}

// sampleClient: name, ids, own settings (nil: global), own services (nil: global), created
// (days ago).
type sampleClient struct {
	name       string
	ids        []string
	filter     *bool
	safesearch bool
	services   []string
	days       int
}

var (
	yes = true
	no  = false
)

var sampleClients = []sampleClient{
	{"PC-EMPFANG", []string{"192.168.10.110"}, &yes, true,
		[]string{"tiktok", "instagram", "facebook", "netflix", "twitch", "steam", "epicgames", "roblox", "temu", "shein"}, 41},
	{"Buchhaltung", []string{"192.168.10.111", "192.168.10.112"}, nil, false,
		[]string{"tiktok", "temu", "shein", "aliexpress", "deepseek", "roblox", "9gag", "tinder", "netflix", "twitch", "steam", "primevideo"}, 38},
	{"Proxmox-Hosts", []string{"192.168.10.2", "192.168.10.3"}, &no, false, nil, 52},
}

// country: share of the answers (%), share of the list-blocked queries (%), clients (max).
type country struct {
	code                string
	share, blockedShare float64
	clients             int
}

var countries = []country{
	{"DE", 38.0, 14.0, 31}, {"US", 26.5, 49.0, 30}, {"IE", 9.4, 7.5, 27}, {"NL", 7.1, 6.0, 26},
	{"FR", 3.2, 3.1, 19}, {"GB", 2.7, 2.4, 18}, {"SE", 1.5, 0.6, 12}, {"CH", 1.2, 0.3, 9},
	{"FI", 1.0, 0.2, 7}, {"AT", 0.9, 0.2, 8}, {"BE", 0.7, 0.3, 6}, {"PL", 0.6, 0.4, 5},
	{"DK", 0.45, 0.2, 5}, {"SG", 0.35, 2.1, 6}, {"JP", 0.25, 0.9, 4}, {"CA", 0.22, 0.8, 4},
	{"IT", 0.2, 0.3, 4}, {"ES", 0.18, 0.2, 3}, {"CN", 0.12, 3.6, 5}, {"NO", 0.08, 0.05, 3},
	{"RU", 0.06, 1.8, 3}, {"AU", 0.05, 0.1, 2}, {"IN", 0.05, 0.9, 2}, {"BR", 0.04, 0.5, 2},
}

// geoBlocked is the country filter.
var geoBlocked = []string{"CN", "IR", "KP", "RU"}

// Queries per hour of a local day: always (servers, phones, IoT) and office work (weekdays).
var (
	night = [24]float64{410, 380, 360, 350, 360, 390, 520, 700, 760, 760, 750, 740, 760, 750, 740, 740, 720, 690, 620, 560, 520, 490, 460, 430}
	work  = [24]float64{0, 0, 0, 0, 0, 0, 380, 1500, 4400, 5400, 5250, 5050, 3550, 4650, 5100, 4800, 3900, 2300, 900, 300, 150, 80, 40, 10}
	// weekday (ISO, Monday = 1) → share of the office work
	weekday = [8]float64{0, 1.0, 1.04, 0.98, 1.02, 0.86, 0.18, 0.08}
)

// upstreamShare: the forwarded queries per upstream and their answer time (ms, from–to).
var upstreamShares = []struct {
	addr     string
	share    float64
	min, max float64
}{
	{quad9, 0.556, 14.2, 17.1},
	{cloudflare, 0.392, 10.8, 12.9},
	{adUpstream, 0.038, 0.7, 1.3},
	{routerIP, 0.014, 1.6, 2.6},
}

const customRules = `! Eigene Regeln der Muster GmbH
! Gepflegt von der IT (Thomas Becker). Bitte jede Änderung kurz kommentieren.

! --- Telemetrie von Windows und Office ---
||settings-win.data.microsoft.com^
||vortex.data.microsoft.com^
||watson.telemetry.microsoft.com^

! --- Werbung und Tracking, die die Listen nicht erwischen ---
||adclick.g.doubleclick.net^
||tracking.newsletter-versand.example^
/^ads?[0-9]*\.muster-werbenetz\.example$/

! --- Freigaben: von Listen fälschlich blockiert ---
@@||login.datev.de^
@@||www.elster.de^
@@||click.linksynergy.com^
@@||t.co^

! --- Nur IPv4 für den alten Scanner im EG ---
||scan.muster.internal^$dnstype=AAAA

! --- Lokale Namen in Hosts-Schreibweise ---
192.168.10.20 backup.muster.internal`

// sampleRecord: id, name, type, value, ttl, priority, weight, port, ptr, enabled, managed by,
// created (days ago).
type sampleRecord struct {
	id                 int64
	name, typ, value   string
	ttl                uint32
	prio, weight, port uint16
	ptr, enabled       bool
	managedBy          string
	days               int
}

const (
	zoneName = "muster.internal"
	zoneDays = 58
)

// rec builds a record with the defaults of DnsDemo (ttl 300, enabled).
func rec(id int64, name, typ, value string, days int, opts ...func(*sampleRecord)) sampleRecord {
	r := sampleRecord{id: id, name: name, typ: typ, value: value, ttl: 300, enabled: true, days: days}
	for _, o := range opts {
		o(&r)
	}
	return r
}

func withPTR(r *sampleRecord)  { r.ptr = true }
func byCore(r *sampleRecord)   { r.managedBy = "core" }
func disabled(r *sampleRecord) { r.enabled = false }

var sampleRecords = []sampleRecord{
	// published apps: Core keeps them pointing at PK95 Proxy
	rec(101, "nextcloud.muster.example", "A", proxyIP, 47, byCore),
	rec(102, "vault.muster.example", "A", proxyIP, 47, byCore),
	rec(103, "git.muster.example", "A", proxyIP, 39, byCore),
	rec(104, "wiki.muster.example", "A", proxyIP, 39, byCore),
	rec(105, "paperless.muster.example", "A", proxyIP, 26, byCore),
	rec(106, "status.muster.example", "A", proxyIP, 44, byCore),
	rec(107, "home.muster.example", "A", proxyIP, 52),
	// muster.internal
	rec(10, "router.muster.internal", "A", routerIP, 58, withPTR),
	rec(11, "pve1.muster.internal", "A", "192.168.10.2", 58, withPTR),
	rec(12, "pve2.muster.internal", "A", "192.168.10.3", 58, withPTR),
	rec(13, "pk95.muster.internal", "A", proxyIP, 58, withPTR),
	rec(14, "nas01.muster.internal", "A", "192.168.10.20", 58, withPTR),
	rec(15, "ap-eg.muster.internal", "A", "192.168.10.30", 57),
	rec(16, "ap-og.muster.internal", "A", "192.168.10.31", 57),
	rec(17, "drucker-eg.muster.internal", "A", printerEG, 57, withPTR),
	rec(18, "drucker-og.muster.internal", "A", "192.168.10.41", 57, withPTR),
	rec(19, "drucker.muster.internal", "CNAME", "drucker-og.muster.internal", 1, func(r *sampleRecord) { r.ttl = 60 }),
	rec(20, "homeassistant.muster.internal", "A", "192.168.10.60", 50, withPTR),
	rec(21, "_ipp._tcp.muster.internal", "SRV", "drucker-og.muster.internal", 57, func(r *sampleRecord) { r.port = 631 }),
	rec(22, "muster.internal", "TXT", "Interne Zone der Muster GmbH, gepflegt in PK95 DNS", 58),
	rec(23, "test-vm.muster.internal", "A", "192.168.10.99", 12, disabled),
}
