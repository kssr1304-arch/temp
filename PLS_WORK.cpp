/*
 * ============================================================================
 * Project: THE GREEN CORRIDOR — Intersection Signal RSU Firmware (ESP32 #2)
 * Features:
 *   - Wi-Fi Station (WIFI_STA) Client joining common Wi-Fi/Hotspot with NVS
 *     persistence & CLI commands (set ssid, set pass, save, wifi connect)
 *   - Hosts lightweight, phone-accessible Backend Status & Stuck-Override
 *     webpage at http://<RSU_IP>/ (Greyish-Black UI) + JSON API (/api/state,
 *     /api/stuck) shared between OBU, Signal RSU, and Phone
 *   - Supports SERVER Mode (Void Linux Tailscale) & HOST Mode (Local RSU IP)
 *   - 3.2s Radar Boot Animation, Clean OLED + Live Detection Radar Sweep,
 *     AES-128 Decryption, Latched RPD (-64 dBm) Gate & CLI Shell
 * ============================================================================
 */

#include <Arduino.h>
#include <WiFi.h>
#include <ESPmDNS.h>
#include <WebServer.h>
#include <Preferences.h>
#include <Wire.h>
#include <SPI.h>
#include <RF24.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include "mbedtls/aes.h"

#define NRF_CE_PIN      4
#define NRF_CSN_PIN     5
#define LED_RED_PIN     25
#define LED_YELLOW_PIN  26
#define LED_GREEN_PIN   27
#define BUZZER_PIN      33
#define STATUS_LED_PIN  2

#define SCREEN_WIDTH    128
#define SCREEN_HEIGHT   64
#define OLED_RESET      -1

Preferences prefs;
WebServer server(80);
Adafruit_SSD1306 display(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, OLED_RESET);
RF24 radio(NRF_CE_PIN, NRF_CSN_PIN);
const uint8_t rfPipe[5] = {'G', 'C', 'O', 'R', '1'};

// Shared 128-bit Municipal Key (Matches OBU ESP32 #1)
const uint8_t AES_KEY[16] = {
  0x47, 0x43, 0x4F, 0x52, 0x5F, 0x53, 0x49, 0x48,
  0x5F, 0x32, 0x30, 0x32, 0x36, 0x5F, 0x4B, 0x45
};
const uint8_t AUTH_SALT[4] = {0xCA, 0xFE, 0xBA, 0xBE};

struct __attribute__((packed)) EncryptedPerimeterPacket {
  uint32_t rolling_nonce;    // 4 bytes
  uint8_t  cipher_block[16]; // 16 bytes
  uint8_t  field_id;         // 1 byte
  uint8_t  chunk_idx;        // 1 byte
  char     text_chunk[10];   // 10 bytes -> Total = 32 bytes
};

struct RsuConfig {
  String rsuId;
  String wifiSsid;
  String wifiPass;
  String brokerMode; // "SERVER" (Void Linux Tailscale) or "HOST" (Local RSU Wi-Fi Broker)
  uint8_t rfChannel;
} cfg;

enum TrafficPhase {
  PHASE_NORMAL_RED,
  PHASE_NORMAL_YELLOW,
  PHASE_NORMAL_GREEN,
  PHASE_PREEMPT_YELLOW_CLEAR,
  PHASE_PREEMPT_GREEN,
  PHASE_STUCK_HOLD_RED,
  PHASE_BACKEND_FORCED_GREEN
};

TrafficPhase currentPhase = PHASE_NORMAL_RED;

bool radioOnline           = false;
bool oledReady             = false;
bool useRpdPerimeterGate   = true;
bool lastRpdHigh           = false;
unsigned long lastRpdHighMs = 0;
bool insidePerimeter       = false;
uint8_t consecutiveHits    = 0;

uint32_t lastValidNonce        = 0;
uint32_t validPacketCount      = 0;
unsigned long lastAnyValidRxMs = 0;
unsigned long lastRxWatchdogMs = 0;

unsigned long lastPerimeterRxTime = 0;
unsigned long preemptStartTime    = 0;
unsigned long phaseStartTime      = 0;

const unsigned long WATCHDOG_TIMEOUT_MS = 2200;
const unsigned long YELLOW_CLEARANCE_MS = 2500;
const unsigned long MAX_PREEMPT_MS      = 90000;

String chunks[10][5];
String ambUnitId       = "KA-01-ALS-01";
String ambLocation     = "HAL Old Airport Rd";
String ambDestination  = "Manipal Hospital";
String ambScale        = "Level 4";
String ambCriticality  = "Critical";
String ambStatus       = "Monitoring";
String ambSos          = "STANDBY";
String ambOriginCoords = "12.9562, 77.7011";
String ambDestCoords   = "12.9582, 77.6485";
bool isStuckAlert      = false;
bool hostStuckOverride = false;
bool stuckAmbulanceEnteredPerimeter = false;
String hostStuckReason = "None";

unsigned long lastSirenToggle  = 0;
bool sirenState                = false;
unsigned long lastJsonEmitTime = 0;
unsigned long lastOledAnimTime = 0;
bool pendingJsonEmit           = false;
String serialCmdBuffer         = "";
bool manualPhaseLock           = false;

void loadConfigFromNvs() {
  prefs.begin("gcor_rsu", false);
  cfg.rsuId      = prefs.isKey("rsuId")  ? prefs.getString("rsuId", "RSU-HAL-01") : "RSU-HAL-01";
  cfg.wifiSsid   = prefs.isKey("ssid")   ? prefs.getString("ssid", "Excitel_SIVAJAY_2.4Ghz") : "Excitel_SIVAJAY_2.4Ghz";
  cfg.wifiPass   = prefs.isKey("pass")   ? prefs.getString("pass", "Good4$all") : "Good4$all";
  cfg.brokerMode = prefs.isKey("bmode")  ? prefs.getString("bmode", "SERVER") : "SERVER";
  cfg.rfChannel  = prefs.isKey("ch")     ? prefs.getUChar("ch", 88) : 88;
  prefs.end();
}

void saveConfigToNvs() {
  prefs.begin("gcor_rsu", false);
  prefs.putString("rsuId", cfg.rsuId);
  prefs.putString("ssid", cfg.wifiSsid);
  prefs.putString("pass", cfg.wifiPass);
  prefs.putString("bmode", cfg.brokerMode);
  prefs.putUChar("ch", cfg.rfChannel);
  prefs.end();
}

void configureRxRadio() {
  radio.setChannel(cfg.rfChannel);
  radio.setDataRate(RF24_1MBPS);
  radio.setCRCLength(RF24_CRC_16);
  radio.setPayloadSize(sizeof(EncryptedPerimeterPacket));
  radio.setAutoAck(false);
  radio.enableDynamicAck();
  radio.setPALevel(RF24_PA_MIN);
  radio.openReadingPipe(1, rfPipe);
  radio.flush_rx();
  radio.startListening();
}

void setTrafficLeds(bool r, bool y, bool g) {
  digitalWrite(LED_RED_PIN,    r ? HIGH : LOW);
  digitalWrite(LED_YELLOW_PIN, y ? HIGH : LOW);
  digitalWrite(LED_GREEN_PIN,  g ? HIGH : LOW);
}

void updateLedsForCurrentPhase() {
  switch (currentPhase) {
    case PHASE_NORMAL_RED:
    case PHASE_STUCK_HOLD_RED:
      setTrafficLeds(true, false, false);
      break;
    case PHASE_NORMAL_YELLOW:
    case PHASE_PREEMPT_YELLOW_CLEAR:
      setTrafficLeds(false, true, false);
      break;
    case PHASE_NORMAL_GREEN:
    case PHASE_PREEMPT_GREEN:
    case PHASE_BACKEND_FORCED_GREEN:
      setTrafficLeds(false, false, true);
      break;
  }
}

String getPhaseName() {
  switch (currentPhase) {
    case PHASE_NORMAL_RED:           return "NORMAL_RED";
    case PHASE_NORMAL_YELLOW:        return "NORMAL_YELLOW";
    case PHASE_NORMAL_GREEN:         return "NORMAL_GREEN";
    case PHASE_PREEMPT_YELLOW_CLEAR: return "PREEMPT_YELLOW";
    case PHASE_PREEMPT_GREEN:        return "PREEMPT_GREEN";
    case PHASE_STUCK_HOLD_RED:       return "STUCK_HOLD_RED";
    case PHASE_BACKEND_FORCED_GREEN: return "BACKEND_GREEN";
    default:                         return "NORMAL_RED";
  }
}

String sanitizeStr(String s) {
  s.replace("\"", "'");
  s.replace("\n", " ");
  s.replace("\r", " ");
  return s;
}

String buildStateJson() {
  String ipStr = (WiFi.status() == WL_CONNECTED) ? WiFi.localIP().toString() : "0.0.0.0";
  char buf[720];
  snprintf(buf, sizeof(buf),
    "{\"rsu_id\":\"%s\",\"ambulance_id\":\"%s\",\"location\":\"%s\",\"destination\":\"%s\","
    "\"origin_coords\":\"%s\",\"dest_coords\":\"%s\",\"scale\":\"%s\",\"criticality\":\"%s\","
    "\"status\":\"%s\",\"sos\":\"%s\",\"is_stuck\":%s,\"rpd_high\":%s,\"inside_perimeter\":%s,"
    "\"phase\":\"%s\",\"broker_mode\":\"%s\",\"rsu_ip\":\"%s\",\"nonce\":%lu,\"seq\":%lu}",
    sanitizeStr(cfg.rsuId).c_str(), sanitizeStr(ambUnitId).c_str(),
    sanitizeStr(ambLocation).c_str(), sanitizeStr(ambDestination).c_str(),
    sanitizeStr(ambOriginCoords).c_str(), sanitizeStr(ambDestCoords).c_str(),
    sanitizeStr(ambScale).c_str(), sanitizeStr(ambCriticality).c_str(),
    sanitizeStr(ambStatus).c_str(), sanitizeStr(ambSos).c_str(),
    (isStuckAlert || hostStuckOverride) ? "true" : "false",
    lastRpdHigh ? "true" : "false",
    insidePerimeter ? "true" : "false",
    getPhaseName().c_str(),
    sanitizeStr(cfg.brokerMode).c_str(),
    ipStr.c_str(),
    (unsigned long)lastValidNonce,
    (unsigned long)validPacketCount
  );
  return String(buf);
}

void emitTelemetryJson() {
  Serial.println(buildStateJson());
}

void renderOledInfo() {
  if (!oledReady) return;
  display.clearDisplay();
  display.setTextWrap(false);

  bool ambulanceActive = insidePerimeter ||
                         currentPhase == PHASE_PREEMPT_GREEN ||
                         currentPhase == PHASE_PREEMPT_YELLOW_CLEAR ||
                         currentPhase == PHASE_BACKEND_FORCED_GREEN;

  if (currentPhase == PHASE_BACKEND_FORCED_GREEN) {
    display.fillRect(0, 0, 128, 12, SSD1306_WHITE);
    display.setTextColor(SSD1306_BLACK, SSD1306_WHITE);
    display.setCursor(4, 2);
    display.print(cfg.brokerMode == "HOST" ? F(">> HOST VERIFIED GRN") : F(">> VOID BACKEND GREEN"));
  } else if (ambulanceActive) {
    display.fillRect(0, 0, 128, 12, SSD1306_WHITE);
    display.setTextColor(SSD1306_BLACK, SSD1306_WHITE);
    display.setCursor(4, 2);
    display.print(F(">> AMBULANCE RADAR <<"));
  } else {
    display.drawRect(0, 0, 128, 12, SSD1306_WHITE);
    display.setTextColor(SSD1306_WHITE);
    display.setCursor(6, 2);
    display.print(F("RSU PERIMETER RADAR"));
  }

  display.setTextColor(SSD1306_WHITE);
  display.setTextSize(1);
  display.setCursor(0, 15);
  display.print(F("SIG: "));
  display.print(getPhaseName());

  display.setCursor(0, 25);
  display.print(F("RPD:"));
  display.print(lastRpdHigh ? F("1(IN)") : F("0(OUT)"));
  display.print(F(" ["));
  display.print(cfg.brokerMode);
  display.print(F("]"));

  if (ambulanceActive) {
    int cx = 64, cy = 44;
    uint8_t frame = (millis() / 85) % 12;
    int pulseR = 3 + (frame % 6) * 2;
    display.drawCircle(cx, cy, 10, SSD1306_WHITE);
    display.drawCircle(cx, cy, pulseR, SSD1306_WHITE);
    display.fillCircle(cx, cy, 2, SSD1306_WHITE);
    float ang = frame * 0.52f;
    display.drawLine(cx, cy, cx + (int)(cos(ang) * 10), cy + (int)(sin(ang) * 10), SSD1306_WHITE);
  }

  display.drawLine(0, 56, 128, 56, SSD1306_WHITE);
  display.setCursor(0, 57);
  display.print(F("N#"));
  display.print(lastValidNonce);
  display.setCursor(56, 57);
  display.print(useRpdPerimeterGate ? F("[GATE:-64dB]") : F("[FULL-RNG]"));

  display.display();
}

void triggerVerifiedSignalGreen(const String& sourceLabel) {
  manualPhaseLock = true;
  insidePerimeter = true;
  stuckAmbulanceEnteredPerimeter = false;
  preemptStartTime = millis();
  currentPhase = PHASE_BACKEND_FORCED_GREEN;
  updateLedsForCurrentPhase();
  renderOledInfo();
  emitTelemetryJson();
  Serial.println("[SIGNAL-GREEN] Verified override active (" + sourceLabel + ")");
}

void restoreNormalSignal() {
  manualPhaseLock = false;
  insidePerimeter = false;
  isStuckAlert = false;
  hostStuckOverride = false;
  stuckAmbulanceEnteredPerimeter = false;
  currentPhase = PHASE_NORMAL_RED;
  phaseStartTime = millis();
  updateLedsForCurrentPhase();
  renderOledInfo();
  emitTelemetryJson();
  Serial.println(F("[RSU] Restored Autonomous RF & Cyclic Mode"));
}

String scanWifiNetworksJson() {
  int n = WiFi.scanNetworks();
  String json = "{\"networks\":[";
  for (int i = 0; i < n; i++) {
    if (i > 0) json += ",";
    String s = WiFi.SSID(i);
    s.replace("\"", "'");
    json += "{\"ssid\":\"" + s + "\",\"rssi\":" + String(WiFi.RSSI(i)) +
            ",\"secure\":" + String(WiFi.encryptionType(i) != WIFI_AUTH_OPEN ? "true" : "false") + "}";
  }
  json += "]}";
  WiFi.scanDelete();
  return json;
}

String connectToConfiguredWifi() {
  if (cfg.wifiSsid.length() == 0) {
    return "[WIFI] No SSID configured. Run: set ssid <name>, set pass <pwd>, save, wifi connect";
  }
  MDNS.end();
  WiFi.disconnect(false, false);
  delay(100);
  if (WiFi.getMode() != WIFI_STA) {
    WiFi.mode(WIFI_STA);
    delay(50);
  }
  WiFi.begin(cfg.wifiSsid.c_str(), cfg.wifiPass.c_str());

  unsigned long startWait = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - startWait < 8000) {
    delay(250);
  }
  if (WiFi.status() == WL_CONNECTED) {
    MDNS.begin("gcor-rsu");
    MDNS.addService("http", "tcp", 80);
    String ipUrl = "http://" + WiFi.localIP().toString();
    Serial.println("[WIFI] Connected to " + cfg.wifiSsid + " | [RSU-WIFI-IP] " + ipUrl + " | [MDNS] http://gcor-rsu.local");
    return "[WIFI] Connected to " + cfg.wifiSsid + " | [RSU-WIFI-IP] " + ipUrl + " (or http://gcor-rsu.local)";
  }
  return "[WIFI-ERR] Failed to connect to '" + cfg.wifiSsid + "'. Check SSID/password.";
}

// ============================================================================
// ON-DEMAND PHONE-ACCESSIBLE BACKEND FAILOVER PAGE (Greyish-Black Theme)
// ============================================================================
void sendCorsHeaders() {
  server.sendHeader("Access-Control-Allow-Origin", "*");
  server.sendHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  server.sendHeader("Access-Control-Allow-Headers", "Content-Type");
}

void handlePhoneBackendPage() {
  String html = F(
    "<!DOCTYPE html><html><head><meta charset='UTF-8'>"
    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<title>Green Corridor — RSU Local Backend</title><style>"
    "*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif}"
    "body{margin:0;padding:16px;background:#111317;color:#f3f4f6}"
    ".wrap{max-width:480px;margin:auto;display:flex;flex-direction:column;gap:12px}"
    ".card{background:#181b20;border:1px solid #2b303a;border-radius:16px;padding:14px}"
    ".hdr{display:flex;justify-content:space-between;align-items:center}"
    ".badge{font-size:11px;font-family:monospace;padding:4px 8px;border-radius:999px;background:#232832;color:#38bdf8;border:1px solid #374151}"
    ".grid{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px}"
    ".tile{background:#121418;border:1px solid #262b34;border-radius:12px;padding:10px}"
    ".lbl{font-size:10px;color:#9ca3af;text-transform:uppercase;font-family:monospace}"
    ".val{font-size:13px;font-weight:700;margin-top:3px;word-break:break-word}"
    "button{width:100%;padding:12px;border:none;border-radius:12px;font-weight:700;font-size:13px;cursor:pointer;margin-top:8px}"
    ".btn-red{background:#dc2626;color:#fff}.btn-grn{background:#059669;color:#fff}.btn-gry{background:#272c35;color:#e5e7eb;border:1px solid #3f4654}"
    "input{width:100%;padding:10px;border-radius:10px;border:1px solid #374151;background:#121418;color:#fff;margin-top:6px}"
    "</style></head><body><div class='wrap'>"
    "<div class='card'><div class='hdr'><div><div style='font-weight:800;font-size:15px'>GREEN CORRIDOR TMC</div>"
    "<div style='font-size:11px;color:#9ca3af'>Signal RSU Local Host Failover Console</div></div>"
    "<span class='badge' id='modeBadge'>HOST MODE</span></div></div>"
    "<div class='card'><div class='lbl'>Live Intersection &amp; Ambulance State</div>"
    "<div class='grid'>"
    "<div class='tile'><div class='lbl'>Signal Phase</div><div class='val' id='sigPhase'>--</div></div>"
    "<div class='tile'><div class='lbl'>RF Gate (-64dBm)</div><div class='val' id='rfGate'>--</div></div>"
    "<div class='tile'><div class='lbl'>Ambulance Loc</div><div class='val' id='ambLoc'>--</div></div>"
    "<div class='tile'><div class='lbl'>Destination</div><div class='val' id='ambDest'>--</div></div>"
    "</div></div>"
    "<div class='card'><div class='lbl'>Out-of-Coverage / Stuck In Traffic Override</div>"
    "<input id='reasonInp' placeholder='Reason (e.g. Stuck at Marathahalli Gridlock)' value='Stuck in traffic outside RF coverage'>"
    "<button class='btn-red' onclick='setStuck(true)'>Flag Stuck &amp; Approve Signal GREEN</button>"
    "<button class='btn-grn' onclick='setStuck(false)'>Clear Stuck &amp; Restore Normal Cycle</button>"
    "<button class='btn-gry' onclick='toggleMode()'>Switch SERVER / HOST Mode</button>"
    "</div>"
    "<div class='card'><div class='hdr'><div class='lbl'>RSU Wi-Fi Network Selector</div>"
    "<button class='btn-gry' style='width:auto;padding:5px 10px;margin:0;font-size:11px' onclick='scanWifi()'>Scan</button></div>"
    "<div id='wifiList' style='margin-top:8px;display:flex;flex-direction:column;gap:6px'></div>"
    "<div id='wifiJoinBox' style='display:none;margin-top:8px'>"
    "<div id='selSsid' style='font-size:12px;font-weight:700;color:#38bdf8'></div>"
    "<input id='wifiPwd' type='password' placeholder='Enter Wi-Fi password...'>"
    "<button class='btn-grn' onclick='joinWifi()'>Connect &amp; Save to Flash</button>"
    "</div></div></div>"
    "<script>"
    "let curMode='HOST',chosenSsid='';"
    "async function refresh(){"
    "try{const r=await fetch('/api/state');const d=await r.json();"
    "curMode=d.broker_mode||'HOST';"
    "document.getElementById('modeBadge').textContent=curMode+' MODE';"
    "document.getElementById('sigPhase').textContent=d.phase;"
    "document.getElementById('rfGate').textContent=d.inside_perimeter?'INSIDE (RPD:1)':'OUTSIDE (RPD:0)';"
    "document.getElementById('ambLoc').textContent=d.location;"
    "document.getElementById('ambDest').textContent=d.destination;"
    "}catch(e){}}"
    "async function scanWifi(){"
    "const box=document.getElementById('wifiList');box.innerHTML='<div style=\"font-size:11px;color:#9ca3af\">Scanning...</div>';"
    "try{const r=await fetch('/api/wifi/scan');const d=await r.json();box.innerHTML='';"
    "(d.networks||[]).forEach(n=>{const b=document.createElement('button');b.className='btn-gry';b.style.margin='0';b.style.textAlign='left';"
    "b.textContent=n.ssid+' ('+n.rssi+' dBm)';"
    "b.onclick=()=>{chosenSsid=n.ssid;document.getElementById('selSsid').textContent='Join: '+n.ssid;document.getElementById('wifiJoinBox').style.display='block';};"
    "box.appendChild(b);});}catch(e){}}"
    "async function joinWifi(){"
    "const p=document.getElementById('wifiPwd').value;"
    "const r=await fetch('/api/wifi/connect?ssid='+encodeURIComponent(chosenSsid)+'&pass='+encodeURIComponent(p));"
    "const d=await r.json();alert(d.message||'Done');document.getElementById('wifiJoinBox').style.display='none';refresh();}"
    "async function setStuck(st){"
    "const reason=encodeURIComponent(document.getElementById('reasonInp').value||'Stuck in traffic');"
    "await fetch('/api/stuck?active='+(st?'1':'0')+'&reason='+reason);"
    "refresh();}"
    "async function toggleMode(){"
    "const next=(curMode==='SERVER')?'host':'server';"
    "await fetch('/api/cmd?c='+encodeURIComponent('mode '+next));"
    "refresh();}"
    "setInterval(refresh,1200);refresh();"
    "</script></body></html>"
  );
  server.send(200, "text/html", html);
}

void handleApiState() {
  sendCorsHeaders();
  server.send(200, "application/json", buildStateJson());
}

void handleApiStuck() {
  sendCorsHeaders();
  String act = server.hasArg("active") ? server.arg("active") : "1";
  String reason = server.hasArg("reason") ? server.arg("reason") : "Out-of-coverage gridlock";
  if (server.hasArg("amb_id")) ambUnitId = server.arg("amb_id");
  if (server.hasArg("loc")) ambLocation = server.arg("loc");
  if (server.hasArg("dest")) ambDestination = server.arg("dest");

  if (act == "1" || act == "true") {
    hostStuckOverride = true;
    isStuckAlert = true;
    hostStuckReason = reason;
    triggerVerifiedSignalGreen("HOST_WIFI_STUCK_VERIFY: " + reason);
  } else {
    restoreNormalSignal();
  }
  server.send(200, "application/json", buildStateJson());
}

void playOpeningBootAnimation() {
  if (oledReady) {
    for (int step = 0; step < 42; step++) {
      int r1 = 4 + ((step * 3) % 26);
      int r2 = 4 + (((step + 5) * 3) % 26);
      display.clearDisplay();
      display.drawCircle(64, 33, r1, SSD1306_WHITE);
      display.drawCircle(64, 33, r2, SSD1306_WHITE);
      display.fillCircle(64, 33, 2, SSD1306_WHITE);

      float angle = step * 0.26f;
      display.drawLine(64, 33, 64 + (int)(cos(angle) * 26), 33 + (int)(sin(angle) * 26), SSD1306_WHITE);

      display.setTextColor(SSD1306_WHITE);
      display.setTextSize(1);
      display.setCursor(16, 1);
      display.print(F("GREEN CORRIDOR"));
      display.setCursor(22, 56);
      display.print(F("RSU RADAR INIT"));
      display.display();

      int p = (step / 4) % 3;
      setTrafficLeds(p == 0, p == 1, p == 2);
      delay(68);
    }

    display.clearDisplay();
    display.fillRoundRect(4, 14, 120, 36, 5, SSD1306_WHITE);
    display.setTextColor(SSD1306_BLACK, SSD1306_WHITE);
    display.setTextSize(1);
    display.setCursor(14, 21);
    display.print(F("V2X RADIO PERIMETER"));
    display.setCursor(26, 35);
    display.print(F("AES-128 ONLINE"));
    display.display();
  }

  digitalWrite(BUZZER_PIN, HIGH); delay(65);
  digitalWrite(BUZZER_PIN, LOW);  delay(50);
  digitalWrite(BUZZER_PIN, HIGH); delay(85);
  digitalWrite(BUZZER_PIN, LOW);
  delay(650);
  setTrafficLeds(true, false, false);
}

bool decryptAndVerifyBlock(const EncryptedPerimeterPacket& pkt, uint8_t& outEmerg) {
  bool streamTimedOut = (lastAnyValidRxMs == 0) || ((millis() - lastAnyValidRxMs) > 1200);
  if (!streamTimedOut && pkt.rolling_nonce <= lastValidNonce) {
    return false;
  }

  uint8_t plain[16];
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, AES_KEY, 128);
  mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT, pkt.cipher_block, plain);
  mbedtls_aes_free(&aes);

  if (memcmp(plain, AUTH_SALT, 4) != 0) return false;
  if (memcmp(&plain[11], "GCOR1", 5) != 0) return false;

  uint32_t embeddedNonce = ((uint32_t)plain[4] << 24) | ((uint32_t)plain[5] << 16) |
                           ((uint32_t)plain[6] << 8)  | ((uint32_t)plain[7]);
  if (embeddedNonce != pkt.rolling_nonce) return false;

  lastValidNonce = pkt.rolling_nonce;
  lastAnyValidRxMs = millis();
  outEmerg = plain[8];
  return true;
}

void reassembleField(uint8_t fieldId, uint8_t chunkIdx, const char* rawChunk) {
  if (fieldId < 1 || fieldId > 9 || chunkIdx > 4) return;
  char buf[11];
  memcpy(buf, rawChunk, 10);
  buf[10] = '\0';
  chunks[fieldId][chunkIdx] = String(buf);
  if (chunkIdx == 0 && strlen(buf) < 10) {
    for (int i = 1; i < 5; i++) chunks[fieldId][i] = "";
  }
  String full = "";
  for (int i = 0; i < 5; i++) full += chunks[fieldId][i];
  full.trim();
  if (!full.length()) return;

  switch (fieldId) {
    case 1: ambLocation     = full; break;
    case 2: ambDestination  = full; break;
    case 3: ambScale        = full; break;
    case 4: ambCriticality  = full; break;
    case 5: ambStatus       = full; break;
    case 6: ambSos          = full; break;
    case 7: ambOriginCoords = full; break;
    case 8: ambDestCoords   = full; break;
    case 9:
      Serial.printf("[PONG] RF PING RECEIVED from OBU (Nonce #%lu | RPD=%d)\n",
                    (unsigned long)lastValidNonce, lastRpdHigh ? 1 : 0);
      break;
  }
}

String handleCli(String cmd) {
  cmd.trim();
  if (!cmd.length()) return "";
  String lower = cmd;
  lower.toLowerCase();

  if (cmd.startsWith("BACKEND_GREEN:")) {
    triggerVerifiedSignalGreen("VOID_BACKEND:" + cmd.substring(14));
    return "OK: BACKEND_GREEN applied";
  }

  if (lower == "help") {
    return "Signal RSU CLI Commands:\n"
           "  set ssid <WIFI> | set pass <PASS> | save | wifi connect | wifi status\n"
           "  mode <server|host>  - Switch Void Linux Server vs Local RSU Host mode\n"
           "  ping | test all | status | rpd on | rpd off | phase green | phase auto";
  }
  if (lower == "wifi connect") {
    String res = connectToConfiguredWifi();
    Serial.println(res);
    return res;
  }
  if (lower == "wifi scan") {
    String scanJson = scanWifiNetworksJson();
    Serial.println("[WIFI-SCAN] " + scanJson);
    return "[WIFI-SCAN] " + scanJson;
  }
  if (lower == "wifi status") {
    String res = (WiFi.status() == WL_CONNECTED)
      ? ("[WIFI] Connected to " + cfg.wifiSsid + " | [RSU-WIFI-IP] http://" + WiFi.localIP().toString() + " | [WIFI-IP] http://" + WiFi.localIP().toString())
      : ("[WIFI] Disconnected (Configured SSID: '" + cfg.wifiSsid + "')");
    Serial.println(res);
    return res;
  }
  if (lower == "save") {
    saveConfigToNvs();
    Serial.println(F("OK: RSU Config saved to NVS Flash"));
    return "OK: Saved to NVS Flash";
  }
  if (lower == "mode server") {
    cfg.brokerMode = "SERVER";
    saveConfigToNvs();
    renderOledInfo();
    emitTelemetryJson();
    Serial.println(F("[MODE] Switched to SERVER mode (Void Linux Tailscale primary)"));
    return "OK: brokerMode=SERVER";
  }
  if (lower == "mode host") {
    cfg.brokerMode = "HOST";
    saveConfigToNvs();
    renderOledInfo();
    emitTelemetryJson();
    Serial.println(F("[MODE] Switched to HOST mode (Local Signal RSU Wi-Fi Broker)"));
    return "OK: brokerMode=HOST";
  }
  if (lower.startsWith("set ")) {
    String rest = cmd.substring(4); rest.trim();
    int sp = rest.indexOf(' ');
    if (sp > 0) {
      String key = rest.substring(0, sp); key.toLowerCase();
      String val = rest.substring(sp + 1); val.trim();
      if (key == "ssid") { cfg.wifiSsid = val; Serial.println("OK: wifiSsid=" + cfg.wifiSsid); return "OK: wifiSsid=" + cfg.wifiSsid; }
      if (key == "pass") { cfg.wifiPass = val; Serial.println("OK: wifiPass updated"); return "OK: wifiPass updated"; }
      if (key == "id")   { cfg.rsuId = val; return "OK: rsuId=" + cfg.rsuId; }
      if (key == "ch")   { cfg.rfChannel = (uint8_t)constrain(val.toInt(), 1, 125); configureRxRadio(); return "OK: ch=" + String(cfg.rfChannel); }
    }
    return "Usage: set <ssid|pass|id|ch> <value>";
  }
  if (lower == "ping") {
    Serial.printf("PONG [%s ONLINE] | Mode:%s | WiFi:%s | Nonce:#%lu | Phase:%s\n",
                  cfg.rsuId.c_str(), cfg.brokerMode.c_str(),
                  WiFi.status() == WL_CONNECTED ? WiFi.localIP().toString().c_str() : "OFFLINE",
                  (unsigned long)lastValidNonce, getPhaseName().c_str());
    emitTelemetryJson();
    return "PONG";
  }
  if (lower == "test all") {
    setTrafficLeds(true, false, false); delay(200);
    setTrafficLeds(false, true, false); delay(200);
    setTrafficLeds(false, false, true); delay(200);
    updateLedsForCurrentPhase();
    digitalWrite(BUZZER_PIN, HIGH); delay(100); digitalWrite(BUZZER_PIN, LOW);
    radioOnline = radio.isChipConnected();
    if (radioOnline) configureRxRadio();
    Serial.printf("TEST ALL -> LEDs:PASS | Buzzer:PASS | OLED:%s | nRF24:%s | WiFi:%s\n",
                  oledReady ? "PASS" : "FAIL", radioOnline ? "PASS" : "FAIL",
                  WiFi.status() == WL_CONNECTED ? WiFi.localIP().toString().c_str() : "DISCONNECTED");
    renderOledInfo();
    return "TEST ALL COMPLETE";
  }
  if (lower == "rpd on") {
    useRpdPerimeterGate = true;
    renderOledInfo();
    Serial.println(F("[RSU] RPD -64dBm Gate: ENABLED"));
    return "OK: RPD ON";
  }
  if (lower == "rpd off") {
    useRpdPerimeterGate = false;
    renderOledInfo();
    Serial.println(F("[RSU] RPD -64dBm Gate: DISABLED"));
    return "OK: RPD OFF";
  }
  if (lower == "phase green") {
    triggerVerifiedSignalGreen("MANUAL_CLI");
    return "OK: PHASE GREEN";
  }
  if (lower == "phase auto") {
    restoreNormalSignal();
    return "OK: PHASE AUTO";
  }
  if (lower == "status") {
    String wifiStr = (WiFi.status() == WL_CONNECTED)
      ? (cfg.wifiSsid + " @ [RSU-WIFI-IP] http://" + WiFi.localIP().toString())
      : "DISCONNECTED";
    Serial.printf("ID:%s | Mode:%s | WiFi:%s | Radio:%s | RPD:%d | Nonce:#%lu | Phase:%s\n",
                  cfg.rsuId.c_str(), cfg.brokerMode.c_str(), wifiStr.c_str(),
                  radioOnline ? "OK" : "ERR", lastRpdHigh ? 1 : 0,
                  (unsigned long)lastValidNonce, getPhaseName().c_str());
    return "STATUS OK";
  }
  return "Unknown command";
}

void handleApiCmdHttp() {
  sendCorsHeaders();
  String c = server.hasArg("c") ? server.arg("c") : "";
  server.send(200, "text/plain", handleCli(c));
}

void handleApiWifiScan() {
  sendCorsHeaders();
  server.send(200, "application/json", scanWifiNetworksJson());
}

void handleApiWifiConnect() {
  sendCorsHeaders();
  String ssid = server.hasArg("ssid") ? server.arg("ssid") : "";
  String pass = server.hasArg("pass") ? server.arg("pass") : "";
  if (ssid.length() == 0) {
    server.send(400, "application/json", "{\"connected\":false,\"message\":\"Missing SSID\"}");
    return;
  }
  cfg.wifiSsid = ssid;
  cfg.wifiPass = pass;
  saveConfigToNvs();
  String res = connectToConfiguredWifi();
  bool ok = (WiFi.status() == WL_CONNECTED);
  String ip = ok ? WiFi.localIP().toString() : "";
  res.replace("\"", "'");
  server.send(200, "application/json", "{\"connected\":" + String(ok ? "true" : "false") + ",\"ip\":\"" + ip + "\",\"message\":\"" + res + "\"}");
}

void setup() {
  pinMode(LED_RED_PIN, OUTPUT);
  pinMode(LED_YELLOW_PIN, OUTPUT);
  pinMode(LED_GREEN_PIN, OUTPUT);
  pinMode(BUZZER_PIN, OUTPUT);
  pinMode(STATUS_LED_PIN, OUTPUT);

  setTrafficLeds(true, false, false);
  digitalWrite(BUZZER_PIN, LOW);
  digitalWrite(STATUS_LED_PIN, LOW);

  Serial.begin(115200);
  delay(300);

  loadConfigFromNvs();

  // Connect Signal Unit to common Wi-Fi / Hotspot
  WiFi.mode(WIFI_STA);
  if (cfg.wifiSsid.length() > 0) {
    WiFi.begin(cfg.wifiSsid.c_str(), cfg.wifiPass.c_str());
    unsigned long t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 5000) {
      delay(200);
    }
  }

  Wire.begin(21, 22);
  Wire.setClock(400000);
  if (display.begin(SSD1306_SWITCHCAPVCC, 0x3C) || display.begin(SSD1306_SWITCHCAPVCC, 0x3D)) {
    oledReady = true;
  }

  SPI.begin(18, 19, 23);
  SPI.setFrequency(4000000);
  pinMode(NRF_CSN_PIN, OUTPUT);
  digitalWrite(NRF_CSN_PIN, HIGH);
  pinMode(NRF_CE_PIN, OUTPUT);
  digitalWrite(NRF_CE_PIN, LOW);

  for (int i = 0; i < 4; i++) {
    if (radio.begin() && radio.isChipConnected()) {
      radioOnline = true;
      break;
    }
    delay(120);
  }

  if (radioOnline) {
    configureRxRadio();
  }

  server.on("/", HTTP_GET, handlePhoneBackendPage);
  server.on("/api/state", HTTP_GET, handleApiState);
  server.on("/api/state", HTTP_OPTIONS, []() { sendCorsHeaders(); server.send(204); });
  server.on("/api/stuck", HTTP_GET, handleApiStuck);
  server.on("/api/stuck", HTTP_POST, handleApiStuck);
  server.on("/api/stuck", HTTP_OPTIONS, []() { sendCorsHeaders(); server.send(204); });
  server.on("/api/cmd", HTTP_GET, handleApiCmdHttp);
  server.on("/api/cmd", HTTP_OPTIONS, []() { sendCorsHeaders(); server.send(204); });
  server.on("/api/wifi/scan", HTTP_GET, handleApiWifiScan);
  server.on("/api/wifi/scan", HTTP_OPTIONS, []() { sendCorsHeaders(); server.send(204); });
  server.on("/api/wifi/connect", HTTP_GET, handleApiWifiConnect);
  server.on("/api/wifi/connect", HTTP_OPTIONS, []() { sendCorsHeaders(); server.send(204); });
  server.begin();

  playOpeningBootAnimation();
  if (WiFi.status() == WL_CONNECTED) {
    MDNS.begin("gcor-rsu");
    MDNS.addService("http", "tcp", 80);
    Serial.println("[RSU-READY] Wi-Fi Connected | [RSU-WIFI-IP] http://" + WiFi.localIP().toString() + " | [MDNS] http://gcor-rsu.local");
  } else {
    Serial.println("[RSU-READY] Wi-Fi Disconnected (use 'set ssid', 'set pass', 'save', 'wifi connect')");
  }
  phaseStartTime = millis();
  renderOledInfo();
  emitTelemetryJson();
}

void loop() {
  server.handleClient();
  unsigned long now = millis();

  while (Serial.available() > 0) {
    char c = Serial.read();
    if (c == '\n' || c == '\r') {
      if (serialCmdBuffer.length() > 0) {
        handleCli(serialCmdBuffer);
        serialCmdBuffer = "";
      }
    } else {
      serialCmdBuffer += c;
    }
  }

  if (lastRpdHigh && (now - lastRpdHighMs > 650)) {
    lastRpdHigh = false;
  }

  if (radioOnline && (now - lastRxWatchdogMs >= 1500)) {
    lastRxWatchdogMs = now;
    if (!radio.isChipConnected()) {
      if (radio.begin() && radio.isChipConnected()) {
        configureRxRadio();
      }
    } else {
      radio.startListening();
    }
  }

  if (radioOnline) {
    uint8_t pipeNum = 0;
    while (radio.available(&pipeNum)) {
      bool rpdBit = radio.testRPD();
      EncryptedPerimeterPacket pkt;
      radio.read(&pkt, sizeof(pkt));

      uint8_t emergState = 0;
      if (!decryptAndVerifyBlock(pkt, emergState)) continue;

      validPacketCount++;
      if (rpdBit) {
        lastRpdHigh = true;
        lastRpdHighMs = now;
      }

      digitalWrite(STATUS_LED_PIN, HIGH);
      reassembleField(pkt.field_id, pkt.chunk_idx, pkt.text_chunk);
      pendingJsonEmit = true;

      bool strongEnough = (!useRpdPerimeterGate) || lastRpdHigh;
      if (emergState > 0 && strongEnough) {
        if (consecutiveHits < 2) consecutiveHits++;
        if (consecutiveHits >= 2) {
          lastPerimeterRxTime = now;
          if (currentPhase == PHASE_BACKEND_FORCED_GREEN) {
            stuckAmbulanceEnteredPerimeter = true;
          }
          isStuckAlert = (emergState == 2) || hostStuckOverride;
          if (!insidePerimeter) {
            insidePerimeter = true;
            preemptStartTime = now;
            if (isStuckAlert && !hostStuckOverride) {
              currentPhase = PHASE_STUCK_HOLD_RED;
            } else if (currentPhase == PHASE_NORMAL_GREEN || currentPhase == PHASE_BACKEND_FORCED_GREEN) {
              currentPhase = PHASE_PREEMPT_GREEN;
            } else {
              currentPhase = PHASE_PREEMPT_YELLOW_CLEAR;
              phaseStartTime = now;
            }
            renderOledInfo();
            emitTelemetryJson();
          }
        }
      } else {
        if (consecutiveHits > 0) consecutiveHits--;
        if (emergState == 0 && insidePerimeter && !manualPhaseLock) {
          insidePerimeter = false;
          isStuckAlert = false;
          consecutiveHits = 0;
          currentPhase = PHASE_NORMAL_YELLOW;
          phaseStartTime = now;
          renderOledInfo();
          emitTelemetryJson();
        }
      }
      digitalWrite(STATUS_LED_PIN, LOW);
    }
  }

  if (insidePerimeter && !manualPhaseLock) {
    if (now - lastPerimeterRxTime > WATCHDOG_TIMEOUT_MS || now - preemptStartTime > MAX_PREEMPT_MS) {
      insidePerimeter = false;
      isStuckAlert = false;
      consecutiveHits = 0;
      currentPhase = PHASE_NORMAL_YELLOW;
      phaseStartTime = now;
      renderOledInfo();
      emitTelemetryJson();
    } else if (currentPhase == PHASE_PREEMPT_YELLOW_CLEAR && (now - phaseStartTime >= YELLOW_CLEARANCE_MS)) {
      currentPhase = PHASE_PREEMPT_GREEN;
      phaseStartTime = now;
      renderOledInfo();
      emitTelemetryJson();
    }
  } else if (manualPhaseLock && currentPhase == PHASE_BACKEND_FORCED_GREEN && stuckAmbulanceEnteredPerimeter) {
    // Once a stuck-approved ambulance enters the RF perimeter and then leaves, auto-restore normal cycle
    if (now - lastPerimeterRxTime > WATCHDOG_TIMEOUT_MS) {
      restoreNormalSignal();
    }
  } else if (!manualPhaseLock) {
    if (currentPhase == PHASE_NORMAL_RED && (now - phaseStartTime >= 4000)) {
      currentPhase = PHASE_NORMAL_GREEN;
      phaseStartTime = now;
      renderOledInfo();
    } else if (currentPhase == PHASE_NORMAL_GREEN && (now - phaseStartTime >= 4000)) {
      currentPhase = PHASE_NORMAL_YELLOW;
      phaseStartTime = now;
      renderOledInfo();
    } else if (currentPhase == PHASE_NORMAL_YELLOW && (now - phaseStartTime >= 2000)) {
      currentPhase = PHASE_NORMAL_RED;
      phaseStartTime = now;
      renderOledInfo();
    }
  }

  updateLedsForCurrentPhase();

  if (insidePerimeter && (currentPhase == PHASE_PREEMPT_GREEN || currentPhase == PHASE_BACKEND_FORCED_GREEN) && (!isStuckAlert || hostStuckOverride)) {
    if (now - lastSirenToggle >= 120) {
      lastSirenToggle = now;
      sirenState = !sirenState;
      digitalWrite(BUZZER_PIN, sirenState ? HIGH : LOW);
    }
  } else {
    digitalWrite(BUZZER_PIN, LOW);
  }

  if ((pendingJsonEmit && (now - lastJsonEmitTime >= 150)) || (now - lastJsonEmitTime >= 900)) {
    lastJsonEmitTime = now;
    pendingJsonEmit = false;
    renderOledInfo();
    emitTelemetryJson();
  } else if (insidePerimeter && (now - lastOledAnimTime >= 90)) {
    lastOledAnimTime = now;
    renderOledInfo();
  }

  delay(2);
}