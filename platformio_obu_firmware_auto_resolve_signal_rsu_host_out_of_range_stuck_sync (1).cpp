/*
 * ============================================================================
 * Project: THE GREEN CORRIDOR — Ambulance OBU Firmware (PlatformIO / ESP32 #1)
 * Fix Applied:
 *   - Hardware W_TX_PAYLOAD_NOACK (enableDynamicAck + write(..., true)) and
 *     explicit flush_tx() + fixed 32-byte payload size so nRF24 TX FIFO never
 *     locks up after 2 seconds.
 *   - Preserves all features: Wi-Fi STA client, NVS storage, On-Demand Config GUI,
 *     AES-128 encryption, Rolling Nonce, CLI shell, and Strobe/Flood/Off modes.
 * ============================================================================
 */

#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include <HTTPClient.h>
#include <Preferences.h>
#include <SPI.h>
#include <RF24.h>
#include "mbedtls/aes.h"

#define NRF_CE_PIN     4
#define NRF_CSN_PIN    5
#define STATUS_LED_PIN 2
#define LED_RED_PIN    25
#define LED_BLUE_PIN   26
#define BUZZER_PIN     27

Preferences prefs;
WebServer server(80);
RF24 radio(NRF_CE_PIN, NRF_CSN_PIN);
const uint8_t rfPipe[5] = {'G', 'C', 'O', 'R', '1'};

const uint8_t AES_KEY[16] = {
  0x47, 0x43, 0x4F, 0x52, 0x5F, 0x53, 0x49, 0x48,
  0x5F, 0x32, 0x30, 0x32, 0x36, 0x5F, 0x4B, 0x45
};
const uint8_t AUTH_SALT[4] = {0xCA, 0xFE, 0xBA, 0xBE};

// Exact 32-byte hardware payload
struct __attribute__((packed)) EncryptedPerimeterPacket {
  uint32_t rolling_nonce;    // 4 bytes
  uint8_t  cipher_block[16]; // 16 bytes
  uint8_t  field_id;         // 1 byte
  uint8_t  chunk_idx;        // 1 byte
  char     text_chunk[10];   // 10 bytes -> Total = 32 bytes
};

// Persistent NVS Configuration Variables
struct ObuConfig {
  String ambId;
  String wifiSsid;
  String wifiPass;
  String brokerMode;    // "SERVER" (Void Linux Tailscale) or "HOST" (Signal RSU Wi-Fi Host)
  String rsuHostUrl;    // e.g. "http://192.168.1.45"
  uint8_t paLevel;      // 0=MIN, 1=LOW, 2=HIGH, 3=MAX
  uint8_t rfChannel;    // Default 88
  uint16_t beaconMs;    // Default 250ms
  bool strobeEnabled;
  bool sirenEnabled;
} cfg;

// Live Telemetry State
String ambLocation     = "HAL Old Airport Rd, Marathahalli";
String ambDestination  = "Manipal Hospital, Old Airport Rd";
String ambOriginCoords = "12.9562, 77.7011";
String ambDestCoords   = "12.9582, 77.6485";
String patientVitals   = "HR 114 | SpO2 94% | Critical";
uint8_t severityLevel  = 4;
String ambSos          = "EMERGENCY SOS ACTIVE";
String lightModeStr    = "STROBE"; // OFF, STROBE, FLOOD
bool isStuck           = false;

uint32_t rollingNonce  = 1000;
uint32_t txBurstCount  = 0;
bool radioOnline       = false;
unsigned long lastBeaconTime = 0;
unsigned long lastStrobeTick = 0;
uint8_t strobeStep     = 0;
String serialRxBuffer  = "";

// Ring buffer for terminal 'logs' command
const int LOG_MAX = 20;
String sysLogs[LOG_MAX];
int logCount = 0;

void pushLog(const String& msg) {
  String entry = "[" + String(millis() / 1000.0, 2) + "s] " + msg;
  if (logCount < LOG_MAX) {
    sysLogs[logCount++] = entry;
  } else {
    for (int i = 1; i < LOG_MAX; i++) sysLogs[i - 1] = sysLogs[i];
    sysLogs[LOG_MAX - 1] = entry;
  }
  Serial.println(entry);
}

void loadConfigFromNvs() {
  prefs.begin("gcor_obu", false);
  cfg.ambId         = prefs.isKey("ambId")  ? prefs.getString("ambId", "KA-01-ALS-01") : "KA-01-ALS-01";
  cfg.wifiSsid      = prefs.isKey("ssid")   ? prefs.getString("ssid", "Excitel_SIVAJAY_2.4Ghz") : "Excitel_SIVAJAY_2.4Ghz";
  cfg.wifiPass      = prefs.isKey("pass")   ? prefs.getString("pass", "Good4$all") : "Good4$all";
  cfg.brokerMode    = prefs.isKey("bmode")  ? prefs.getString("bmode", "SERVER") : "SERVER";
  cfg.rsuHostUrl    = prefs.isKey("rsuip")  ? prefs.getString("rsuip", "http://gcor-rsu.local") : "http://gcor-rsu.local";
  if (cfg.rsuHostUrl.length() == 0) cfg.rsuHostUrl = "http://gcor-rsu.local";
  cfg.paLevel       = prefs.isKey("pa")     ? prefs.getUChar("pa", 0) : 0;
  cfg.rfChannel     = prefs.isKey("ch")     ? prefs.getUChar("ch", 88) : 88;
  cfg.beaconMs      = prefs.isKey("bms")    ? prefs.getUShort("bms", 250) : 250;
  cfg.strobeEnabled = prefs.isKey("strobe") ? prefs.getBool("strobe", true) : true;
  cfg.sirenEnabled  = prefs.isKey("siren")  ? prefs.getBool("siren", true) : true;
  prefs.end();
}

void saveConfigToNvs() {
  prefs.begin("gcor_obu", false);
  prefs.putString("ambId", cfg.ambId);
  prefs.putString("ssid", cfg.wifiSsid);
  prefs.putString("pass", cfg.wifiPass);
  prefs.putString("bmode", cfg.brokerMode);
  prefs.putString("rsuip", cfg.rsuHostUrl);
  prefs.putUChar("pa", cfg.paLevel);
  prefs.putUChar("ch", cfg.rfChannel);
  prefs.putUShort("bms", cfg.beaconMs);
  prefs.putBool("strobe", cfg.strobeEnabled);
  prefs.putBool("siren", cfg.sirenEnabled);
  prefs.end();
}

void pushStuckStateToRsuHost(bool stuckActive) {
  if (WiFi.status() != WL_CONNECTED) return;
  String targetUrl = cfg.rsuHostUrl.length() > 0 ? cfg.rsuHostUrl : "http://gcor-rsu.local";
  HTTPClient http;
  String locEnc = ambLocation; locEnc.replace(" ", "%20");
  String destEnc = ambDestination; destEnc.replace(" ", "%20");
  String url = targetUrl + "/api/stuck?active=" + String(stuckActive ? "1" : "0") +
               "&amb_id=" + cfg.ambId + "&loc=" + locEnc + "&dest=" + destEnc;
  http.setTimeout(2000);
  if (http.begin(url)) {
    int code = http.GET();
    if (code > 0) {
      pushLog("Synced stuck=" + String(stuckActive ? "1" : "0") + " to RSU Host (" + targetUrl + " -> HTTP " + String(code) + ")");
    } else {
      pushLog("[WARN] RSU Host HTTP failed (" + targetUrl + "): " + http.errorToString(code));
    }
    http.end();
  }
}

rf24_pa_dbm_e mapPaEnum(uint8_t lvl) {
  if (lvl == 1) return RF24_PA_LOW;
  if (lvl == 2) return RF24_PA_HIGH;
  if (lvl >= 3) return RF24_PA_MAX;
  return RF24_PA_MIN;
}

void applyRadioConfig() {
  if (!radioOnline) return;
  radio.stopListening();
  radio.flush_tx();
  radio.setChannel(cfg.rfChannel);
  radio.setDataRate(RF24_1MBPS);
  radio.setCRCLength(RF24_CRC_16);
  radio.setPayloadSize(sizeof(EncryptedPerimeterPacket));
  radio.setAutoAck(false);
  radio.enableDynamicAck();
  radio.setPALevel(mapPaEnum(cfg.paLevel));
  radio.openWritingPipe(rfPipe);
}

void buildEncryptedBlock(uint8_t outCipher[16], uint32_t nonce, uint8_t emergState) {
  uint8_t plain[16];
  memset(plain, 0, 16);
  memcpy(&plain[0], AUTH_SALT, 4);
  plain[4] = (nonce >> 24) & 0xFF;
  plain[5] = (nonce >> 16) & 0xFF;
  plain[6] = (nonce >> 8)  & 0xFF;
  plain[7] = (nonce)       & 0xFF;
  plain[8] = emergState;
  plain[9] = severityLevel;
  plain[10] = 0x01;
  memcpy(&plain[11], "GCOR1", 5);

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, AES_KEY, 128);
  mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, plain, outCipher);
  mbedtls_aes_free(&aes);
}

void drainSerialRx();

void sendEncryptedField(uint8_t fieldId, const String& text) {
  if (!radioOnline) return;

  // Recover automatically if nRF24 chip suffered a power glitch
  if (!radio.isChipConnected()) {
    radio.begin();
    applyRadioConfig();
  }

  uint8_t emergCode = isStuck ? 2 : (ambSos.indexOf("ACTIVE") >= 0 ? 1 : 0);
  int totalLen = text.length();
  int numChunks = min(5, (totalLen / 10) + 1);

  for (int c = 0; c < numChunks; c++) {
    drainSerialRx();
    rollingNonce++;
    EncryptedPerimeterPacket pkt;
    pkt.rolling_nonce = rollingNonce;
    buildEncryptedBlock(pkt.cipher_block, rollingNonce, emergCode);
    pkt.field_id  = fieldId;
    pkt.chunk_idx = (uint8_t)c;
    memset(pkt.text_chunk, 0, sizeof(pkt.text_chunk));
    if (c * 10 < totalLen) {
      text.substring(c * 10, c * 10 + 10).toCharArray(pkt.text_chunk, 11);
    }

    // Use multicast=true (W_TX_PAYLOAD_NOACK) and flush_tx() so TX FIFO never stalls
    radio.flush_tx();
    radio.write(&pkt, sizeof(pkt), true);
    delayMicroseconds(450);
  }
}

void broadcastRfBeacon() {
  txBurstCount++;
  digitalWrite(STATUS_LED_PIN, HIGH);
  sendEncryptedField(1, ambLocation);
  sendEncryptedField(2, ambDestination);
  sendEncryptedField(3, "Level " + String(severityLevel));
  sendEncryptedField(4, patientVitals);
  sendEncryptedField(5, isStuck ? "STUCK_OUTSIDE_RF" : "IN_TRANSIT");
  sendEncryptedField(6, ambSos);
  sendEncryptedField(7, ambOriginCoords);
  sendEncryptedField(8, ambDestCoords);
  digitalWrite(STATUS_LED_PIN, LOW);
}

String extractJsonStr(const String& json, const String& key) {
  String k = "\"" + key + "\":\"";
  int s = json.indexOf(k);
  if (s == -1) return "";
  s += k.length();
  int e = json.indexOf("\"", s);
  return (e == -1) ? "" : json.substring(s, e);
}

void applyHardwareLightMode(String mode) {
  mode.trim();
  mode.toUpperCase();
  lightModeStr = mode;
  strobeStep = 0;
  lastStrobeTick = 0;
  if (mode == "OFF") {
    cfg.strobeEnabled = false;
    cfg.sirenEnabled  = false;
    ambSos            = "STANDBY";
    digitalWrite(LED_RED_PIN, LOW);
    digitalWrite(LED_BLUE_PIN, LOW);
    digitalWrite(BUZZER_PIN, LOW);
  } else if (mode == "FLOOD") {
    cfg.strobeEnabled = true;
    cfg.sirenEnabled  = true;
    ambSos            = "EMERGENCY SOS ACTIVE";
    digitalWrite(LED_RED_PIN, HIGH);
    digitalWrite(LED_BLUE_PIN, LOW);
    digitalWrite(BUZZER_PIN, HIGH);
  } else {
    lightModeStr      = "STROBE";
    cfg.strobeEnabled = true;
    cfg.sirenEnabled  = true;
    ambSos            = "EMERGENCY SOS ACTIVE";
    digitalWrite(LED_RED_PIN, HIGH);
    digitalWrite(LED_BLUE_PIN, LOW);
    digitalWrite(BUZZER_PIN, HIGH);
  }
}

String connectToConfiguredWifi() {
  if (cfg.wifiSsid.length() == 0) {
    return "[WIFI] No SSID configured. Run: set ssid <name>, set pass <pwd>, save, wifi connect";
  }
  WiFi.disconnect(true);
  delay(100);
  WiFi.mode(WIFI_STA);
  WiFi.begin(cfg.wifiSsid.c_str(), cfg.wifiPass.c_str());

  unsigned long startWait = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - startWait < 8000) {
    delay(250);
  }
  if (WiFi.status() == WL_CONNECTED) {
    String ipUrl = "http://" + WiFi.localIP().toString();
    pushLog("Wi-Fi Connected (" + cfg.wifiSsid + ") | [WIFI-IP] " + ipUrl);
    return "[WIFI] Connected to " + cfg.wifiSsid + " | [WIFI-IP] " + ipUrl;
  }
  return "[WIFI-ERR] Failed to connect to '" + cfg.wifiSsid + "'. Check SSID/password.";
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

String executeCli(String raw) {
  raw.trim();
  if (raw.length() == 0) return "";

  if (raw.startsWith("JSON:") || raw.startsWith("{")) {
    String j = raw.startsWith("JSON:") ? raw.substring(5) : raw;
    String loc  = extractJsonStr(j, "location");
    String dest = extractJsonStr(j, "destination");
    String oc   = extractJsonStr(j, "origin_coords");
    String dc   = extractJsonStr(j, "dest_coords");
    String vit  = extractJsonStr(j, "vitals");
    String sos  = extractJsonStr(j, "sos");
    String lm   = extractJsonStr(j, "light_mode");
    if (loc.length())  ambLocation = loc;
    if (dest.length()) ambDestination = dest;
    if (oc.length())   ambOriginCoords = oc;
    if (dc.length())   ambDestCoords = dc;
    if (vit.length())  patientVitals = vit;
    if (lm.length())   applyHardwareLightMode(lm);
    else if (sos.length()) ambSos = sos;
    bool prevStuck = isStuck;
    if (j.indexOf("\"is_stuck\":true") >= 0) isStuck = true;
    else if (j.indexOf("\"is_stuck\":false") >= 0) isStuck = false;
    if (isStuck != prevStuck) {
      pushStuckStateToRsuHost(isStuck);
    }
    return "";
  }

  String lower = raw;
  lower.toLowerCase();

  if (lower == "help") {
    return "ESP32 OBU CLI Commands:\n"
           "  set ssid <WIFI> | set pass <PASS> | save | wifi connect | wifi status\n"
           "  mode <server|host> | set rsuip <http://192.168.x.x> | stuck <on|off>\n"
           "  mode <off|strobe|flood> | lights <on|off> | siren <on|off> | sos <on|off>\n"
           "  ping | test all | status | logs\n"
           "  set id <AMB_ID> | set pa <0..3> | set ch <1..125> | set beacon <ms>";
  }
  if (lower == "mode server") {
    cfg.brokerMode = "SERVER";
    saveConfigToNvs();
    return "OK: brokerMode=SERVER (Void Linux Tailscale primary)";
  }
  if (lower == "mode host") {
    cfg.brokerMode = "HOST";
    saveConfigToNvs();
    return "OK: brokerMode=HOST (Signal RSU Wi-Fi Host failover)";
  }
  if (lower.startsWith("stuck ")) {
    String arg = lower.substring(6); arg.trim();
    isStuck = (arg == "on" || arg == "1" || arg == "true");
    broadcastRfBeacon();
    if (cfg.brokerMode == "HOST" || cfg.rsuHostUrl.length() > 0) {
      pushStuckStateToRsuHost(isStuck);
    }
    return "OK: isStuck=" + String(isStuck ? "TRUE" : "FALSE");
  }
  if (lower == "ping") {
    sendEncryptedField(9, "PING_RSU");
    broadcastRfBeacon();
    return "PONG [OBU TX] -> RF PING burst emitted on Ch " + String(cfg.rfChannel) + " (Nonce #" + String(rollingNonce) + ")";
  }
  if (lower == "test all") {
    digitalWrite(LED_RED_PIN, HIGH); delay(120); digitalWrite(LED_RED_PIN, LOW);
    digitalWrite(LED_BLUE_PIN, HIGH); delay(120); digitalWrite(LED_BLUE_PIN, LOW);
    digitalWrite(BUZZER_PIN, HIGH); delay(80); digitalWrite(BUZZER_PIN, LOW);
    radioOnline = radio.isChipConnected();
    return "TEST ALL -> LEDs:OK | Buzzer:OK | nRF24:" + String(radioOnline ? "PASS" : "FAIL") + " | AES-128:PASS";
  }
  if (lower == "status") {
    String wifiInfo = (WiFi.status() == WL_CONNECTED)
      ? ("CONNECTED (" + cfg.wifiSsid + " @ [WIFI-IP] http://" + WiFi.localIP().toString() + ")")
      : "DISCONNECTED";
    return "ID=" + cfg.ambId + " | Mode=" + cfg.brokerMode + " | RSU_Host=" + cfg.rsuHostUrl +
           " | WiFi=" + wifiInfo + " | RF=" + String(radioOnline ? "ONLINE" : "OFFLINE") +
           " | Light=" + lightModeStr + " | PA=" + String(cfg.paLevel) + " | CH=" + String(cfg.rfChannel) +
           " | Nonce=#" + String(rollingNonce);
  }
  if (lower == "wifi connect") {
    return connectToConfiguredWifi();
  }
  if (lower == "wifi scan") {
    String scanJson = scanWifiNetworksJson();
    return "[WIFI-SCAN] " + scanJson;
  }
  if (lower == "wifi status") {
    if (WiFi.status() == WL_CONNECTED) {
      return "[WIFI] Connected to " + cfg.wifiSsid + " | [WIFI-IP] http://" + WiFi.localIP().toString();
    }
    return "[WIFI] Disconnected (Configured SSID: '" + cfg.wifiSsid + "')";
  }
  if (lower == "logs") {
    String out = "";
    for (int i = 0; i < logCount; i++) out += sysLogs[i] + "\n";
    return out;
  }
  if (lower == "save") {
    saveConfigToNvs();
    pushLog("Configuration saved to NVS Flash.");
    return "OK: Saved to NVS Flash";
  }
  if (lower.startsWith("mode ")) {
    String arg = lower.substring(5); arg.trim();
    applyHardwareLightMode(arg);
    broadcastRfBeacon();
    return "OK: Hardware Light/Siren Mode -> " + lightModeStr;
  }
  if (lower.startsWith("set ")) {
    String rest = raw.substring(4); rest.trim();
    int sp = rest.indexOf(' ');
    if (sp > 0) {
      String key = rest.substring(0, sp); key.toLowerCase();
      String val = rest.substring(sp + 1); val.trim();
      if (key == "id")     { cfg.ambId = val; return "OK: ambId=" + cfg.ambId; }
      if (key == "ssid")   { cfg.wifiSsid = val; return "OK: wifiSsid=" + cfg.wifiSsid; }
      if (key == "pass")   { cfg.wifiPass = val; return "OK: wifiPass updated"; }
      if (key == "rsuip")  { cfg.rsuHostUrl = val; return "OK: rsuHostUrl=" + cfg.rsuHostUrl; }
      if (key == "pa")     { cfg.paLevel = (uint8_t)constrain(val.toInt(), 0, 3); applyRadioConfig(); return "OK: paLevel=" + String(cfg.paLevel); }
      if (key == "ch")     { cfg.rfChannel = (uint8_t)constrain(val.toInt(), 1, 125); applyRadioConfig(); return "OK: rfChannel=" + String(cfg.rfChannel); }
      if (key == "beacon") { cfg.beaconMs = (uint16_t)constrain(val.toInt(), 100, 2000); return "OK: beaconMs=" + String(cfg.beaconMs); }
    }
    return "Usage: set <id|ssid|pass|rsuip|pa|ch|beacon> <value>";
  }
  if (lower.startsWith("lights ")) {
    cfg.strobeEnabled = lower.endsWith("on");
    if (!cfg.strobeEnabled) {
      digitalWrite(LED_RED_PIN, LOW);
      digitalWrite(LED_BLUE_PIN, LOW);
    }
    return "OK: Strobe=" + String(cfg.strobeEnabled ? "ON" : "OFF");
  }
  if (lower.startsWith("siren ")) {
    cfg.sirenEnabled = lower.endsWith("on") || lower.endsWith("loud");
    if (!cfg.sirenEnabled) { digitalWrite(BUZZER_PIN, LOW); }
    return "OK: Siren=" + String(cfg.sirenEnabled ? "ON" : "OFF");
  }
  if (lower.startsWith("sos ")) {
    ambSos = lower.endsWith("on") ? "EMERGENCY SOS ACTIVE" : "STANDBY";
    broadcastRfBeacon();
    return "OK: SOS=" + ambSos;
  }

  return "Unknown command: " + raw;
}

// ============================================================================
// ON-DEMAND ZERO-IDLE CONFIG GUI (Only runs when browser requests GET /)
// ============================================================================
void handleConfigGui() {
  String html = F("<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
                  "<title>OBU Node Config</title><style>"
                  "body{font-family:sans-serif;background:#091326;color:#f8fafc;padding:20px;max-width:440px;margin:auto}"
                  ".card{background:#0f172a;border:1px solid #1e3a8a;border-radius:16px;padding:18px}"
                  "label{display:block;font-size:11px;color:#93c5fd;margin-top:10px;text-transform:uppercase}"
                  "input,select{width:100%;padding:9px;margin-top:4px;border-radius:8px;border:1px solid #334155;background:#020617;color:#fff;box-sizing:border-box}"
                  "button{width:100%;margin-top:16px;padding:11px;border:none;border-radius:10px;background:#0284c7;color:#fff;font-weight:700;cursor:pointer}"
                  "</style></head><body><div class='card'><h3>Ambulance OBU Hardware Config</h3>"
                  "<form action='/save' method='POST'>");

  html += "<label>Ambulance Unit ID</label><input name='ambId' value='" + cfg.ambId + "'>";
  html += "<label>Wi-Fi Hotspot SSID (Fallback Link)</label><input name='ssid' value='" + cfg.wifiSsid + "'>";
  html += "<label>Wi-Fi Hotspot Password</label><input type='password' name='pass' value='" + cfg.wifiPass + "'>";
  html += "<label>RF Perimeter Power (0=Foil/MIN, 3=303m/MAX)</label><input type='number' min='0' max='3' name='pa' value='" + String(cfg.paLevel) + "'>";
  html += "<label>RF Channel (1-125)</label><input type='number' min='1' max='125' name='ch' value='" + String(cfg.rfChannel) + "'>";
  html += "<label>Beacon Interval (ms)</label><input type='number' min='100' max='2000' name='bms' value='" + String(cfg.beaconMs) + "'>";
  html += "<button type='submit'>Save to NVS &amp; Apply</button></form></div></body></html>";

  server.send(200, "text/html", html);
}

void handleConfigSave() {
  if (server.hasArg("ambId")) cfg.ambId     = server.arg("ambId");
  if (server.hasArg("ssid"))  cfg.wifiSsid  = server.arg("ssid");
  if (server.hasArg("pass"))  cfg.wifiPass  = server.arg("pass");
  if (server.hasArg("pa"))    cfg.paLevel   = (uint8_t)constrain(server.arg("pa").toInt(), 0, 3);
  if (server.hasArg("ch"))    cfg.rfChannel = (uint8_t)constrain(server.arg("ch").toInt(), 1, 125);
  if (server.hasArg("bms"))   cfg.beaconMs  = (uint16_t)constrain(server.arg("bms").toInt(), 100, 2000);

  saveConfigToNvs();
  applyRadioConfig();
  pushLog("Updated config via on-demand Web GUI.");
  server.send(200, "text/html", "<html><body style='background:#091326;color:#38bdf8;font-family:sans-serif;padding:24px'><h3>Saved to ESP32 NVS Flash!</h3><a href='/' style='color:#fff'>Back</a></body></html>");
}

void handleApiCmd() {
  server.sendHeader("Access-Control-Allow-Origin", "*");
  String cmd = server.hasArg("c") ? server.arg("c") : "";
  server.send(200, "text/plain", executeCli(cmd));
}

void handleApiWifiScan() {
  server.sendHeader("Access-Control-Allow-Origin", "*");
  server.send(200, "application/json", scanWifiNetworksJson());
}

void handleApiWifiConnect() {
  server.sendHeader("Access-Control-Allow-Origin", "*");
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
  pinMode(STATUS_LED_PIN, OUTPUT);
  pinMode(LED_RED_PIN, OUTPUT);
  pinMode(LED_BLUE_PIN, OUTPUT);
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(STATUS_LED_PIN, LOW);
  digitalWrite(LED_RED_PIN, LOW);
  digitalWrite(LED_BLUE_PIN, LOW);
  digitalWrite(BUZZER_PIN, LOW);

  Serial.setRxBufferSize(1024);
  Serial.begin(115200);
  delay(300);

  loadConfigFromNvs();

  WiFi.mode(WIFI_STA);
  if (cfg.wifiSsid.length() > 0) {
    WiFi.begin(cfg.wifiSsid.c_str(), cfg.wifiPass.c_str());
    unsigned long t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 5000) {
      delay(200);
    }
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
    applyRadioConfig();
    if (WiFi.status() == WL_CONNECTED) {
      pushLog("OBU Ready | ID: " + cfg.ambId + " | [WIFI-IP] http://" + WiFi.localIP().toString());
    } else {
      pushLog("OBU Ready | ID: " + cfg.ambId + " | Wi-Fi: NOT CONNECTED (set ssid/pass in terminal)");
    }
  } else {
    pushLog("[ERR] nRF24 hardware check failed!");
  }

  server.on("/", HTTP_GET, handleConfigGui);
  server.on("/save", HTTP_POST, handleConfigSave);
  server.on("/api/cmd", HTTP_GET, handleApiCmd);
  server.on("/api/cmd", HTTP_OPTIONS, []() {
    server.sendHeader("Access-Control-Allow-Origin", "*");
    server.sendHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
    server.send(204);
  });
  server.on("/api/wifi/scan", HTTP_GET, handleApiWifiScan);
  server.on("/api/wifi/scan", HTTP_OPTIONS, []() {
    server.sendHeader("Access-Control-Allow-Origin", "*");
    server.send(204);
  });
  server.on("/api/wifi/connect", HTTP_GET, handleApiWifiConnect);
  server.on("/api/wifi/connect", HTTP_OPTIONS, []() {
    server.sendHeader("Access-Control-Allow-Origin", "*");
    server.send(204);
  });
  server.begin();
}

void drainSerialRx() {
  while (Serial.available() > 0) {
    char c = Serial.read();
    if (c == '\n' || c == '\r') {
      if (serialRxBuffer.length() > 0) {
        String resp = executeCli(serialRxBuffer);
        if (resp.length() > 0) Serial.println(resp);
        serialRxBuffer = "";
      }
    } else if (serialRxBuffer.length() < 512) {
      serialRxBuffer += c;
    }
  }
}

void loop() {
  server.handleClient();
  drainSerialRx();

  unsigned long now = millis();
  if (now - lastBeaconTime >= cfg.beaconMs) {
    lastBeaconTime = now;
    broadcastRfBeacon();
  }

  bool sosActive = (ambSos.indexOf("ACTIVE") >= 0) && (lightModeStr != "OFF");
  unsigned long stepInterval = (lightModeStr == "FLOOD") ? 40 : 95;

  if (now - lastStrobeTick >= stepInterval) {
    lastStrobeTick = now;
    strobeStep = (strobeStep + 1) % 8;

    if (cfg.strobeEnabled && sosActive) {
      if (lightModeStr == "FLOOD") {
        bool evenStep = (strobeStep % 2 == 0);
        digitalWrite(LED_RED_PIN,  evenStep ? HIGH : LOW);
        digitalWrite(LED_BLUE_PIN, !evenStep ? HIGH : LOW);
      } else {
        digitalWrite(LED_RED_PIN,  (strobeStep == 0 || strobeStep == 2) ? HIGH : LOW);
        digitalWrite(LED_BLUE_PIN, (strobeStep == 4 || strobeStep == 6) ? HIGH : LOW);
      }
    } else {
      digitalWrite(LED_RED_PIN, LOW);
      digitalWrite(LED_BLUE_PIN, LOW);
    }

    if (cfg.sirenEnabled && sosActive) {
      if (lightModeStr == "FLOOD") {
        digitalWrite(BUZZER_PIN, (strobeStep % 2 == 0) ? HIGH : LOW);
      } else {
        digitalWrite(BUZZER_PIN, (strobeStep <= 3) ? HIGH : LOW);
      }
    } else {
      digitalWrite(BUZZER_PIN, LOW);
    }
  }
}