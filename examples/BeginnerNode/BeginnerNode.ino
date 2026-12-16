// A complete LMCP node. Flash the same sketch to every board; provisioning
// gives each board its name and role (for example drone, relay1, ground).
//
// Wiring for an RA-02 (SX1278) module. The sketch picks the pins for the
// board chosen in Tools > Board.
//   RA-02   ESP32-C3   ESP32 (classic dev kit)
//   3.3V    3V3        3V3        (never 5 V)
//   GND     GND        GND
//   SCK     GPIO 4     GPIO 18
//   MISO    GPIO 5     GPIO 19
//   MOSI    GPIO 6     GPIO 23
//   NSS     GPIO 7     GPIO 5
//   DIO0    GPIO 3     GPIO 26
//   RST     GPIO 10    GPIO 14
// Fit the 433 MHz antenna before powering the module. On a classic ESP32,
// never use GPIO 6 to 11: they belong to the flash chip.

#include <RadioLib.h>
#include <LMCP_ESP32.h>

#if CONFIG_IDF_TARGET_ESP32C3
const int PIN_SCK = 4, PIN_MISO = 5, PIN_MOSI = 6, PIN_NSS = 7, PIN_DIO0 = 3, PIN_RST = 10;
#else
const int PIN_SCK = 18, PIN_MISO = 19, PIN_MOSI = 23, PIN_NSS = 5, PIN_DIO0 = 26, PIN_RST = 14;
#endif

SX1278 radio = new Module(PIN_NSS, PIN_DIO0, PIN_RST, RADIOLIB_NC);
LMCP_ESP32 lmcp(radio);

std::uint8_t altitude = 40;

void setup() {
  Serial.begin(115200);
  delay(1000);  // time to open the Serial Monitor

  // The board's LED blinks slowly until provisioned, fast if something is
  // wrong (the reason is in the Serial Monitor), and is off when running.
  // On a C3 it is the LED of the board chosen in Tools > Board, so choose your
  // exact board there (for example "Nologo ESP32C3 Super Mini"). Classic ESP32
  // dev kits usually have a blue LED on GPIO 2, which "ESP32 Dev Module" does
  // not name, so it is given here. For another LED, give its pin.
#if CONFIG_IDF_TARGET_ESP32C3
  lmcp.statusLed();
#else
  lmcp.statusLed(2);
#endif
  // Debug mode prints every packet this node hears, sends or forwards, for
  // example to watch a relay at work. You can also type LMCP DEBUG ON (or OFF)
  // in the Serial Monitor without uploading again. Leave it off on the node
  // that runs lmcp app.
  // lmcp.debug();
  SPI.begin(PIN_SCK, PIN_MISO, PIN_MOSI, PIN_NSS);

  // Every node must use the same frequency, bandwidth, spreading factor and
  // sync word. Unset fields keep RadioLib's defaults: 434.0 MHz, 125 kHz,
  // sync word 0x12, 10 dBm.
  ConfigLoRa_t config;
  config.spreadingFactor = 7;  // SF7 uses about a third of the airtime of SF9
  // With another spreading factor, also set the weakest link routes may use,
  // for example lmcp.minimumRouteSnr(-10.0) at SF9. See LMCP_ESP32.h.
  config.codingRate = 5;       // coding rate 4/5
  int state = radio.begin(config);
  if (state != RADIOLIB_ERR_NONE) {
    Serial.printf("radio.begin() failed with RadioLib error %d. Check the wiring.\n", state);
  }

  // What this node offers to others.
  lmcp.onRequest("battery", [](LMCP_Request& request) {
    std::uint16_t millivolts = 4000;  // read your battery here
    std::uint8_t reply[2] = {std::uint8_t(millivolts >> 8), std::uint8_t(millivolts)};
    request.reply(reply, sizeof reply);
  });
  lmcp.onSubscribe("telemetry", [](LMCP_Publish& publish) {
    std::uint8_t update[1] = {altitude++};
    publish.send(update, sizeof update);
  });

  lmcp.begin();  // waits for provisioning the first time only

  // Bench test with every board in one room: uncomment on the ground node,
  // and add lmcp.ignore("ground") on the drone.
  // lmcp.ignore("drone");

  // On the ground node: ask the drone for its battery and follow its telemetry.
  if (lmcp.name() != nullptr && strcmp(lmcp.name(), "ground") == 0) {
    lmcp.request("drone", "battery", [](const LMCP_Response& response) {
      if (response.ok) Serial.printf("drone battery: %u mV\n", (response.data[0] << 8) | response.data[1]);
      else Serial.println("no battery answer from the drone");
    });
    lmcp.subscribe("drone", "telemetry", 2000, [](const LMCP_Update& update) {
      Serial.printf("drone altitude: %u m (missed %lu)\n", update.data[0], (unsigned long)update.lost);
    });
  }
}

void loop() {
  lmcp.loop();
}
