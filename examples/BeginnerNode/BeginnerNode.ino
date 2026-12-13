// A complete LMCP node. Flash the same sketch to every board; provisioning
// gives each board its name and role (for example drone, relay1, ground).
//
// Wiring for an ESP32-C3 and an RA-02 (SX1278) module:
//   RA-02   ESP32-C3
//   3.3V    3V3        (never 5 V)
//   GND     GND
//   SCK     GPIO 4
//   MISO    GPIO 5
//   MOSI    GPIO 6
//   NSS     GPIO 7
//   DIO0    GPIO 3
//   RST     GPIO 10
// Fit the 433 MHz antenna before powering the module.

#include <RadioLib.h>
#include <LMCP_ESP32.h>

//                         NSS  DIO0  RESET  DIO1
SX1278 radio = new Module(7,   3,    10,    RADIOLIB_NC);
LMCP_ESP32 lmcp(radio);

std::uint8_t altitude = 40;

void setup() {
  Serial.begin(115200);
  delay(1000);  // time to open the Serial Monitor

  // The board's LED blinks slowly until provisioned, fast if something is
  // wrong (the reason is in the Serial Monitor), and is off when running.
  // It is the LED of the board chosen in Tools > Board, so choose your exact
  // board there (for example "Nologo ESP32C3 Super Mini"): with a different
  // board chosen, the LED may stay on. For another LED, give its pin, for
  // example lmcp.statusLed(8).
  lmcp.statusLed();
  SPI.begin(4, 5, 6, 7);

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
