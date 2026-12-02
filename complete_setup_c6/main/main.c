#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/i2c_master.h"
#include "driver/spi_master.h"
#include "driver/uart.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "psa/crypto.h"

static const char *TAG = "C6_SENDER";

// C6 Pinout https://external-content.duckduckgo.com/iu/?u=https%3A%2F%2Fwww.cnx-software.com%2Fwp-content%2Fuploads%2F2023%2F01%2FESP32-C6-board-pinout-diagram.png&f=1&nofb=1&ipt=eb1b29bf619c0e021368486953c8384634c963680fc0b89a8377532912afddd6&ipo=images
// C3 Pinout https://external-content.duckduckgo.com/iu/?u=https%3A%2F%2Fprotosupplies.com%2Fwp-content%2Fuploads%2F2025%2F01%2FESP32-C3-Pinout-768x576.png&f=1&nofb=1&ipt=57090f383a0140495660a774af148a530b194a3574b8e39b977f45394fdef73d&ipo=images

// Idea: 
// Input Keyboard -- I2C -> C6 Pad + Encrypt -- UART --> C3 Decrypt -- I2C --> Display Output
// C6 -- SPI --> Display Output

// I2C Konfiguration (CardKB2)
#define I2C_MASTER_SCL_IO   7
#define I2C_MASTER_SDA_IO   6
#define CARDKB_ADDR         0x5F    // Feste 7-Bit I2C-Slave-Adresse der M5Stack CardKB2
#define I2C_COMMRATE        100000  // Standard-Mode I2C-Taktrate: 100 kHz

// SPI Konfiguration (Joy-IT COM-OLED2.42 / SSD1309)
#define OLED_PIN_SCLK       18      // Display Pin 7 (SPI Clock)
#define OLED_PIN_MOSI       19      // Display Pin 8 (SPI Data In)
#define OLED_PIN_CS         21      // Display Pin 15 (Chip Select, aktiv LOW)
#define OLED_PIN_DC         2       // Display Pin 4 (Data/Command: 0 = Befehl, 1 = Pixeldaten)
#define OLED_PIN_RST        3       // Display Pin 16 (Hardware-Reset, aktiv LOW)

// UART1 Konfiguration (Verbindung zum ESP32-C3)
#define UART_PORT           UART_NUM_1
#define UART_TX_PIN         10      // C6 TX -> C3 RX (GPIO 7)
#define UART_RX_PIN         11      // C6 RX -> C3 TX (GPIO 6)
#define UART_BAUD_RATE      115200  // 115.200 Bit/s
#define UART_BUF_SIZE       256     // Größe UART-Ringpuffer Bytes

#define MAX_INPUT_LEN       64      // Max. Eingabelänge in Bytes, 4 AES-Blöcke 

// NIST SP 800-38A F.1.1 AES-128 Key (16 Bytes = 128 Bit)
static const uint8_t NIST_AES128_KEY[16] = {
    0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
    0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
};

static spi_device_handle_t oled_spi;
static psa_key_id_t aes_key_id = 0;

// KI Kompakte 5x7 ASCII-Schriftart (95 druckbare Zeichen: ASCII 32 ' ' bis 126 '~', je 5 Spalten-Bytes) 
static const uint8_t font5x7[95][5] = {
    {0x00,0x00,0x00,0x00,0x00}, {0x00,0x00,0x5F,0x00,0x00}, {0x00,0x07,0x00,0x07,0x00}, //  ! "
    {0x14,0x7F,0x14,0x7F,0x14}, {0x24,0x2A,0x7F,0x2A,0x12}, {0x23,0x13,0x08,0x64,0x62}, // # $ %
    {0x36,0x49,0x55,0x22,0x50}, {0x00,0x05,0x03,0x00,0x00}, {0x00,0x1C,0x22,0x41,0x00}, // & ' (
    {0x00,0x41,0x22,0x1C,0x00}, {0x08,0x2A,0x1C,0x2A,0x08}, {0x08,0x08,0x3E,0x08,0x08}, // ) * +
    {0x00,0x50,0x30,0x00,0x00}, {0x08,0x08,0x08,0x08,0x08}, {0x00,0x60,0x60,0x00,0x00}, // , - .
    {0x20,0x10,0x08,0x04,0x02}, {0x3E,0x51,0x49,0x45,0x3E}, {0x00,0x42,0x7F,0x40,0x00}, // / 0 1
    {0x42,0x61,0x51,0x49,0x46}, {0x21,0x41,0x45,0x4B,0x31}, {0x18,0x14,0x12,0x7F,0x10}, // 2 3 4
    {0x27,0x45,0x45,0x45,0x39}, {0x3C,0x4A,0x49,0x49,0x30}, {0x01,0x71,0x09,0x05,0x03}, // 5 6 7
    {0x36,0x49,0x49,0x49,0x36}, {0x06,0x49,0x49,0x29,0x1E}, {0x00,0x36,0x36,0x00,0x00}, // 8 9 :
    {0x00,0x56,0x36,0x00,0x00}, {0x00,0x08,0x14,0x22,0x41}, {0x14,0x14,0x14,0x14,0x14}, // ; < =
    {0x41,0x22,0x14,0x08,0x00}, {0x02,0x01,0x51,0x09,0x06}, {0x32,0x49,0x79,0x41,0x3E}, // > ? @
    {0x7E,0x11,0x11,0x11,0x7E}, {0x7F,0x49,0x49,0x49,0x36}, {0x3E,0x41,0x41,0x41,0x22}, // A B C
    {0x7F,0x41,0x41,0x22,0x1C}, {0x7F,0x49,0x49,0x49,0x41}, {0x7F,0x09,0x09,0x01,0x01}, // D E F
    {0x3E,0x41,0x41,0x51,0x32}, {0x7F,0x08,0x08,0x08,0x7F}, {0x00,0x41,0x7F,0x41,0x00}, // G H I
    {0x20,0x40,0x41,0x3F,0x01}, {0x7F,0x08,0x14,0x22,0x41}, {0x7F,0x40,0x40,0x40,0x40}, // J K L
    {0x7F,0x02,0x04,0x02,0x7F}, {0x7F,0x04,0x08,0x10,0x7F}, {0x3E,0x41,0x41,0x41,0x3E}, // M N O
    {0x7F,0x09,0x09,0x09,0x06}, {0x3E,0x41,0x51,0x21,0x5E}, {0x7F,0x09,0x19,0x29,0x46}, // P Q R
    {0x46,0x49,0x49,0x49,0x31}, {0x01,0x01,0x7F,0x01,0x01}, {0x3F,0x40,0x40,0x40,0x3F}, // S T U
    {0x1F,0x20,0x40,0x20,0x1F}, {0x7F,0x20,0x18,0x20,0x7F}, {0x63,0x14,0x08,0x14,0x63}, // V W X
    {0x03,0x04,0x78,0x04,0x03}, {0x61,0x51,0x49,0x45,0x43}, {0x00,0x00,0x7F,0x41,0x41}, // Y Z [
    {0x02,0x04,0x08,0x10,0x20}, {0x41,0x41,0x7F,0x00,0x00}, {0x04,0x02,0x01,0x02,0x04}, // \ ] ^
    {0x40,0x40,0x40,0x40,0x40}, {0x00,0x01,0x02,0x04,0x00}, {0x20,0x54,0x54,0x54,0x78}, // _ ` a
    {0x7F,0x48,0x44,0x44,0x38}, {0x38,0x44,0x44,0x44,0x20}, {0x38,0x44,0x44,0x48,0x7F}, // b c d
    {0x38,0x54,0x54,0x54,0x18}, {0x08,0x7E,0x09,0x01,0x02}, {0x08,0x14,0x54,0x54,0x3C}, // e f g
    {0x7F,0x08,0x04,0x04,0x78}, {0x00,0x44,0x7D,0x40,0x00}, {0x20,0x40,0x44,0x3D,0x00}, // h i j
    {0x00,0x7F,0x10,0x28,0x44}, {0x00,0x41,0x7F,0x40,0x00}, {0x7C,0x04,0x18,0x04,0x78}, // k l m
    {0x7C,0x08,0x04,0x04,0x78}, {0x38,0x44,0x44,0x44,0x38}, {0x7C,0x14,0x14,0x14,0x08}, // n o p
    {0x08,0x14,0x14,0x18,0x7C}, {0x7C,0x08,0x04,0x04,0x08}, {0x48,0x54,0x54,0x54,0x20}, // q r s
    {0x04,0x3F,0x44,0x40,0x20}, {0x3C,0x40,0x40,0x20,0x7C}, {0x1C,0x20,0x40,0x20,0x1C}, // t u v
    {0x3C,0x40,0x30,0x40,0x3C}, {0x44,0x28,0x10,0x28,0x44}, {0x0C,0x50,0x50,0x50,0x3C}, // w x y
    {0x44,0x64,0x54,0x4C,0x44}, {0x00,0x08,0x36,0x41,0x00}, {0x00,0x00,0x7F,0x00,0x00}, // z { |
    {0x00,0x41,0x36,0x08,0x00}, {0x08,0x08,0x2A,0x1C,0x08}                              // } ~
};

static void oled_spi_write(const uint8_t *data, size_t len, int dc_level) {
    if (len == 0) return;
    gpio_set_level(OLED_PIN_DC, dc_level); // 0 = Command, 1 = Data
    spi_transaction_t t = {
        .length = len * 8, // bits                 
        .tx_buffer = data,
    };
    spi_device_polling_transmit(oled_spi, &t);
}

// Send Single Command Byte
static void oled_cmd(uint8_t cmd) {
    oled_spi_write(&cmd, 1, 0); 
}

static void oled_init(void) {
    gpio_config_t io_conf = {
        .pin_bit_mask = (1ULL << OLED_PIN_DC) | (1ULL << OLED_PIN_RST),
        .mode = GPIO_MODE_OUTPUT,
    };
    gpio_config(&io_conf);

    // Hardware reset for SSD1309 display, 50ms 
    gpio_set_level(OLED_PIN_RST, 0);
    vTaskDelay(pdMS_TO_TICKS(50));
    gpio_set_level(OLED_PIN_RST, 1);
    vTaskDelay(pdMS_TO_TICKS(50));

    // KI SSD1309 Register-Initialisierung basierend auf Datasheet https://cdn-reichelt.de/documents/datenblatt/A300/COM-OLED2.42_ANLEITUNG_2021-02-05.pdf
    oled_cmd(0xAE);                 // Display OFF (Sleep Mode)
    oled_cmd(0xD5); oled_cmd(0x80); // Display Clock Divide Ratio / Oscillator Frequency (Standard: 0x80)
    oled_cmd(0xA8); oled_cmd(0x3F); // Multiplex Ratio auf 64 Zeilen setzen (0x3F = 63 -> 64 MUX)
    oled_cmd(0xD3); oled_cmd(0x00); // Display Offset auf 0 setzen (kein vertikaler Versatz)
    oled_cmd(0x40);                 // Display Start Line auf Zeile 0 setzen (0x40 + 0)
    oled_cmd(0x8D); oled_cmd(0x14); // Charge Pump aktivieren (0x14 = internen DC/DC-Wandler einschalten)
    oled_cmd(0x20); oled_cmd(0x02); // Memory Addressing Mode: Page Addressing Mode (0x02)
    oled_cmd(0xA1);                 // Segment Re-map: Spalte 127 auf SEG0 mappen (horizontal ungespiegelt)
    oled_cmd(0xC8);                 // COM Output Scan Direction: von COM63 nach COM0 (vertikal ungespiegelt)
    oled_cmd(0xDA); oled_cmd(0x12); // COM Pins Hardware Configuration: Alternative COM-Pin-Belegung (128x64)
    oled_cmd(0x81); oled_cmd(0xCF); // Kontrastwert setzen (0x00..0xFF, hier hoch: 0xCF)
    oled_cmd(0xD9); oled_cmd(0xF1); // Pre-charge Period setzen (Phase 1 = 1 DCLK, Phase 2 = 15 DCLKs)
    oled_cmd(0xDB); oled_cmd(0x40); // VCOMH Deselect Level setzen (~0.77 x VCC)
    oled_cmd(0xA4);                 // Entire Display ON: Ausgabe folgt dem Grafik-RAM (GDDRAM)
    oled_cmd(0xA6);                 // Normal Display: 1 = Pixel an, 0 = Pixel aus (nicht invertiert)
    oled_cmd(0xAF);                 // Display ON (Normal Mode)
}

static void oled_clear(void) {
    uint8_t zeros[128] = {0};       // 128 x 64 pixels display
    for (uint8_t page = 0; page < 8; page++) { // 8 pages with 8 pixel height 
        oled_cmd(0xB0 + page);      // page 0 is 0xB0, 1 is 0xB1 ...
        oled_cmd(0x00);             
        oled_cmd(0x10);             
        oled_spi_write(zeros, sizeof(zeros), 1);
    }
}

// KI 
static void oled_draw_char(uint8_t col, uint8_t row, char c) {
    // 8 pages with max 21 chars per page
    if (col >= 21 || row >= 8) return;
    // replace non printable ascii chars with space
    if (c < 32 || c > 126) c = ' ';

    uint8_t x = col * 6;            // Pixel-X-Position: 5 Pixel Zeichenbreite + 1 Pixel Abstand
    oled_cmd(0xB0 + row);           // Page-Adresse (Zeile 0..7)
    oled_cmd(0x00 + (x & 0x0F));    // Lower Column Start Address (untere 4 Bit von x)
    oled_cmd(0x10 + ((x >> 4) & 0x0F)); // Higher Column Start Address (obere 4 Bit von x)

    uint8_t glyph[6];               // 5 Pixelspalten Zeichen + 1 leere Abstandsspalte
    memcpy(glyph, font5x7[c - 32], 5); // Offset -32, da font5x7 bei ASCII 32 (' ') beginnt
    glyph[5] = 0x00;                // 1 Pixel Leerraum zum nächsten Zeichen
    oled_spi_write(glyph, sizeof(glyph), 1);
}

// KI
static void oled_draw_str(uint8_t col, uint8_t row, const char *str) {
    while (*str && col < 21) {      
        oled_draw_char(col++, row, *str++);
    }
}

static void reset_input_screen(void) {
    oled_clear();
    oled_draw_str(0, 0, "Input"); // Kopfzeile in Reihe 0
    oled_draw_char(0, 1, '>');    // Eingabe-Prompt in Reihe 1, Spalte 0
}

// KI basierend auf Docs: https://arm-software.github.io/psa-api/crypto/1.5/
static void init_aes_key(void) {
    ESP_ERROR_CHECK(psa_crypto_init());
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECB_NO_PADDING); 
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, 128);                    
    ESP_ERROR_CHECK(psa_import_key(&attributes, NIST_AES128_KEY, sizeof(NIST_AES128_KEY), &aes_key_id));
    psa_reset_key_attributes(&attributes);
}

static void pad_encrypt_and_send(const char *input, size_t len) {
    if (len == 0) return;
    
    // zero pad
    size_t padded_len = ((len + 15) / 16) * 16;
    uint8_t padded_buf[MAX_INPUT_LEN] = {0}; 
    memcpy(padded_buf, input, len);

    uint8_t ciphertext[MAX_INPUT_LEN] = {0};
    size_t ct_len = 0;

    psa_status_t status = psa_cipher_encrypt(
        aes_key_id,
        PSA_ALG_ECB_NO_PADDING,
        padded_buf, padded_len,
        ciphertext, sizeof(ciphertext),
        &ct_len
    );

    if (status != PSA_SUCCESS) {
        return;
    }

    oled_draw_str(0, 4, "Sent (AES-128)");

    uint8_t header[3] = {0xAA, 0x55, (uint8_t)ct_len};
    uart_write_bytes(UART_PORT, header, sizeof(header));
    uart_write_bytes(UART_PORT, ciphertext, ct_len);
}

void app_main(void)
{
    // I2C CardKB2
    i2c_master_bus_config_t i2c_conf = {
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .i2c_port = I2C_NUM_0,
        .scl_io_num = I2C_MASTER_SCL_IO,
        .sda_io_num = I2C_MASTER_SDA_IO,
        .glitch_ignore_cnt = 7,                 
        .flags.enable_internal_pullup = true,
    };
    i2c_master_bus_handle_t i2c_bus;
    ESP_ERROR_CHECK(i2c_new_master_bus(&i2c_conf, &i2c_bus));

    i2c_device_config_t kb_conf = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7, 
        .device_address = CARDKB_ADDR,
        .scl_speed_hz = I2C_COMMRATE,
    };
    i2c_master_dev_handle_t kb_handle;
    ESP_ERROR_CHECK(i2c_master_bus_add_device(i2c_bus, &kb_conf, &kb_handle));

    // 2. SPI für SSD1309 Display
    // https://documentation.espressif.com/projects/esp-idf/en/v5.2.5/esp32c6/api-reference/peripherals/spi_master.html#id10
    spi_bus_config_t spi_bus_cfg = {
        .mosi_io_num = OLED_PIN_MOSI,
        .miso_io_num = -1, .quadwp_io_num = -1,  .quadhd_io_num = -1, // unused:  Quad-SPI Write-Protect, Quad-SPI Hold, data from display to c6                 
        .sclk_io_num = OLED_PIN_SCLK,
        .max_transfer_sz = 256,                
    };
    ESP_ERROR_CHECK(spi_bus_initialize(SPI2_HOST, &spi_bus_cfg, SPI_DMA_CH_AUTO));

    spi_device_interface_config_t dev_cfg = {
        .clock_speed_hz = 4 * 1000 * 1000,      // 4 MHz SPI-Taktfrequenz
        .mode = 0,                              // SPI Mode 0 (CPOL=0, CPHA=0) für SSD1309 display
        .spics_io_num = OLED_PIN_CS,
        .queue_size = 1,                       
    };
    ESP_ERROR_CHECK(spi_bus_add_device(SPI2_HOST, &dev_cfg, &oled_spi));

    // UART1 ESP32-C3
    uart_config_t uart_config = {
        .baud_rate  = UART_BAUD_RATE,
        .data_bits  = UART_DATA_8_BITS,
        .parity     = UART_PARITY_DISABLE,
        .stop_bits  = UART_STOP_BITS_1,
        .flow_ctrl  = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    ESP_ERROR_CHECK(uart_driver_install(UART_PORT, UART_BUF_SIZE * 2, 0, 0, NULL, 0)); 
    ESP_ERROR_CHECK(uart_param_config(UART_PORT, &uart_config));
    ESP_ERROR_CHECK(uart_set_pin(UART_PORT, UART_TX_PIN, UART_RX_PIN, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));

    init_aes_key();
    oled_init();
    reset_input_screen();

    char input_buf[MAX_INPUT_LEN + 1] = {0}; 
    size_t input_len = 0;

    printf("Ready!\n> ");
    fflush(stdout);

    uint8_t key = 0;
    while (1) {
        // get input from keyboard, 0x00 = no input
        esp_err_t ret = i2c_master_receive(kb_handle, &key, 1, pdMS_TO_TICKS(100));

        // KI Code, Logik selber gedacht
        if (ret == ESP_OK && key != 0x00) {
            if (key == 0x0A || key == 0x0D) { // 0x0A '\n', 0x0D '\r' RETURN
                if (input_len > 0) {
                    pad_encrypt_and_send(input_buf, input_len);
                    vTaskDelay(pdMS_TO_TICKS(1500)); 
                    memset(input_buf, 0, sizeof(input_buf));
                    input_len = 0;
                    reset_input_screen();
                    printf("> ");
                }
            } else if (key == 0x08) { // 0x08 DEL
                if (input_len > 0) {
                    input_len--;
                    input_buf[input_len] = '\0';
                    printf("\b \b");
                    uint8_t pos = 2 + input_len; // Offset +2 für "> " am Anfang von Reihe 1
                    oled_draw_char(pos % 21, 1 + (pos / 21), ' '); // Spalte = Rest von 21, Reihe = 1 + Zeilenumbruch
                }
            } else if (key >= 32 && key <= 126 && input_len < MAX_INPUT_LEN) { // Druckbarer ASCII-Bereich (32..126)
                char c = (char)key;
                input_buf[input_len] = c;
                uint8_t pos = 2 + input_len; // Offset +2 für "> " am Anfang von Reihe 1
                oled_draw_char(pos % 21, 1 + (pos / 21), c); // Automatischer Umbruch alle 21 Zeichen ab Reihe 1
                input_len++;
                printf("%c", c);
            }
            fflush(stdout);
        }
        vTaskDelay(pdMS_TO_TICKS(30)); 
    }
}