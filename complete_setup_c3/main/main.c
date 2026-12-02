#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/i2c_master.h"
#include "driver/uart.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "psa/crypto.h"

static const char *TAG = "C3_RECEIVER";

// UART1 Konfiguration (Verbindung zum ESP32-C6)
#define UART_PORT           UART_NUM_1
#define UART_TX_PIN         6
#define UART_RX_PIN         7
#define UART_BAUD_RATE      115200
#define UART_BUF_SIZE       256

// I2C Konfiguration (SH1106 OLED Display am ESP32-C3)
#define I2C_MASTER_SDA_IO   8
#define I2C_MASTER_SCL_IO   9
#define OLED_ADDR           0x3C
#define I2C_COMMRATE        100000

// Offizieller NIST SP 800-38A F.1.1 AES-128 Key (identisch zum C6)
static const uint8_t NIST_AES128_KEY[16] = {
    0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
    0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
};

static i2c_master_dev_handle_t oled_handle;
static psa_key_id_t aes_key_id = 0;

// Kompakte 5x7 ASCII-Schriftart (Zeichen 32 ' ' bis 126 '~')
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

static esp_err_t oled_cmd(i2c_master_dev_handle_t oled, uint8_t cmd) {
    uint8_t buf[2] = {0x00, cmd};
    return i2c_master_transmit(oled, buf, 2, pdMS_TO_TICKS(100));
}

// SH1106 Display Initialisierung
static void oled_init(i2c_master_dev_handle_t oled) {
    vTaskDelay(pdMS_TO_TICKS(100));
    ESP_ERROR_CHECK(oled_cmd(oled, 0xAE));
    oled_cmd(oled, 0xD5); oled_cmd(oled, 0x80);
    oled_cmd(oled, 0xA8); oled_cmd(oled, 0x3F);
    oled_cmd(oled, 0xD3); oled_cmd(oled, 0x00);
    oled_cmd(oled, 0x40);
    oled_cmd(oled, 0xAD); oled_cmd(oled, 0x8B);
    oled_cmd(oled, 0xA1);
    oled_cmd(oled, 0xC8);
    oled_cmd(oled, 0xDA); oled_cmd(oled, 0x12);
    oled_cmd(oled, 0x81); oled_cmd(oled, 0xFF);
    oled_cmd(oled, 0xA4);
    oled_cmd(oled, 0xA6);
    oled_cmd(oled, 0xAF);
}

// KI
static void oled_clear(i2c_master_dev_handle_t oled) {
    uint8_t zero_chunk[67];
    memset(zero_chunk, 0x00, sizeof(zero_chunk));
    zero_chunk[0] = 0x40;

    for (uint8_t page = 0; page < 8; page++) {
        oled_cmd(oled, 0xB0 + page);

        // Linke Hälfte löschen (ab Spalte 0)
        oled_cmd(oled, 0x00);
        oled_cmd(oled, 0x10);
        i2c_master_transmit(oled, zero_chunk, sizeof(zero_chunk), pdMS_TO_TICKS(200));

        // Rechte Hälfte löschen (ab Spalte 66)
        oled_cmd(oled, 0x02);
        oled_cmd(oled, 0x14);
        i2c_master_transmit(oled, zero_chunk, sizeof(zero_chunk), pdMS_TO_TICKS(200));
    }

    // Kurze Pause, damit der SH1106-Controller bereit für den nächsten Befehl ist
    vTaskDelay(pdMS_TO_TICKS(10));
}

// KI
static void oled_draw_line(i2c_master_dev_handle_t oled, uint8_t row, const char *str) {
    if (row >= 8) return;

    // 1 Steuerbyte (0x40 = Daten) + 128 Pixel-Spalten (komplette Displaybreite)
    uint8_t line_buf[129];
    memset(line_buf, 0x00, sizeof(line_buf));
    line_buf[0] = 0x40;

    uint8_t col = 0;
    while (*str && col < 21) {
        char c = *str++;
        if (c < 32 || c > 126) c = ' ';
        memcpy(&line_buf[1 + (col * 6)], font5x7[c - 32], 5);
        col++;
    }

    oled_cmd(oled, 0xB0 + row);
    oled_cmd(oled, 0x02); // Low Column = 2
    oled_cmd(oled, 0x10); // High Column = 0

    i2c_master_transmit(oled, line_buf, sizeof(line_buf), pdMS_TO_TICKS(200));
}

static void oled_draw_str_wrap(i2c_master_dev_handle_t oled, uint8_t start_row, const char *str) {
    char line[22];
    uint8_t row = start_row;
    size_t len = strlen(str);
    size_t offset = 0;

    while (offset < len && row < 8) {
        size_t chunk = (len - offset > 21) ? 21 : (len - offset);
        memcpy(line, &str[offset], chunk);
        line[chunk] = '\0';
        oled_draw_line(oled, row, line);
        offset += chunk;
        row++;
    }
}

static void init_aes_key(void) {
    ESP_ERROR_CHECK(psa_crypto_init());
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECB_NO_PADDING);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, 128);
    ESP_ERROR_CHECK(psa_import_key(&attributes, NIST_AES128_KEY, sizeof(NIST_AES128_KEY), &aes_key_id));
    psa_reset_key_attributes(&attributes);
}

void app_main(void)
{
    // I2C-Bus SH1106 OLED-Display 
    i2c_master_bus_config_t bus_conf = {
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .i2c_port = I2C_NUM_0,
        .scl_io_num = I2C_MASTER_SCL_IO,
        .sda_io_num = I2C_MASTER_SDA_IO,
        .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    i2c_master_bus_handle_t bus_handle;
    ESP_ERROR_CHECK(i2c_new_master_bus(&bus_conf, &bus_handle));

    i2c_device_config_t oled_conf = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = OLED_ADDR,
        .scl_speed_hz = I2C_COMMRATE,
    };
    ESP_ERROR_CHECK(i2c_master_bus_add_device(bus_handle, &oled_conf, &oled_handle));

    // UART1 ESP32-C6 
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
    gpio_set_pull_mode(UART_RX_PIN, GPIO_PULLUP_ONLY);

    init_aes_key();
    oled_init(oled_handle);
    oled_clear(oled_handle);
    oled_draw_str_wrap(oled_handle, 0, "C3 Bereit (AES-128)");
    oled_draw_str_wrap(oled_handle, 2, "Warte auf UART...");

    ESP_LOGI(TAG, "Bereit auf UART1 (RX=GPIO7) & I2C OLED (SDA=8, SCL=9)");

    uint8_t byte = 0;
    while (1) {
        // start header 0xAA 0x55] 
        if (uart_read_bytes(UART_PORT, &byte, 1, pdMS_TO_TICKS(100)) == 1 && byte == 0xAA) {
            if (uart_read_bytes(UART_PORT, &byte, 1, pdMS_TO_TICKS(50)) == 1 && byte == 0x55) {
                uint8_t ct_len = 0;
                if (uart_read_bytes(UART_PORT, &ct_len, 1, pdMS_TO_TICKS(50)) == 1 &&
                    ct_len > 0 && ct_len <= 64 && (ct_len % 16 == 0)) {

                    uint8_t ciphertext[64] = {0};
                    int read_bytes = uart_read_bytes(UART_PORT, ciphertext, ct_len, pdMS_TO_TICKS(200));

                    if (read_bytes == ct_len) {
                        uint8_t decrypted[65] = {0};
                        size_t dec_len = 0;

                        psa_status_t status = psa_cipher_decrypt(
                            aes_key_id,
                            PSA_ALG_ECB_NO_PADDING,
                            ciphertext, ct_len,
                            decrypted, 64,
                            &dec_len
                        );

                        if (status == PSA_SUCCESS) {
                            decrypted[dec_len] = '\0';

                            char hex_str[129] = {0};
                            for (size_t i = 0; i < ct_len; i++) {
                                sprintf(&hex_str[i * 2], "%02X", ciphertext[i]);
                            }

                            ESP_LOGI(TAG, "Ciphertext (%dB): %s", ct_len, hex_str);
                            ESP_LOGI(TAG, "Entschluesselt  : \"%s\"", (char *)decrypted);

                            oled_clear(oled_handle);
                            oled_draw_str_wrap(oled_handle, 0, "Ciphertext (Hex):");
                            oled_draw_str_wrap(oled_handle, 1, hex_str);
                            oled_draw_str_wrap(oled_handle, 4, "Klartext (AES-128):");
                            oled_draw_str_wrap(oled_handle, 5, (char *)decrypted);
                        } else {
                            ESP_LOGE(TAG, "AES Decrypt Fehler: %d", (int)status);
                        }
                    }
                }
            }
        }
    }
}