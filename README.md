# studienarbeit-c-test
Test Code für die Machbarkeitsanalyse

Versuchsaufbau-Idee:
- Input über das Keyboard per I2 an den ESP32C6
- C6 sendet Eingabe per SPI an das große Display
- AES-128-ECB Encryption mit dem NIST Testvektor Key
- Des Plaintext wird gepadded mit 0ern auf Vielfache von 16, max 4 Blöcke 
- Sobald Enter Taste aus dem C6 gedrückt wird, wird der Cipertext über UART an den ESP32C3 gesendet
-  AES-128-ECB Decryption mit dem NIST Testvektor Key
- C6 sendet Ausgabe per I2C an das kleine Display

![Aufbau](aufbau.png)