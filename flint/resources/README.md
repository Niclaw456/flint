# Bundled C5 slave firmware

`c5-slave.bin` is the **CardLab-v2 `c5_slave`** firmware, merged into a single
flashable image (bootloader + partition table + otadata + app at 0x0).

- Source: `firmware/c5-slave/src/c5_slave.ino` (a copy of
  `Niclaw456/Cardlab-v2:c5_slave/c5_slave.ino`), built for the Seeed XIAO
  ESP32-C5 with native-USB flags (`ARDUINO_USB_MODE=1`,
  `ARDUINO_USB_CDC_ON_BOOT=1`) so it talks over the chip's built-in USB.
- Built and committed by CI (`.github/workflows/build-c5-firmware.yml`);
  `make deb` / the release workflow rebuild it too.
- `c5-slave.version` is a readable marker (`cardlab-v2`), shown by the
  in-app C5 Flasher.

The C5 Slave Wi-Fi tool drives this firmware over serial using CardLab's
command set (PING / SCAN5 / SNIFF5 / DEAUTH5 / BSPAM5 / ...).
