# flint/resources

Bundled runtime resources that ship inside the installed app (`/opt/flint/...`).

- `c5-slave.bin` — the merged ESP32-C5 slave firmware the on-device **C5 Flasher**
  (Settings → C5 Flasher) writes at offset `0x0`. It is committed by CI (not hand-edited): a
  build artifact produced and committed by CI (`.github/workflows/build-c5-firmware.yml`, and
  `release.yml` for releases) from `firmware/c5-slave/`. When absent, the flasher
  reports that no firmware is bundled and offers to flash a `.bin` you drop on the
  SD card instead.
- `c5-slave.version` — the firmware's FW_VERSION string, shown by the flasher.
