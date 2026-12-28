# C5 Slave

Firmware for an **ESP32-C5** board that turns it into a Wi-Fi "helper" chip
you can plug into a bigger computer (like the M5Stack CardputerZero running
Flint) over a USB cable, and command over a plain text serial connection.

If you're new to coding: don't worry, nothing here needs you to write code.
You just need to **build** this project (turn it into a file the chip can
run) and **upload** it to your board, the same way you already flash your
other ESP32 projects with PlatformIO.

## What you need

- An ESP32-C5 board (any of them — a bare DevKitC-1, a Seeed XIAO ESP32C5, a
  LilyGO T-Dongle-C5, etc.)
- VS Code with the PlatformIO extension (same setup you already use)
- A USB cable that can carry data (not a charge-only cable)

## Step 1 — Open this folder as a PlatformIO project

1. Open VS Code.
2. PlatformIO icon (the little alien head) in the left sidebar → **Open
   Project** → pick this `c5-slave` folder.
3. Wait for PlatformIO to finish indexing (bottom status bar settles down).

## Step 2 — If you're using a board that isn't the plain DevKitC-1

Open `platformio.ini` and change this line:

```ini
board = esp32-c5-devkitc-1
```

to your board's PlatformIO name instead — for example:

```ini
board = seeed_xiao_esp32c5
```

(Search "platformio board <your board name>" if you're not sure what name
to use — most ESP32-C5 board product pages list it directly.)

## Step 3 — Build and upload

1. Plug your ESP32-C5 board into your computer via USB.
2. In VS Code's bottom blue toolbar, click the **checkmark** icon (Build)
   first, just to make sure everything compiles. First build will take a
   few extra minutes — PlatformIO has to download a whole extra toolchain
   for this new chip.
3. Once that succeeds, click the **right-arrow** icon (Upload).
4. If PlatformIO can't find the port automatically, hold the board's "BOOT"
   button while plugging it in, or check Device Manager (Windows) /
   `ls /dev/tty*` for which port it is and set `upload_port = COMx` (or
   `/dev/ttyACMx`) in `platformio.ini`.

## Step 4 — Try talking to it

1. Click the **plug icon** (Serial Monitor) in the same toolbar.
2. You should see:
   ```
   READY C5SLAVE v3
   ```
   (the number after "v" is the firmware version — it'll go up over time as
   this gets updated; "v3" is current as of this README.)
3. Type `PING` and press Enter. You should get back:
   ```
   PONG C5SLAVE v3
   ```
4. Try `STATUS`, `CH 6`, and `SNIFF 1` (then `SNIFF 0` to stop — once sniff
   is on, you'll see a flood of `PKT ...` lines; that's working correctly,
   it's just a lot of text!).
5. Try a 5GHz channel too: `CH 149`, then `STATUS` again — it should now
   say `band=5G channel=149` instead of `band=2G`. This is a newer, less
   certain part of the firmware (see "Known limitations" in
   `docs/PROTOCOL.md`), so it's worth specifically checking this step works
   on your actual board rather than assuming it does.
6. Try the continuous deauth mode: `DEAUTH aa:bb:cc:dd:ee:ff ff:ff:ff:ff:ff:ff 0`
   (a made-up BSSID is fine, just to check the behavior). You should get
   `OK DEAUTH START` right away, then a `DEAUTH <n>` line about once a
   second with a growing count. Send `STOP` and you should get `OK STOP`,
   and the counting should stop. This is the newest part of the firmware —
   also worth specifically checking on your actual board.

If all of that works, the board itself is doing its job correctly.

## What this is (and isn't) part of yet

This firmware is a **standalone piece** right now — it doesn't talk to the
Flint app yet. Think of it like a phone with no one calling it: it's ready
and listening for commands, but nothing on the CardputerZero side knows how
to use it yet. That's a second, separate piece of work (teaching Flint's own
code about this new dongle) described in `docs/PROTOCOL.md` under "Next
steps" — happy to build that part next once this firmware has been tried on
real hardware.

## Files in this project

```
c5-slave/
├── platformio.ini      - tells PlatformIO how to build/flash this project
├── src/main.cpp         - the actual firmware code, heavily commented
├── docs/PROTOCOL.md     - the exact command language this firmware speaks
└── README.md            - this file
```
