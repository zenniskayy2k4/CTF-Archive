# ESP Firmware Flash Guide

This document explains how to install the required tools and flash the firmware onto an ESP32-based device using `esptool.py`.

## Requirements

- Python 3.x
- ESP32 development board
- USB cable and driver installed (e.g., CP210x, CH340)
- One or more `.bin` firmware files to flash

## 1. Install `esptool.py`

Install globally:

```bash
pip install esptool
```

Or, using a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
pip install esptool
```

Check installation:
    ```esptool.py --version```

## 2. Identify Serial Port
Linux/macOS: typically /dev/ttyUSB0, /dev/tty.SLAB_USBtoUART, or similar

Windows: COM port (e.g., COM3) visible in Device Manager

Make sure you have read/write permissions on the device (e.g., add yourself to the dialout group on Linux):

sudo usermod -a -G dialout $USER


Log out and log back in for changes to apply.

## 3. Flash the Firmware

### Flash the Firmware

```bash
esptool.py --chip esp32 --port /dev/ttyUSB0 --baud 460800 write_flash -z \
  0x1000 bootloader.bin \
  0x8000 partition-table.bin \
  0x10000 hello-espilon.bin
```

Replace /dev/ttyUSB0 with the actual serial port of your device.

## 4. Interacting with the Device

Once flashed, connect to the serial output to monitor logs or interact with a UART console:

```bash
screen /dev/ttyUSB0 115200
```

Or using minicom:

```bash
minicom -D /dev/ttyUSB0 -b 115200
```

## 5. Troubleshooting

Permission Denied on /dev/ttyUSB0
Ensure your user has the correct permissions (dialout group on Linux).

esptool.py not found
Confirm it's installed and in your system PATH.

No output in serial console
Press the RESET or BOOT button on the board if needed. Some boards require holding the BOOT button during flashing.

## 6. File Layout Reference

Your firmware directory should contain the following files:

    - bootloader.bin
    - partition-table.bin
    - hello-espilon.bin
