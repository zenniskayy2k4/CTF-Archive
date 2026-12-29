#!/usr/bin/env python3

import requests
import subprocess
from urllib.parse import urlparse, parse_qs
import os

FIRMWARE_DOWNLOAD_PATH = "/tmp/firmwares"

verified_firmwares = []


def download_file(path):
    try:
        parsed = urlparse(path)
        params = parse_qs(parsed.query)
        fw_name = params["firmware"][0]
    except Exception:
        print(f"Invalid URL or firmware name: {path}")
        return

    print(f"Fetching firmware file from {path}. Please wait...")
    try:
        r = requests.get(path)
    except Exception as e:
        print(f"Failed to fetch firmware file with error: {e}. Aborting..")
        return

    fw_path = os.path.join(FIRMWARE_DOWNLOAD_PATH, fw_name)
    with open(fw_path, "wb") as f:
        f.write(r.content)

    print(
        f"Firmware downloaded successfully and saved in {fw_path}. Use verify {fw_path} to verify the integrity of the firmware file before applying to prevent errors"
    )


def firmware_version():
    fw_version = ""

    with open("/etc/bink_ink_version", "r") as f:
        fw_version = f.read().strip()

    print(f"Bink ink is running firmware {fw_version}")


def verify(firmware_file):
    real_path = os.path.realpath(os.path.join(FIRMWARE_DOWNLOAD_PATH, firmware_file))
    if not real_path.startswith(FIRMWARE_DOWNLOAD_PATH) or not os.path.isfile(
        real_path
    ):
        print("Invalid path")
        return

    print("Verifying firmware, please wait..")

    ret = subprocess.run(["/home/brunner_operator/bink_ink_verify.sh", firmware_file])
    if ret.returncode != 0:
        print(f"verification failed of firmware file {firmware_file}")
        return

    print(f"Verification of firmware file {firmware_file}, success!!")
    print(f"Use apply {firmware_file} to apply!")
    verified_firmwares.append(firmware_file)


def firmware_apply(firmware_file):
    print("Feature is disabled. Please contact support.")


def list_downloaded(arg):
    firmwares = os.listdir("/tmp/firmwares")
    print("Available firmwares for verification:")
    for firmware in firmwares:
        print(firmware)

    print("\nUse verify <firmware_name> to verify the integrity of the firmware")


def print_license(arg):
    with open("/etc/bink_ink_license") as f:
        the_license = f.read()

    print(the_license)


def show_help(arg):
    print("Available commands:")
    print(
        "get          Fetch a firmware file from a local server or Brunnerne Inc. server"
    )
    print("version      List the Bink ink firmware version")
    print(
        "list         List already fetched firmware files (for verification and applying)"
    )
    print("verify       Verify a firmware's integrity")
    print(
        "apply        Apply a previously verified firmware (currently only available by contacting support)"
    )
    print("license      print the software license of Bink ink")
    print("help         print this message")
    print("exit         exit this interface")


def do_exit(arg):
    exit(0)


commands = {
    "get": download_file,
    "version": firmware_version,
    "list": list_downloaded,
    "verify": verify,
    "apply": firmware_apply,
    "license": print_license,
    "help": show_help,
    "exit": do_exit,
}


def startup_message():
    print("Bink ink update tool v1.0.5")
    print("Brought to you by Brunnerne Inc.")
    print("Write help for a list of commands")


def cmdline():
    user_input = input("> ")

    split_user_input = user_input.split(" ")
    cmd = split_user_input[0].casefold()

    arg = None
    if len(split_user_input) > 1:
        arg = split_user_input[1]

    if cmd not in commands:
        print(
            f"Unrecognized command: {cmd}, write help for a list of available commands"
        )
        return

    commands[cmd](arg)


if not os.path.isdir(FIRMWARE_DOWNLOAD_PATH):
    os.mkdir(FIRMWARE_DOWNLOAD_PATH)

startup_message()

while True:
    cmdline()
