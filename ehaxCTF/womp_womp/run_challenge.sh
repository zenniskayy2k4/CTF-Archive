#!/bin/sh
set -eu

cd /home/ctf
exec env -i PATH=/usr/bin:/bin LD_LIBRARY_PATH=/home/ctf ./challenge