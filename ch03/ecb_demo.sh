#!/usr/bin/env bash
# BSCS3114 Chapter 3 - encrypt the pixels of work/logo.bmp with AES-128 in ECB and CBC mode
# (the 54-byte BMP header is kept so that the result can still be displayed)
set -euo pipefail
cd "$(dirname "$0")/work"
KEY=$(openssl rand -hex 16); IV=$(openssl rand -hex 16)
head -c 54 logo.bmp > header.bin
tail -c +55 logo.bmp > pixels.bin
openssl enc -aes-128-ecb -K "$KEY" -nosalt -nopad -in pixels.bin -out pixels.ecb 2>/dev/null || \
  openssl enc -aes-128-ecb -K "$KEY" -nosalt -in pixels.bin | head -c "$(stat -c %s pixels.bin)" > pixels.ecb
openssl enc -aes-128-cbc -K "$KEY" -iv "$IV" -nosalt -in pixels.bin | head -c "$(stat -c %s pixels.bin)" > pixels.cbc
cat header.bin pixels.ecb > logo-ecb.bmp
cat header.bin pixels.cbc > logo-cbc.bmp
rm -f header.bin pixels.bin pixels.ecb pixels.cbc
magick logo.bmp logo-ecb.bmp logo-cbc.bmp -scale 200% -bordercolor white -border 10 +append compare.png
echo "key (hex) : $KEY"
echo "created   : logo-ecb.bmp  logo-cbc.bmp  compare.png  (original | ECB | CBC)"
