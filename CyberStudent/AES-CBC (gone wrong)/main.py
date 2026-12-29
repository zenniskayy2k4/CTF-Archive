from PIL import Image
from Crypto.Cipher import AES
import os

# "raw" aes: 16 bytes in, 16 bytes out.
def aes_encrypt(key, plaintext):
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(plaintext)

# my self implemented AES-CBC mode :)))) (i'm very proud of it)
def aes_cbc_encrypt(key, plaintext, iv):
    ciphertext = bytes()
    number_of_blocks = len(plaintext) // 16 + (0 if len(plaintext) % 16 == 0 else 1)

    if len(plaintext) % 16 != 0:
        plaintext += b"\x00" * (16 - (len(plaintext) % 16))

    for block_index in range(number_of_blocks):
        current_block = aes_encrypt(key, plaintext[block_index * 16:(block_index + 1) * 16])
        if block_index == 0:
            current_block = bytes([x ^ y for x, y in zip(current_block, iv)])
        else:
            current_block = bytes([x ^ y for x, y in zip(current_block, ciphertext[(block_index - 1) * 16:block_index * 16])])
        ciphertext += current_block
    return ciphertext

def serialize_pixels(pixels, width, height):
    serialized_pixels = bytes()
    for y in range(height):
        for x in range(width):
            r, g, b = pixels[x, y]
            serialized_pixels += r.to_bytes(1, "little", signed=False)
            serialized_pixels += g.to_bytes(1, "little", signed=False)
            serialized_pixels += b.to_bytes(1, "little", signed=False)
    return serialized_pixels

def encrypt_image(path):
    image = Image.open(path)
    image = image.convert("RGB")
    pixels = image.load()
    serialized_pixels = serialize_pixels(pixels, image.width, image.height)
    key = os.urandom(16)
    iv = os.urandom(16)
    #iv = b"YELLOWSUBMARINES"
    encrypted_pixels = aes_cbc_encrypt(key, serialized_pixels, iv)
    for y in range(image.height):
        for x in range(image.width):
            r = encrypted_pixels[3 * y * image.width + 3 * x]
            g = encrypted_pixels[3 * y * image.width + 3 * x + 1]
            b = encrypted_pixels[3 * y * image.width + 3 * x + 2]
            pixels[x, y] = (r, g, b)
    image.save("encrypted_" + path)
    with open("iv", "wb") as file:
        file.write(iv)

encrypt_image("flag.png")