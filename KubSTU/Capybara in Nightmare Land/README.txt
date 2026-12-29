
+--------------------------------------------------------------+
|           CAPYBARA'S ENCRYPTED SECRET                        |
+--------------------------------------------------------------+
|  The flag is XOR encrypted.                                  |
|  The key is hidden in the original image...                  |
|  Look closer at the pixels!                                  |
|                                                              |
|  Hint: LSB (Least Significant Bit)                           |
|  Password length: 19 characters                          |
+--------------------------------------------------------------+

Encrypted flag (hex): 0544053b20384f3a03333a6b3d49334b6f71573e482f09370605004e

Python decrypt example:
    key = "???"  # Find the key in the image!
    encrypted = bytes.fromhex("0544053b20384f3a03333a6b3d49334b6f71573e482f09370605004e")
    flag = ''.join(chr(b ^ ord(key[i % len(key)])) for i, b in enumerate(encrypted))
