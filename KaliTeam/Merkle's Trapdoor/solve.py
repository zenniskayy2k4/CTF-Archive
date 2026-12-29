#!/usr/bin/env python3

CIPHERTEXT_HEX = (
    "1b99090e0a6109e30414099a090e0a6f"
    "211704f4060a20341b99058c060a1c28"
    "09d51cbd0a6104e60a6f1cbd21921c28"
    "1b9921921cbd090320421cbd203f1b990a72"
)

PUBLIC_KEY = [14, 5937, 140, 213, 3, 1403, 901, 2009]


def knapsack_sum(value: int) -> int:
    """
    Tính ciphertext tương ứng với một byte.

    PUBLIC_KEY[i] tương ứng với bit thứ i,
    trong đó i=0 là least significant bit.
    """
    total = 0

    for bit_index, weight in enumerate(PUBLIC_KEY):
        if value & (1 << bit_index):
            total += weight

    return total


def build_lookup_table() -> dict[int, int]:
    """
    Tạo ánh xạ:
        subset sum -> byte plaintext
    """
    lookup = {}

    for byte_value in range(256):
        subset_sum = knapsack_sum(byte_value)

        if subset_sum in lookup:
            raise ValueError(
                f"Collision: sum {subset_sum} ứng với cả "
                f"{lookup[subset_sum]:#x} và {byte_value:#x}"
            )

        lookup[subset_sum] = byte_value

    return lookup


def decrypt(ciphertext_hex: str) -> bytes:
    if len(ciphertext_hex) % 4 != 0:
        raise ValueError(
            "Ciphertext phải gồm các block 16-bit, "
            "tức độ dài chuỗi hex phải chia hết cho 4."
        )

    lookup = build_lookup_table()
    plaintext = bytearray()

    for offset in range(0, len(ciphertext_hex), 4):
        block_hex = ciphertext_hex[offset : offset + 4]
        ciphertext_value = int(block_hex, 16)

        if ciphertext_value not in lookup:
            raise ValueError(
                f"Không tìm thấy subset cho block "
                f"{block_hex} = {ciphertext_value}"
            )

        plaintext.append(lookup[ciphertext_value])

    return bytes(plaintext)


def main() -> None:
    plaintext = decrypt(CIPHERTEXT_HEX)

    print(f"Flag: {plaintext.decode('ascii')}")


if __name__ == "__main__":
    main()