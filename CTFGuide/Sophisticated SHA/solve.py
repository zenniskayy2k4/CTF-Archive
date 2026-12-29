import hashlib
import multiprocessing

TARGET = "fab187e1a241ffbf20bd0a42b6aafb3d861683f393914180475296d82f0525f6"
WORDLIST = "rockyou.txt"

def check_word(word):
    word = word.strip()
    if hashlib.sha256(f"ctfguide{{{word}}}".encode()).hexdigest() == TARGET:
        return word
    return None

def main():
    with multiprocessing.Pool() as pool:
        with open(WORDLIST, 'r', encoding='latin-1') as f:
            for result in pool.imap_unordered(check_word, f, chunksize=10000):
                if result:
                    print(f"Flag: ctfguide{{{result}}}")
                    pool.terminate()
                    return

if __name__ == "__main__":
    main()