import subprocess

try:
    cmd = [
        "wsl", "-d", "Ubuntu", "--", "bash", "-c",
        "cd '/mnt/e/Cyber Security/CTF/RITSEC_CTF/Black Ledger' && echo 'zo21_parrot_lootutinyroutes1701!' | qemu-aarch64 -L /usr/aarch64-linux-gnu ./black_ledger"
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    print("STDOUT:", res.stdout)
    print("STDERR:", res.stderr)
except Exception as e:
    print("Error:", e)
