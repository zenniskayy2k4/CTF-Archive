import subprocess

cmd = [
    "wsl", "-d", "Ubuntu", "-u", "root", "--", "bash", "-c",
    "echo -n 'zo21_parrot_lootutinyroutes1701!' | qemu-aarch64 -L /usr/aarch64-linux-gnu '/mnt/e/Cyber Security/CTF/RITSEC_CTF/Black Ledger/black_ledger'"
]
res = subprocess.run(cmd, capture_output=True, text=True)
print("STDOUT:", res.stdout)
print("STDERR:", res.stderr)
