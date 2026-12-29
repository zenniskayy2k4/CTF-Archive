import subprocess

print("Updating apt...")
subprocess.run(["wsl", "-d", "Ubuntu", "-u", "root", "--", "apt-get", "update"])
print("Installing packages...")
res = subprocess.run(["wsl", "-d", "Ubuntu", "-u", "root", "--", "apt-get", "install", "-y", "libc6-arm64-cross"], capture_output=True, text=True)
print("STDOUT:", res.stdout)
print("STDERR:", res.stderr)
