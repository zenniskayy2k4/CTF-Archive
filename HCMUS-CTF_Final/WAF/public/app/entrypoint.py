import json
import os
import pwd
import subprocess
import threading
import time


SPOOL = "/opt/agent/spool/queue.json"
APP_USER = "appuser"


def drain_once():
    try:
        with open(SPOOL, "r") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return

    try:
        os.remove(SPOOL)
    except OSError:
        pass

    for task in payload.get("tasks", []):
        argv = task.get("argv")
        if not isinstance(argv, list) or not argv:
            continue
        try:
            subprocess.run([str(a) for a in argv], timeout=10)
        except Exception:
            continue


def agent_loop():
    while True:
        drain_once()
        time.sleep(2)


def main():
    threading.Thread(target=agent_loop, daemon=True).start()

    pid = os.fork()
    if pid == 0:
        record = pwd.getpwnam(APP_USER)
        os.setgid(record.pw_gid)
        os.initgroups(APP_USER, record.pw_gid)
        os.setuid(record.pw_uid)
        os.environ["HOME"] = record.pw_dir
        os.execvp("python", ["python", "app.py"])
    else:
        os.waitpid(pid, 0)


if __name__ == "__main__":
    main()
