"""A small admin script with typical injection bugs (analysed, never run)."""

import os
import pickle
import shlex
import sqlite3
import subprocess
import sys


def ping_host():
    host = input("Host to ping: ")
    cmd = "ping -c 1 " + host
    os.system(cmd)


def find_user(conn: sqlite3.Connection):
    name = sys.argv[1]
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return conn.execute(query).fetchall()


def find_user_safe(conn: sqlite3.Connection):
    name = sys.argv[1]
    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()


def archive(folder_env: str = "BACKUP_DIR"):
    folder = os.environ.get(folder_env, "/tmp")
    subprocess.run(f"tar czf backup.tgz {folder}", shell=True)


def archive_safe():
    folder = shlex.quote(os.environ.get("BACKUP_DIR", "/tmp"))
    subprocess.run(f"tar czf backup.tgz {folder}", shell=True)


def calculator():
    expr = input("2+2? ")
    return eval(expr)


def load_session():
    blob = sys.stdin.buffer.read()
    return pickle.loads(blob)


def read_report():
    page = int(input("page: "))
    with open(f"reports/{page}.txt") as fh:
        return fh.read()
