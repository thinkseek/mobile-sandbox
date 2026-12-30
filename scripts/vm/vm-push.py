#!/usr/bin/env python3
"""Chunked base64 file pusher over SSH for Windows OpenSSH guests (avoids scp/large-stdin truncation)."""
import base64
import pathlib
import subprocess
import sys


def push_file(host: str, port: int, user: str, local_path: str, remote_path: str, chunk_bytes: int = 12000) -> None:
    data = pathlib.Path(local_path).read_bytes()
    b64 = base64.b64encode(data).decode("ascii")
    tmp_b64 = remote_path + ".b64tmp"
    ssh_base = [
        "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=10", "-p", str(port), f"{user}@{host}",
    ]
    init_cmd = f'powershell -NoProfile -Command "New-Item -Force -ItemType Directory (Split-Path -Parent \'{remote_path}\') | Out-Null; Set-Content -NoNewline -Encoding Ascii -Path \'{tmp_b64}\' -Value \'\'"'
    subprocess.run(ssh_base + [init_cmd], check=True)
    for i in range(0, len(b64), chunk_bytes):
        part = b64[i:i + chunk_bytes]
        append_cmd = f'powershell -NoProfile -Command "Add-Content -NoNewline -Encoding Ascii -Path \'{tmp_b64}\' -Value \'{part}\'"'
        subprocess.run(ssh_base + [append_cmd], check=True)
    decode_cmd = (
        f'powershell -NoProfile -Command "'
        f'$b=[Convert]::FromBase64String((Get-Content -Raw -Path \'{tmp_b64}\'));'
        f'[IO.File]::WriteAllBytes(\'{remote_path}\',$b);'
        f'Remove-Item -Force \'{tmp_b64}\'"'
    )
    subprocess.run(ssh_base + [decode_cmd], check=True)
    print(f"Pushed {len(data)} bytes -> {user}@{host}:{port}:{remote_path}")


if __name__ == "__main__":
    if len(sys.argv) != 6:
        print("Usage: vm-push.py <host> <port> <user> <local_file> <remote_windows_path>", file=sys.stderr)
        raise SystemExit(2)
    push_file(sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5])
