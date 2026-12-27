"""Native Setup owns upgrades and recovery. Never overwrite an existing identity."""
from pathlib import Path
import os
import pwd
import re
import stat
import subprocess
import sys
import uuid

PAIR = ('endpoint-agent', 'endpoint-agent-user-sensor')


def check_packages(expected):
    for package in PAIR:
        result = subprocess.run(['rpm', '-q', '--queryformat', '%{VERSION}-%{RELEASE}.%{ARCH}', package],
                                capture_output=True, text=True, timeout=30)
        if expected == 'clean':
            if result.returncode != 1:
                raise ValueError('existing RPM or package query failed')
        elif result.returncode or result.stdout != expected+'.x86_64':
            raise ValueError('package version mismatch')


def check(expected):
    check_packages(expected)
    if expected == 'clean':
        for name in ('/etc/endpoint-agent', '/var/lib/endpoint-agent', '/var/lib/endpoint-agent-installation',
                     '/opt/endpoint-agent'):
            if os.path.lexists(name):
                raise ValueError('existing Endpoint state requires operator review')
        print(uuid.uuid4())
        return
    subprocess.run(['systemctl', 'is-active', '--quiet', 'endpoint-agent.service'], check=True, timeout=15)
    account = pwd.getpwnam('endpoint-agent')
    credential = Path('/var/lib/endpoint-agent/device-credential')
    info = credential.lstat()
    if (credential.resolve() != credential or not stat.S_ISREG(info.st_mode)
            or info.st_uid != account.pw_uid or info.st_gid != account.pw_gid
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size == 0):
        raise ValueError('enrollment incomplete')


if __name__ == '__main__':
    if len(sys.argv) != 2 or not re.fullmatch(r'clean|\d+\.\d+\.\d+-alt\d+', sys.argv[1], re.ASCII):
        raise SystemExit(2)
    check(sys.argv[1])
