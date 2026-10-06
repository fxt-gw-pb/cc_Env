#!/usr/bin/env python3
"""Collect a NEW user's static ISP credentials locally, without shell history."""
import argparse
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import stat


def validate(value):
    if value.get('type') not in ('socks5', 'http'):
        raise ValueError('Protocol must be explicitly socks5 or http (HTTPS = http + tls).')
    if not isinstance(value.get('port'), int) or not 1 <= value['port'] <= 65535:
        raise ValueError('Invalid port.')
    host = value.get('server', '')
    if not host or any(c.isspace() for c in host) or any(c in host for c in '/@#?'):
        raise ValueError('Provide a host/IP, not a URL or subscription token.')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r'[A-Za-z0-9.-]+', host):
            raise ValueError('Invalid host. Enter an ASCII/IDNA hostname or IP.')
    if not value.get('username') or not value.get('password'):
        raise ValueError('Username and password are required.')
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    destination = args.out.expanduser().absolute()
    if any((p / '.git').exists() for p in [destination.parent, *destination.parents]):
        raise SystemExit('Credentials must be stored OUTSIDE a Git checkout.')
    if destination.parent.exists() and stat.S_IMODE(destination.parent.stat().st_mode) & 0o077:
        raise SystemExit('Use an owner-only directory (chmod 700).')
    if args.out.exists():
        raise SystemExit('Refusing to overwrite an existing credential file.')
    if not os.isatty(0):
        raise SystemExit('Run this in a local interactive terminal; no credentials on command line.')
    protocol = input('服务商明确标注的协议 (socks5 / http / https): ').strip().lower()
    server = input('静态 ISP 代理 IP 或主机名（不要填订阅链接）: ').strip()
    port = int(input('端口: ').strip())
    username = getpass.getpass('代理用户名（不回显）: ')
    password = getpass.getpass('代理密码（不回显）: ')
    proxy = validate({'type': 'http' if protocol == 'https' else protocol,
                      'server': server, 'port': port, 'username': username, 'password': password})
    if protocol == 'https':
        proxy['tls'] = True
    # The connection endpoint and egress address are not necessarily the same.
    expected = input('服务商确认的出口 IP（未知请留空，后续实测确认）: ').strip()
    if expected:
        ipaddress.ip_address(expected)
    os.umask(0o077)
    args.out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump({'static_proxy': proxy, 'expected_exit_ip': expected or None}, f, indent=2)
        f.write('\n')
    print('已保存本地凭据文件（0600）；未输出用户名或密码。')


if __name__ == '__main__':
    main()
