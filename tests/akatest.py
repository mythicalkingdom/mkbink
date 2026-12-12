#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A caller with several addresses (AKAs), the answering mailer has a link for one of them: the others are left out and need no
password of their own, whether accept-unknown is on or off  (a caller none of whose addresses has a link is still taken with accept-unknown: controltest and hooktest).
usage: akatest.py"""
import os, shutil, socket, subprocess, sys, tempfile, time

here = os.path.dirname(os.path.abspath(__file__))
exe = os.path.realpath(os.path.join(here, '..', 'build', 'mkbink'))
work = tempfile.mkdtemp(prefix='mkak')
fails = 0
procs = []


def check(name, ok):
    global fails
    print(('ok   ' if ok else 'FAIL ') + 'aka: ' + name)
    if not ok:
        fails += 1


def wait(cond, secs=15):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.1)
    return cond()


def node(name, addrs, port, extra, links):
    d = os.path.join(work, name)
    for sub in ('in', 'out', 'unsec'):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
    conf = os.path.join(d, 'links.conf')
    open(conf, 'w').write('version 1\n' + ''.join('address %s\n' % a for a in addrs) +
                          'sysname Node %s\nsysop Op %s\ninbound %s/in\ninbound-unsecure %s/unsec\nbso %s/out\nzone 1\nport %d\nbind 127.0.0.1\n'
                          'retry-min 1\nretry-max 4\nscan-interval 1\n%s\n%s' % (name, name, d, d, d, port, extra, links))
    return d, conf


def start(d, conf, sock):
    log = open(os.path.join(d, 'log'), 'ab')
    p = subprocess.Popen([exe, 'run', '-f', conf, '-S', sock], stdout=log, stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def logtext(d):
    return open(os.path.join(d, 'log'), errors='replace').read()


def poll(sock, addr):
    s = socket.socket(socket.AF_UNIX)
    s.connect(sock)
    s.settimeout(2)
    s.sendall(('POLL %s\n' % addr).encode())
    end = time.time() + 3
    buf = b''
    while time.time() < end and b'ACK' not in buf and b'ERR' not in buf:
        try:
            buf += s.recv(65536)
        except socket.timeout:
            pass
    s.close()
    return buf


def scenario(tag, port, b_extra, a_addrs, b_links, expect_ok, note):
    bd, bconf = node('b' + tag, ['1:110/100'], port, b_extra, b_links)
    ad, aconf = node('a' + tag, a_addrs, port + 1,
                     '', 'link 1:110/100\n  host 127.0.0.1\n  port %d\n  password secret\n' % port)
    sdir = tempfile.mkdtemp(prefix='s', dir='/tmp')
    asock, bsock = sdir + '/a.sock', sdir + '/b.sock'
    start(bd, bconf, bsock)
    start(ad, aconf, asock)
    wait(lambda: os.path.exists(asock) and os.path.exists(bsock))
    time.sleep(0.5)
    poll(asock, '1:110/100')
    ok = wait(lambda: 'Session failed' in logtext(ad) or 'authentication' in logtext(bd).lower() and 'Session' in logtext(ad), 10)
    time.sleep(1)
    bl, al = logtext(bd), logtext(ad)
    shutil.rmtree(sdir, ignore_errors=True)
    if expect_ok:
        check(note, 'Inconsistent password' not in bl + al and 'Session failed' not in al and 'CRAM-MD5 authentication' in bl)
    else:
        check(note, 'Session failed' in al or 'Rejected' in bl)
    return bl, al


try:
    aka = ['1:110/290', '77:100/290', '87:1001/11']
    link = 'link 1:110/290\n  password secret\n  answer-only yes\n'
    bl, al = scenario('1', 24811, 'accept-unknown yes', aka, link, True,
                      'three addresses, one with a link, accept-unknown yes: the session is authenticated, no "Inconsistent password settings"')
    check('... the other two addresses are left out (logged as ignored)', 'Ignoring unknown address 77:100/290' in bl and 'Ignoring unknown address 87:1001/11' in bl)
    scenario('2', 24813, '', aka, link, True, 'the same with accept-unknown off')
    # the AKA with the link comes last: the order does not matter
    scenario('4', 24817, 'accept-unknown yes', ['77:100/290', '87:1001/11', '1:110/290'], link, True, 'the address with the link is the last one presented')
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(5)
        except Exception:
            p.kill()
    shutil.rmtree(work, ignore_errors=True)
print('failures: %d' % fails)
sys.exit(1 if fails else 0)
