#!/usr/bin/env python3
#
# Live test of the expiry of keys, on a real nats-server and a real OpenSIPS:
# the parts that the unit tests can only fake.  Not part of the unit tests; it
# takes a few minutes and starts its servers itself, on 127.0.0.1.
#
#   live_key_expiry.py [--servers 1|3] [--history 1,5] [--old PATH]
#                      [--loops N] [--keep] [case ...]
#
# Without a case all of them run.  The programs come from the environment:
#   OPENSIPS     the binary (default: opensips), built with TLS or not
#   OPENSIPS_OPTS  more options for it, such as "-a Q_MALLOC_DBG"
#   MPATH        its module directories, separated by ":"
#   NATS_SERVER  nats-server, 2.14.8 / 2.15.1 or later (default: nats-server)
#   NATS         the nats command (default: nats)
# --old names a nats-server 2.10, for the case "old".
# An OpenSIPS built with ASAN is checked for its reports in every case.

import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

OPENSIPS = os.environ.get('OPENSIPS', 'opensips')
MPATH = os.environ.get('MPATH', '/usr/lib/opensips/modules').split(':')
OPENSIPS_OPTS = os.environ.get('OPENSIPS_OPTS', '').split()
NATS_SERVER = os.environ.get('NATS_SERVER', 'nats-server')
NATS = os.environ.get('NATS', 'nats')

SIP, BIN, MI, CLIENT, ROUTE = 25060, 25555, 28888, 24222, 26222
BUCKET, NOEXP = 'live', 'noexp'

CFG = '''
log_level = 3
xlog_level = 3
stderror_enabled = yes
syslog_enabled = no
udp_workers = 8
auto_aliases = no
socket = udp:127.0.0.1:%(sip)d
socket = bin:127.0.0.1:%(bin)d
%(mpath)s
loadmodule "proto_udp.so"
loadmodule "proto_bin.so"
loadmodule "mi_datagram.so"
modparam("mi_datagram", "socket_name", "udp:127.0.0.1:%(mi)d")
loadmodule "sl.so"
loadmodule "signaling.so"
loadmodule "nats.so"
loadmodule "cachedb_nats.so"
modparam("cachedb_nats", "cachedb_url", "nats:live://%(hosts)s/%(bucket)s")
modparam("cachedb_nats", "cachedb_url", "nats:noexp://%(hosts)s/%(noexp)s")
modparam("cachedb_nats", "kv_bucket", "%(bucket)s")
modparam("cachedb_nats", "kv_history", %(history)d)
modparam("cachedb_nats", "kv_replicas", %(replicas)d)
modparam("cachedb_nats", "kv_watch", ">")
modparam("cachedb_nats", "cas_retries", %(retries)d)
modparam("cachedb_nats", "reap_interval", 2)
modparam("cachedb_nats", "reap_grace", 1)
loadmodule "clusterer.so"
modparam("clusterer", "db_mode", 0)
modparam("clusterer", "my_node_id", 1)
modparam("clusterer", "my_node_info", "cluster_id=1, url=bin:127.0.0.1:%(bin)d")
loadmodule "usrloc.so"
modparam("usrloc", "working_mode_preset", "full-sharing-cachedb-cluster")
modparam("usrloc", "location_cluster", 1)
modparam("usrloc", "cachedb_url", "nats:live://%(hosts)s/%(bucket)s")
loadmodule "registrar.so"
modparam("registrar", "min_expires", 1)

route {
	if ($rm == "REGISTER") {
		save("location");
		exit;
	}
	$var(op) = $hdr(X-Op);
	$var(db) = $hdr(X-Db);
	$var(key) = $hdr(X-Key);
	$var(val) = $hdr(X-Val);
	$var(num) = $(hdr(X-Num){s.int});
	$var(rc) = 0;
	$var(out) = "-";
	switch ($var(op)) {
	case "store":
		cache_store("$var(db)", "$var(key)", "$var(val)", $var(num));
		$var(rc) = $retcode;
		break;
	case "fetch":
		cache_fetch("$var(db)", "$var(key)", $var(out));
		$var(rc) = $retcode;
		break;
	case "add":
		cache_add("$var(db)", "$var(key)", 1, $var(num), $var(out));
		$var(rc) = $retcode;
		break;
	case "count":
		cache_counter_fetch("$var(db)", "$var(key)", $var(out));
		$var(rc) = $retcode;
		break;
	case "update":
		nats_kv_update("", "$var(key)", "$var(val)", $var(num));
		$var(rc) = $retcode;
		break;
	case "lookup":
		lookup("location", , "sip:$var(key)@live.test");
		$var(rc) = $retcode;
		$var(out) = $ru;
		break;
	}
	sl_send_reply(200, "rc=$var(rc) out=$var(out)");
	exit;
}

event_route[E_NATS_KV_CHANGE] {
	xlog("KVCHANGE $param(operation) $param(key)\\n");
}
'''


class Lab:
    """The servers and the OpenSIPS of one case."""

    def __init__(self, servers, history, binary=None):
        self.n, self.history = servers, history
        self.binary = binary or NATS_SERVER
        self.dir = tempfile.mkdtemp(prefix='nats_live_')
        self.nats = [None] * servers
        self.ops = None
        self.hosts = ','.join('127.0.0.1:%d' % (CLIENT + i) for i in range(servers))
        self.url = ','.join('nats://' + h for h in self.hosts.split(','))
        self.seq = 0
        try:
            for i in range(servers):
                self.start_nats(i)
            self.until(lambda: self.cli('account', 'info')[0] == 0, 30, 'JetStream')
        except BaseException:
            self.stop()
            raise

    def start_nats(self, i):
        cmd = [self.binary, '-js', '-sd', '%s/js%d' % (self.dir, i),
               '-a', '127.0.0.1', '-p', str(CLIENT + i), '-n', 'n%d' % i]
        if self.n > 1:
            cmd += ['--cluster_name', 'live', '--cluster',
                    'nats://127.0.0.1:%d' % (ROUTE + i), '--routes',
                    ','.join('nats://127.0.0.1:%d' % (ROUTE + j)
                             for j in range(self.n) if j != i)]
        with open('%s/nats%d.log' % (self.dir, i), 'ab') as log:
            self.nats[i] = subprocess.Popen(cmd, stdout=log, stderr=log)

    def cli(self, *args):
        p = subprocess.run([NATS, '-s', self.url] + list(args), timeout=30,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           stdin=subprocess.DEVNULL, text=True)
        return p.returncode, p.stdout

    def noexp_bucket(self):
        # a cluster that has just started can refuse it: 'no suitable peers'
        self.until(lambda: self.cli('kv', 'add', NOEXP, '--history', str(self.history),
                                    '--replicas', str(self.n))[0] == 0, 20, 'bucket ' + NOEXP)

    @staticmethod
    def until(cond, secs, what):
        end = time.time() + secs
        while time.time() < end:
            if cond():
                return
            time.sleep(0.3)
        raise RuntimeError('%s: not within %d s' % (what, secs))

    def start_opensips(self):
        cfg = self.dir + '/opensips.cfg'
        with open(cfg, 'w') as f:
            f.write(CFG % dict(
                sip=SIP, bin=BIN, mi=MI, hosts=self.hosts, bucket=BUCKET,
                noexp=NOEXP, history=self.history, replicas=self.n,
                # 30 at once on one key need more than the default 10 when each
                # write goes to a second server first
                retries=10 if self.n == 1 else 50,
                mpath='\n'.join('mpath = "%s/"' % p.rstrip('/') for p in MPATH)))
        self.log_path = self.dir + '/opensips.log'
        # the first start on a cluster creates the buckets; a process that binds
        # one before it has a leader fails, and OpenSIPS ends
        for attempt in range(1, 6 if self.n > 1 else 2):
            try:
                self.run_opensips(cfg)
                if attempt > 1:
                    print('# OpenSIPS started at attempt %d' % attempt)
                return
            except RuntimeError as e:
                err = e
        raise err

    def run_opensips(self, cfg):
        with open(self.log_path, 'ab') as log:
            self.ops = subprocess.Popen([OPENSIPS, '-F', '-m', '128', '-M', '16',
                                         '-f', cfg] + OPENSIPS_OPTS, stdout=log, stderr=log)

        def up():
            if self.ops.poll() is not None:
                raise RuntimeError('OpenSIPS ended:\n' + self.log()[-3000:])
            try:
                return self.do('none') == (0, '-')
            except OSError:
                return False
        self.until(up, 60, 'OpenSIPS')
        time.sleep(1.5)     # the others may still be starting
        up()

    def log(self):
        with open(self.log_path, errors='replace') as f:
            return f.read()

    def request(self, method, ruri, headers):
        self.seq += 1
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(8)
        s.connect(('127.0.0.1', SIP))
        port = s.getsockname()[1]
        s.send('\r\n'.join(
            ['%s %s SIP/2.0' % (method, ruri),
             'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK%d.%d;rport'
             % (port, os.getpid(), self.seq),
             'Max-Forwards: 10', 'From: <sip:t@live.test>;tag=t%d' % self.seq,
             'Call-ID: %d-%d@live.test' % (os.getpid(), self.seq),
             'CSeq: %d %s' % (self.seq, method)]
            + headers + ['Content-Length: 0', '', '']).encode())
        return s

    def ask(self, op, key='', val='x', num=0, db='nats:live'):
        return self.request('OPTIONS', 'sip:live.test', [
            'To: <sip:t@live.test>', 'X-Op: ' + op, 'X-Db: ' + db,
            'X-Key: ' + key, 'X-Val: ' + val, 'X-Num: %d' % num])

    @staticmethod
    def answer(s):
        with s:
            m = re.match(r'SIP/2.0 200 rc=(-?\d+) out=(\S*)',
                         s.recv(65535).decode(errors='replace'))
        return (int(m.group(1)), m.group(2)) if m else (None, None)

    def do(self, *args, **kw):
        return self.answer(self.ask(*args, **kw))

    def many(self, n, *args, **kw):
        socks = [self.ask(*args, **kw) for _ in range(n)]
        return [self.answer(s) for s in socks]

    def register(self, user, contacts, expires):
        with self.send_register(user, contacts, expires) as s:
            return int(s.recv(65535).split()[1])

    def send_register(self, user, contacts, expires):
        hdr = ['To: <sip:%s@live.test>' % user]
        hdr += ['Contact: %s' % c for c in contacts]
        return self.request('REGISTER', 'sip:live.test',
                            hdr + ['Expires: %d' % expires])

    def mi(self, method, **params):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(40)
            s.connect(('127.0.0.1', MI))
            s.send(json.dumps(dict(jsonrpc='2.0', id=1, method=method,
                                   params=params)).encode())
            r = json.loads(s.recv(65535))
        if 'error' in r:
            raise RuntimeError('%s: %s' % (method, r['error']))
        return r['result']

    def rows(self, state='all'):
        r = self.mi('cachedb_nats:nats_reg_list', filter='state=' + state)
        return {a['aor']: a['contacts'] for a in r['aors']}

    def used(self):
        r = self.mi('get_statistics', statistics=['shmem:', 'pkmem:'])
        return {k: int(v) for k, v in r.items() if k.endswith('used_size')
                and 'real_' not in k and 'max_' not in k}

    def leader(self, bucket=BUCKET):
        out = self.cli('stream', 'info', 'KV_' + bucket, '--json')[1]
        return int(json.loads(out)['cluster']['leader'][1:])

    def stop_opensips(self):
        if self.ops and self.ops.poll() is None:
            self.ops.send_signal(signal.SIGTERM)
            try:
                self.ops.wait(40)
            except subprocess.TimeoutExpired:
                self.ops.kill()
                self.ops.wait()

    def stop(self):
        self.stop_opensips()
        for p in self.nats:
            if p and p.poll() is None:
                p.terminate()
                p.wait()


results = []


def check(good, what):
    results.append((good, what))
    print('%s - %s' % ('ok' if good else 'NOT OK', what), flush=True)


# ── the cases ───────────────────────────────────────────────────────

def c_expiry(lab, args):
    """a to e and g: stores, counters, creation, the event"""
    lab.start_opensips()
    d = lab.do
    d('store', 'a', num=2)
    d('store', 'b', val='first')
    d('store', 'b', val='second', num=2)
    d('store', 'c', num=2)
    d('store', 'c', val='stays')
    rc = [r for r, _ in lab.many(30, 'add', 'd', num=2)]
    n = d('count', 'd')
    check(rc == [1] * 30 and n == (1, '30'),
          'd: 30 cache_add() at once: 30 (%s, %s)' % (sorted(set(rc)), n))
    time.sleep(3.5)
    check(d('fetch', 'a')[0] == -2, 'a: a store of 2 s is gone after 3.5 s')
    r = d('fetch', 'b')
    check(r[0] == -2, 'b: over a permanent one: gone, the first does not return %s' % (r,))
    r = d('fetch', 'c')
    check(r == (1, 'stays'), 'c: a permanent store over one of 2 s: still there %s' % (r,))
    check(d('count', 'd')[0] == -2, 'd: ... then the counter is gone')
    r = d('add', 'd', num=2)
    check(r == (1, '1'), 'd: ... and starts at 1 %s' % (r,))
    rc = sorted(r for r, _ in lab.many(30, 'update', 'e'))
    check(rc == [-2] * 29 + [1],
          'e: 30 nats_kv_update() at revision 0 at once: one 1, 29 times -2 %s' % rc)
    check(d('update', 'e', num=-1)[0] == -1, 'e: a negative revision is refused')
    n = lab.log().count('KVCHANGE purge a\n')
    check(n == 1, 'g: one E_NATS_KV_CHANGE (purge) when a key expires (%d)' % n)


def c_noexp(lab, args):
    """f: a bucket that takes no expiry, and the way out from the log"""
    lab.noexp_bucket()
    lab.start_opensips()
    db = dict(db='nats:noexp')
    check(lab.do('store', 'f', val='old', **db)[0] == 1, 'f: a store without an expiry')
    check(lab.do('store', 'f', val='new', num=2, **db)[0] == -1, 'f: one with an expiry: -1')
    check(lab.do('fetch', 'f', **db) == (1, 'old'), 'f: ... the value there is unchanged')
    m = re.search(r'nats (kv edit \S+ --marker-ttl \S+)', lab.log())
    check(bool(m), 'f: ... the log has the command')
    if not m:
        return
    want = 'kv edit %s --marker-ttl %s' % (NOEXP, '30s' if lab.history == 1 else '1s')
    check(m.group(1) == want, 'f: ... the right one: ' + m.group(1))
    rc, out = lab.cli(*m.group(1).split())
    check(rc == 0, 'f: ... it runs without a question' + ('' if rc == 0 else ': ' + out))
    check(lab.do('store', 'f', val='new', num=2, **db)[0] == 1, 'f: ... then the store works')
    time.sleep(3.5)
    check(lab.do('fetch', 'f', **db)[0] == -2, 'f: ... and the key expires')


def c_kill(lab, args):
    """a node of three is killed between a store and the end of the key"""
    if lab.n < 3:
        return
    lab.start_opensips()
    lab.do('store', 'k', val='first')
    lab.do('store', 'k', val='second', num=6)
    lab.do('add', 'kn', num=6)
    lab.do('store', 'kp', val='stays')
    dead = lab.leader()
    lab.nats[dead].kill()
    lab.nats[dead].wait()
    lab.until(lambda: lab.do('store', 'after', num=2)[0] == 1, 30, 'a new leader')
    check(True, 'kill: a store with an expiry works again on two nodes')
    time.sleep(7)
    check(lab.do('fetch', 'k')[0] == -2 and lab.do('count', 'kn')[0] == -2,
          'kill: the keys ended while the node was away')
    lab.start_nats(dead)
    lab.until(lambda: all(r.get('current') for r in json.loads(lab.cli(
        'stream', 'info', 'KV_' + BUCKET, '--json')[1])['cluster']['replicas']),
        60, 'the node back')
    time.sleep(3)
    got = {lab.do('fetch', 'k')[0] for _ in range(40)}
    check(got == {-2}, 'kill: with the node back no replica has the key %s' % got)
    got = {lab.do('fetch', 'kp') for _ in range(40)}
    check(got == {(1, 'stays')}, 'kill: ... and all have the permanent one %s' % got)


def c_usrloc(lab, args):
    """registrations in the bucket, full-sharing-cachedb"""
    lab.start_opensips()

    def reg(user):
        if lab.register(user, two, 60) != 200 or not lab.rows().get(user + '@live.test'):
            raise RuntimeError('%s is not registered: %s' % (user, lab.rows()))
    two = ['<sip:u@127.0.0.1:5071>', '<sip:u@127.0.0.1:5072>']
    check(lab.register('two', two, 60) == 200 and lab.rows().get('two@live.test') == 2,
          'usrloc: two contacts in the first REGISTER: both stored %s' % lab.rows())
    three = two + ['<sip:u@127.0.0.1:5073>']
    lab.register('three', three, 60)
    check(lab.rows().get('three@live.test') == 3,
          'usrloc: three contacts in the first REGISTER %s' % lab.rows())
    lab.register('more', two[:1], 60)
    lab.register('more', two[1:], 60)
    check(lab.rows().get('more@live.test') == 2,
          'usrloc: a second REGISTER adds a contact %s' % lab.rows())
    lab.register('more', three[2:] + ['<sip:u@127.0.0.1:5074>'], 60)
    check(lab.rows().get('more@live.test') == 4,
          'usrloc: ... and one adds two more %s' % lab.rows())
    socks = [lab.send_register('eight', ['<sip:u@127.0.0.1:%d>' % (5080 + i)], 60)
             for i in range(8)]
    for s in socks:
        s.recv(65535)
        s.close()
    check(lab.rows().get('eight@live.test') == 8,
          'usrloc: eight REGISTERs of one AoR at once %s' % lab.rows())
    for user in ('three', 'more', 'eight'):
        lab.register(user, ['*'], 0)
    lab.register('two', two[:1], 0)
    check(lab.rows().get('two@live.test') == 1, 'usrloc: one of them removed %s' % lab.rows())
    reg('star')
    lab.register('star', ['*'], 0)
    check('star@live.test' not in lab.rows(), 'usrloc: Contact: * removes the row %s' % lab.rows())
    reg('mirm')
    lab.mi('ul_rm', table_name='location', aor='mirm@live.test')
    check('mirm@live.test' not in lab.rows(), 'usrloc: MI removes the row %s' % lab.rows())
    lab.do('store', 'two=40live.test', val='plain')
    lab.mi('ul_rm', table_name='location', aor='two@live.test')
    check(lab.do('fetch', 'two=40live.test') == (1, 'plain'),
          'usrloc: ... and not the plain key of the same name')
    check(lab.do('lookup', 'two')[0] < 0, 'usrloc: ... nor does a lookup find the AoR')
    reg('again')
    lab.stop_opensips()
    lab.start_opensips()
    r = lab.do('lookup', 'again')
    check(r[0] > 0 and '127.0.0.1:507' in r[1] and lab.rows() == {'again@live.test': 2},
          'usrloc: after a restart of OpenSIPS both contacts are there %s %s'
          % (r, lab.rows()))
    lab.mi('ul_rm', table_name='location', aor='again@live.test')
    check(lab.do('lookup', 'again')[0] < 0 and not lab.rows(),
          'usrloc: ... and MI removes that AoR too %s' % lab.rows())
    lab.register('short', two, 2)
    check('short@live.test' in lab.rows(), 'usrloc: a registration of 2 s')
    lab.until(lambda: 'short@live.test' not in lab.rows(), 20, 'the reaper')
    check(True, 'usrloc: an expired registration leaves the bucket')


def c_old(lab, args):
    """nats-server 2.10: no expiry per key at all"""
    lab.start_opensips()
    check(lab.do('store', 'o', val='x')[0] == 1 and lab.do('fetch', 'o') == (1, 'x'),
          'old: the bucket is created, plain use works')
    check(lab.do('store', 'p', num=2)[0] == -1 and lab.do('fetch', 'p')[0] == -2,
          'old: a store with an expiry is refused, nothing is stored')
    check(lab.do('add', 'q', num=2)[0] == -1 and lab.do('count', 'q')[0] == -2,
          'old: a counter with an expiry too')
    check(lab.do('add', 'q') == (1, '1') and lab.do('add', 'q') == (1, '2'),
          'old: counting without one works')
    check(lab.do('update', 'r')[0] == 1 and lab.do('update', 'r')[0] == -2,
          'old: nats_kv_update() at revision 0')


def c_memory(lab, args):
    """no memory lost over many calls, failures included"""
    lab.noexp_bucket()
    lab.start_opensips()

    def loop(n):
        for i in range(n):
            k = 'm%d' % (i % 20)
            lab.do('store', k, num=5)
            lab.do('fetch', k)
            lab.do('add', 'n' + k, num=5)
            lab.do('add', 'n' + k)
            lab.do('update', k)
            lab.do('update', k, num=1)
            lab.do('store', k, num=5, db='nats:noexp')
            lab.register('m%d' % (i % 5), ['<sip:u@127.0.0.1:5071>',
                                           '<sip:u@127.0.0.1:5072>'], 60)
            lab.mi('ul_rm', table_name='location', aor='m%d@live.test' % (i % 5))
    loop(args.loops)      # caches and buffers reach their size
    time.sleep(8)
    was = [lab.used()]
    for _ in range(3):
        loop(args.loops)
        time.sleep(8)
        was.append(lab.used())
    grown = {k: [u[k] - was[0][k] for u in was[1:]] for k in was[0]
             if was[-1][k] != was[0][k]}
    # a process may take a buffer once, late; a leak grows in every phase
    check(all(min(b[k] - a[k] for a, b in zip(was, was[1:])) < args.loops
              for k in grown),
          'memory: bytes more after each %d rounds of 9 calls: %s'
          % (args.loops, grown))


CASES = dict(expiry=c_expiry, noexp=c_noexp, kill=c_kill, usrloc=c_usrloc,
             old=c_old, memory=c_memory)


def run(name, servers, history, args):
    binary = None
    if name == 'old':
        if not args.old:
            print('# old: skipped, no --old')
            return
        binary = args.old
    if name == 'kill' and servers < 3:
        print('# kill: skipped, needs --servers 3')
        return
    print('# %s: %d server(s), history %d' % (name, servers, history), flush=True)
    bad = len([r for r in results if not r[0]])
    lab = None
    try:
        lab = Lab(servers, history, binary)
        CASES[name](lab, args)
        if lab.ops.poll() is not None:
            check(False, name + ': OpenSIPS ended')
    except Exception as e:      # the next case still runs
        check(False, '%s: %s: %s' % (name, type(e).__name__, e))
    finally:
        if lab:
            lab.stop()
    if lab and lab.ops:
        log = lab.log()
        check('AddressSanitizer' not in log and 'LeakSanitizer' not in log
              and 'CRITICAL' not in log, name + ': the log has no memory error or crash')
    if lab and not args.keep and len([r for r in results if not r[0]]) == bad:
        shutil.rmtree(lab.dir)
    elif lab:
        print('# logs: ' + lab.dir)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--servers', type=int, choices=(1, 3), default=1)
    p.add_argument('--history', default='1,5')
    p.add_argument('--old')
    p.add_argument('--loops', type=int, default=500)
    p.add_argument('--keep', action='store_true')
    p.add_argument('case', nargs='*', choices=[[]] + list(CASES))
    args = p.parse_args()
    for h in args.history.split(','):
        for name in args.case or CASES:
            run(name, args.servers, int(h), args)
    bad = [w for good, w in results if not good]
    print('%d checks, %d failed' % (len(results), len(bad)))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
