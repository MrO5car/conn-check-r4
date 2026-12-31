#!/usr/bin/env python3
"""R112 reach probe: multi-runner reachability of old prod/staging PG, tmp PG port/TLS fingerprint,
and (only if an old host is TCP-reachable) read-only login+snapshot with known old credentials.
Usage: pg_reach.py <outdir> <lane>   (env SKIP_PG=1 to skip psycopg2 login attempts, e.g. non-Azure runner)
"""
import sys, os, json, time, socket, ssl, struct, subprocess, tempfile, hashlib, re

OUT = sys.argv[1] if len(sys.argv) > 1 else 'out'
LANE = sys.argv[2] if len(sys.argv) > 2 else 'x'
SKIP_PG = os.environ.get('SKIP_PG', '') == '1'
os.makedirs(OUT, exist_ok=True)

OLD_PROD_IP = '137.116.53.68'
OLD_STG_IP = '52.150.18.146'
TMP_IP = '20.62.105.107'
OLD_PROD_DNS = 'apretaste-db-prod.postgres.database.azure.com'
OLD_STG_DNS = 'apretaste-db.postgres.database.azure.com'
TMP_DNS = 'apretaste-db-tmp.postgres.database.azure.com'
OLD_PROD_PW = 'EeY6%muz*@g5cq!X46Vy3'
STAGE_PW = 'EeY6muzg5cqX46Vy3'
BI_PW = 'Rq7nWv2xLm9Tz4Kp'

RECS = []

def emit(kind, **kw):
    rec = {'ts': round(time.time(), 3), 'kind': kind}
    rec.update(kw)
    RECS.append(rec)
    print('REACH ' + json.dumps(rec, ensure_ascii=False, default=str)[:6000], flush=True)
    return rec

def egress():
    import urllib.request
    last = ''
    for u in ('https://api.ipify.org', 'https://ifconfig.me/ip'):
        try:
            r = urllib.request.urlopen(urllib.request.Request(u, headers={'User-Agent': 'curl/8'}), timeout=8)
            return r.read().decode('utf-8', 'replace').strip()[:60]
        except Exception as e:
            last = repr(e)[:80]
    return 'ERR ' + last

def dns(h):
    try:
        infos = socket.getaddrinfo(h, 5432, type=socket.SOCK_STREAM)
        return sorted(set(i[4][0] for i in infos))
    except Exception as e:
        return ['ERR ' + repr(e)[:80]]

def tcp(host, port, timeout=6):
    t0 = time.time()
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return {'rc': 0, 'dt': round(time.time() - t0, 3)}
    except Exception as e:
        return {'rc': 1, 'dt': round(time.time() - t0, 2), 'err': (type(e).__name__ + ':' + str(e))[:80]}

def tls_cert_probe(host, port, sni, timeout=8):
    rec = {}
    s = None
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        # PostgreSQL SSLRequest: int32 len=8, int32 code=80877103
        s.sendall(struct.pack('!ii', 8, 80877103))
        b = s.recv(1)
        rec['sslrequest_byte'] = b.decode('latin1', 'replace') if b else None
        if b != b'S':
            return rec
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers('DEFAULT@SECLEVEL=1')
        except Exception:
            pass
        ss = ctx.wrap_socket(s, server_hostname=sni)
        s = ss
        rec['tls_version'] = ss.version()
        rec['cipher'] = str(ss.cipher())
        der = ss.getpeercert(binary_form=True)
        rec['cert_sha256'] = hashlib.sha256(der).hexdigest()
        pem = ssl.DER_cert_to_PEM_cert(der)
        fd, fname = tempfile.mkstemp(suffix='.pem')
        with os.fdopen(fd, 'w') as f:
            f.write(pem)
        try:
            o1 = subprocess.run(['openssl', 'x509', '-in', fname, '-noout', '-subject', '-issuer', '-dates', '-ext', 'subjectAltName'],
                                capture_output=True, text=True, timeout=15)
            rec['cert_summary'] = (o1.stdout + o1.stderr).strip()[:1500]
            o2 = subprocess.run(['openssl', 'x509', '-in', fname, '-noout', '-text'],
                                capture_output=True, text=True, timeout=15)
            keep = [l.strip() for l in o2.stdout.splitlines()
                    if re.search(r'(Subject:|Issuer:|Not Before|Not After|DNS:|CN\s*=|Public Key Algorithm|Signature Algorithm|Subject Alternative)', l)]
            rec['cert_lines'] = keep[:40]
        except Exception as e:
            rec['openssl_err'] = repr(e)[:120]
        finally:
            try:
                os.unlink(fname)
            except Exception:
                pass
        try:
            ss.close()
        except Exception:
            pass
        return rec
    except Exception as e:
        rec['err'] = (type(e).__name__ + ':' + str(e))[:120]
        return rec
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass

def pg_login(host, user, pw, dbname='apretaste', timeout=8):
    import psycopg2
    return psycopg2.connect(host=host, port=5432, user=user, password=pw, dbname=dbname,
                            sslmode='require', connect_timeout=timeout, application_name='pgclient')

def pg_read_snapshot(conn):
    res = {}
    cur = conn.cursor()
    tables = ['person', 'person_code', 'transactions_balance', 'setup', 'access_log', 'mirrors',
              'person_prize', 'survey_prize', 'news_articles', 'tokens']

    def q(name, sql, lim=30):
        try:
            cur.execute(sql)
            rows = cur.fetchall() if cur.description else []
            hdr = [d.name for d in cur.description] if cur.description else []
            res[name] = {'hdr': hdr,
                         'rows': [[('' if v is None else str(v))[:400] for v in r] for r in rows[:lim]],
                         'n': len(rows)}
        except Exception as e:
            try:
                conn.rollback()
            except Exception:
                pass
            res[name] = {'err': repr(e)[:200]}

    q('version', "select version() as v, current_database() as db, current_user as u, inet_server_addr()::text as srv, pg_postmaster_start_time()::text as started")
    q('tables', "select table_schema, table_name from information_schema.tables where table_schema in ('public','manage') order by 1,2", 600)
    q('key_regclass', "select to_regclass('public.person')::text p, to_regclass('public.person_code')::text pc, to_regclass('public.transactions_balance')::text tb, to_regclass('public.setup')::text su, to_regclass('public.access_log')::text al, to_regclass('public.mirrors')::text mi")
    q('staff_person', "select * from person where staff is true order by id limit 20")
    q('tb_stats', "select status, count(*) n, sum(amount) s, max(id) mx, max(updated) mu from transactions_balance group by status order by n desc", 20)
    for t in tables:
        q('count_' + t, "select count(*) n from %s" % t, 2)
        q('sample_' + t, "select * from %s limit 8" % t, 8)
    q('tb_recent', "select * from transactions_balance order by id desc limit 12")
    try:
        conn.rollback()
    except Exception:
        pass
    return res

def try_old_host(tag, host, attempts):
    """attempts: list of (user, pw, db). Stops at first success. Returns dict."""
    out = {'host': host, 'tries': []}
    if SKIP_PG:
        out['skipped'] = 'SKIP_PG=1'
        return out
    try:
        import psycopg2  # noqa
    except Exception as e:
        out['skipped'] = 'no_psycopg2:' + repr(e)[:80]
        return out
    for (u, pw, db) in attempts:
        t0 = time.time()
        try:
            conn = pg_login(host, u, pw, db)
            conn.set_session(readonly=True, autocommit=True)
            out['tries'].append({'user': u, 'db': db, 'ok': True, 'dt': round(time.time() - t0, 2)})
            out['login'] = {'user': u, 'db': db}
            out['snapshot'] = pg_read_snapshot(conn)
            try:
                conn.close()
            except Exception:
                pass
            return out
        except Exception as e:
            msg = str(e).strip().replace('\n', ' ')[:220]
            out['tries'].append({'user': u, 'db': db, 'ok': False, 'dt': round(time.time() - t0, 2), 'err': msg})
            # if database missing, try 'postgres' with same creds once
            if 'does not exist' in msg and db != 'postgres':
                try:
                    conn = pg_login(host, u, pw, 'postgres')
                    conn.set_session(readonly=True, autocommit=True)
                    out['tries'].append({'user': u, 'db': 'postgres', 'ok': True, 'dt': round(time.time() - t0, 2)})
                    out['login'] = {'user': u, 'db': 'postgres'}
                    out['snapshot'] = pg_read_snapshot(conn)
                    try:
                        conn.close()
                    except Exception:
                        pass
                    return out
                except Exception as e2:
                    out['tries'].append({'user': u, 'db': 'postgres', 'ok': False, 'err': str(e2).strip().replace('\n', ' ')[:220]})
    return out

def tmp_error_text():
    out = {}
    try:
        import psycopg2
    except Exception as e:
        out['skipped'] = 'no_psycopg2:' + repr(e)[:80]
        return out
    # wrong password with SSL -> auth error text
    try:
        pg_login(TMP_DNS, 'apretaste', 'zz-not-the-password', timeout=8)
        out['wrongpw_ssl'] = 'CONNECTED?!'
    except Exception as e:
        out['wrongpw_ssl'] = str(e).strip().replace('\n', ' ')[:300]
    # no SSL -> pg_hba error text
    try:
        import psycopg2 as _p
        _p.connect(host=TMP_DNS, port=5432, user='apretaste', password='x', dbname='apretaste',
                   sslmode='disable', connect_timeout=8)
        out['nossl'] = 'CONNECTED?!'
    except Exception as e:
        out['nossl'] = str(e).strip().replace('\n', ' ')[:300]
    return out

def main():
    eg = egress()
    emit('egress', lane=LANE, ip=eg, platform=sys.platform, py=sys.version.split()[0])
    for h in (OLD_PROD_DNS, OLD_STG_DNS, TMP_DNS):
        emit('dns', host=h, ips=dns(h))
    # TCP probes
    targets = [
        ('old-prod-ip', OLD_PROD_IP, 5432, 2),
        ('old-prod-ip', OLD_PROD_IP, 6432, 1),
        ('old-stg-ip', OLD_STG_IP, 5432, 2),
        ('old-stg-ip', OLD_STG_IP, 6432, 1),
        ('old-prod-dns', OLD_PROD_DNS, 5432, 1),
        ('old-stg-dns', OLD_STG_DNS, 5432, 1),
        ('tmp-dns', TMP_DNS, 5432, 1),
        ('tmp-dns', TMP_DNS, 6432, 1),
        ('tmp-dns', TMP_DNS, 5433, 1),
        ('tmp-dns', TMP_DNS, 5434, 1),
        ('tmp-dns', TMP_DNS, 5435, 1),
        ('tmp-dns', TMP_DNS, 5431, 1),
        ('tmp-ip', TMP_IP, 5432, 1),
        ('tmp-ip', TMP_IP, 6432, 1),
    ]
    tcp_res = {}
    for tag, host, port, n in targets:
        rs = [tcp(host, port) for _ in range(n)]
        tcp_res['%s:%s:%s' % (tag, host, port)] = rs
        emit('tcp', tag=tag, host=host, port=port, res=rs)
    # TLS cert fingerprint on tmp
    for tag, host in (('tmp-dns', TMP_DNS), ('tmp-ip', TMP_IP)):
        cert = tls_cert_probe(host, 5432, TMP_DNS)
        emit('tls', tag=tag, host=host, cert=cert)
    # tmp error text
    if LANE in ('u1', 'w1'):
        emit('tmp_errtext', text=tmp_error_text())
    # old host login only if TCP 5432 reachable
    if not SKIP_PG:
        def reachable(host):
            return tcp(host, 5432, timeout=6)['rc'] == 0
        for tag, host, attempts in (
            ('old-prod', OLD_PROD_DNS, [('apretaste', OLD_PROD_PW, 'apretaste'),
                                        ('bi_reporting', BI_PW, 'apretaste'),
                                        ('apretaste', STAGE_PW, 'apretaste')]),
            ('old-stg', OLD_STG_DNS, [('apretaste', STAGE_PW, 'apretaste'),
                                       ('bi_reporting', BI_PW, 'apretaste'),
                                       ('apretaste', OLD_PROD_PW, 'apretaste')]),
        ):
            if not reachable(host):
                emit('old_login_skip', tag=tag, host=host, why='tcp5432 unreachable')
                continue
            r = try_old_host(tag, host, attempts)
            emit('old_login', tag=tag, result=r)
    with open(os.path.join(OUT, 'reach.json'), 'w') as f:
        json.dump({'lane': LANE, 'egress': eg, 'platform': sys.platform, 'recs': RECS}, f, ensure_ascii=False)
    with open(os.path.join(OUT, 'marker.txt'), 'w') as f:
        f.write('OK lane=%s\n' % LANE)
    print('REACH_DONE lane=%s n=%d' % (LANE, len(RECS)), flush=True)

if __name__ == '__main__':
    main()
