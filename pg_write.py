#!/usr/bin/env python3
"""Transactional SQL runner against apretaste-db-tmp PostgreSQL (executed inside a GitHub Actions runner).

Usage:
  pg_write.py <payload.json> [outdir]          execute payload statements in ONE transaction
  pg_write.py --check <payload.json> [outdir]  validate payload + syntax only (no DB connection)

Payload JSON (passed to the workflow via secret PGW_PAYLOAD = base64(gzip(json))):
{
  "tag": "s1",
  "host": "apretaste-db-tmp.postgres.database.azure.com",
  "port": 5432,
  "user": "apretaste",
  "db": "postgres",
  "sslmode": "require",
  "read_only": false,
  "commit": true,
  "statements": [
    {"name": "q1", "sql": "select ...", "params": {"a": 1}, "max_rows": 5000},
    {"name": "w1", "sql": "insert ... returning id", "params": {"x": "..."}}
  ]
}
- params (optional): dict -> psycopg2 %(name)s style, list -> %s style. Omit for raw SQL.
- Every statement runs in the SAME transaction; all-or-nothing commit (unless "commit": false -> rollback).
- SELECT / RETURNING results are written to out/result.json + out/result.txt and echoed to stdout with prefix "PW".
- Non-SELECT statements report rowcount + status message.
Password comes from env PGPW (GitHub secret). Optional env overrides: PGHOST, PGPORT, PGUSER, PGDB.
"""
import os
import sys
import json
import time
import hashlib


def _default_dir():
    return os.environ.get('PGOUT', 'out')


def check_payload(payload, outdir):
    os.makedirs(outdir, exist_ok=True)
    stmts = payload.get('statements')
    if not isinstance(stmts, list) or not stmts:
        raise SystemExit('payload.statements missing/empty')
    names = []
    for i, s in enumerate(stmts):
        if not isinstance(s, dict) or not s.get('sql'):
            raise SystemExit('statement #%d missing sql' % i)
        if not s.get('name'):
            s['name'] = 's%d' % (i + 1)
        names.append(s['name'])
        p = s.get('params')
        if p is not None and not isinstance(p, (dict, list)):
            raise SystemExit('statement %s params must be object or array' % s['name'])
    info = {
        'check': True,
        'tag': payload.get('tag'),
        'host': payload.get('host'),
        'db': payload.get('db'),
        'user': payload.get('user'),
        'read_only': bool(payload.get('read_only', False)),
        'commit': payload.get('commit', True),
        'statements': [{'name': s['name'], 'sql_bytes': len(str(s['sql']).encode()), 'has_params': s.get('params') is not None} for s in stmts],
    }
    open(os.path.join(outdir, 'check.json'), 'w').write(json.dumps(info, ensure_ascii=False, indent=1))
    print('PW CHECK ok tag=%s stmts=%d names=%s' % (info['tag'], len(stmts), ','.join(names)), flush=True)
    return 0


def _cell(v):
    if v is None:
        return None
    if isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (bytes, bytearray, memoryview)):
        return 'hex:' + bytes(v).hex()
    return str(v)


def _fmt_cell(v):
    if v is None:
        return ''
    if isinstance(v, float):
        return repr(v)
    return str(v)


def main():
    args = sys.argv[1:]
    do_check = False
    if args and args[0] == '--check':
        do_check = True
        args = args[1:]
    if not args:
        raise SystemExit('usage: pg_write.py [--check] payload.json [outdir]')
    payload_path = args[0]
    outdir = args[1] if len(args) > 1 else _default_dir()
    os.makedirs(outdir, exist_ok=True)
    payload = json.load(open(payload_path))
    if do_check:
        return check_payload(payload, outdir)

    import psycopg2
    pw = os.environ.get('PGPW', '')
    host = os.environ.get('PGHOST') or payload.get('host') or 'apretaste-db-tmp.postgres.database.azure.com'
    port = int(os.environ.get('PGPORT') or payload.get('port') or 5432)
    user = os.environ.get('PGUSER') or payload.get('user') or 'apretaste'
    db0 = os.environ.get('PGDB') or payload.get('db') or 'postgres'
    sslmode = payload.get('sslmode', 'require')
    stmts = payload.get('statements') or []
    read_only = bool(payload.get('read_only', False))
    do_commit = bool(payload.get('commit', True))
    continue_on_error = bool(payload.get('continue_on_error', False))

    result = {
        'ts': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'tag': payload.get('tag'),
        'host': host, 'port': port, 'user': user, 'requested_db': db0,
        'ok': False, 'committed': False, 'db': None, 'statements': [],
    }

    def connect(db):
        return psycopg2.connect(host=host, port=port, user=user, password=pw, dbname=db,
                                sslmode=sslmode, connect_timeout=12, application_name='pg_write')

    conn = None
    db_used = None
    last_err = None
    for db in [db0, 'postgres', 'apretaste']:
        if db_used is not None:
            break
        try:
            conn = connect(db)
            db_used = db
        except Exception as e:  # try next db only when the database name is missing
            last_err = e
            msg = str(e).lower()
            if 'does not exist' in msg or 'no such database' in msg or 'database "%s"' % db.lower() in msg:
                continue
            break
    if conn is None:
        result['error'] = 'connect_failed: %s' % (str(last_err)[:400])
        result['statements'].append({'name': 'connect', 'status': 'error', 'error': str(last_err)[:400]})
        _dump(result, outdir)
        print('PW CONNECT FAILED db=%s err=%s' % (db0, str(last_err)[:300]), flush=True)
        return 1
    result['db'] = db_used
    conn.autocommit = False
    cur = conn.cursor()
    # 2027-01-01: tmp server may host the restored DB under a non-default db name; auto-select the db that has public.transactions_balance
    if payload.get('auto_select_db', True):
        try:
            cur.execute("select to_regclass('public.transactions_balance') is not null")
            has = cur.fetchone()[0]
            if not has:
                cur.execute("select datname from pg_database where not datistemplate order by 1")
                dbs = [r[0] for r in cur.fetchall()]
                for cd in dbs:
                    if cd == db_used:
                        continue
                    try:
                        cc = connect(cd)
                    except Exception:
                        continue
                    try:
                        k = cc.cursor()
                        k.execute("select to_regclass('public.transactions_balance') is not null")
                        ok = bool(k.fetchone()[0])
                    except Exception:
                        ok = False
                    if ok:
                        try:
                            conn.rollback(); conn.close()
                        except Exception:
                            pass
                        conn = cc; conn.autocommit = False; cur = conn.cursor(); db_used = cd; result['db'] = cd
                        print('PW DB_SWITCH to=%s' % cd, flush=True)
                        break
                    try:
                        cc.close()
                    except Exception:
                        pass
            else:
                try:
                    cur.execute('select 1')
                except Exception:
                    pass
        except Exception as e:
            result['db_autosel_err'] = str(e)[:200]
            try:
                conn.rollback()
            except Exception:
                pass
            cur = conn.cursor()
    try:
        conn.rollback()
    except Exception:
        pass
    if read_only:
        conn.set_session(readonly=True, autocommit=False)
    cur = conn.cursor()
    server = {}
    try:
        cur.execute("select version(), current_database(), current_user, coalesce(inet_server_addr()::text,''), pg_postmaster_start_time()::text, now()::text, pg_is_in_recovery()::text")
        r = cur.fetchone()
        server = {'version': r[0], 'database': r[1], 'user': r[2], 'server_addr': r[3], 'pg_start': r[4], 'now': r[5], 'in_recovery': r[6]}
        result['server'] = server
        print('PW SERVER db=%s user=%s addr=%s recovery=%s start=%s now=%s ver=%s' % (
            r[1], r[2], r[3], r[6], r[4], r[5], str(r[0]).split(',')[0]), flush=True)
        for i, s in enumerate(stmts):
            name = s.get('name') or 's%d' % (i + 1)
            sql = s['sql']
            params = s.get('params')
            max_rows = int(s.get('max_rows') or 5000)
            ent = {'name': name, 'status': 'ok'}
            sp = 'sp_%d' % i
            try:
                if continue_on_error:
                    cur.execute('SAVEPOINT ' + sp)
                if params is None:
                    cur.execute(sql)
                else:
                    cur.execute(sql, params)
                if continue_on_error:
                    cur.execute('RELEASE SAVEPOINT ' + sp)
                if cur.description is not None:
                    cols = [d[0] for d in cur.description]
                    rows = cur.fetchmany(max_rows + 1)
                    truncated = len(rows) > max_rows
                    if truncated:
                        rows = rows[:max_rows]
                    ent['kind'] = 'rows'
                    ent['columns'] = cols
                    ent['rows'] = [[_cell(v) for v in row] for row in rows]
                    ent['rowcount'] = len(ent['rows'])
                    ent['truncated'] = truncated
                    if cur.rowcount is not None and cur.rowcount >= 0:
                        ent['affected'] = cur.rowcount
                else:
                    ent['kind'] = 'rowcount'
                    ent['rowcount'] = cur.rowcount
                    ent['message'] = getattr(cur, 'statusmessage', None)
            except Exception as e:
                ent['status'] = 'error'
                ent['error'] = str(e)[:500]
                result['statements'].append(ent)
                if continue_on_error:
                    cur.execute('ROLLBACK TO SAVEPOINT ' + sp)
                    continue
                raise
            result['statements'].append(ent)
        if do_commit:
            conn.commit()
            result['committed'] = True
        else:
            conn.rollback()
        result['ok'] = True
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        result['error'] = str(e)[:500]
    finally:
        try:
            conn.close()
        except Exception:
            pass
    _dump(result, outdir)
    print('PW DONE ok=%s committed=%s err=%s' % (result['ok'], result['committed'], result.get('error', '')), flush=True)
    return 0


def _dump(result, outdir):
    open(os.path.join(outdir, 'result.json'), 'w').write(json.dumps(result, ensure_ascii=False, indent=1, default=str))
    lines = []
    for ent in result.get('statements', []):
        if ent.get('status') != 'ok':
            lines.append('### %s ERROR %s' % (ent.get('name'), ent.get('error', '')))
            continue
        if ent.get('kind') == 'rows':
            lines.append('### %s (%d rows%s)' % (ent['name'], ent.get('rowcount', 0), ' truncated' if ent.get('truncated') else ''))
            lines.append('|'.join(ent.get('columns', [])))
            for row in ent.get('rows', []):
                lines.append('|'.join(_fmt_cell(v).replace('\n', '\\n').replace('|', '\\|') for v in row))
        else:
            lines.append('### %s rowcount=%s %s' % (ent.get('name'), ent.get('rowcount'), ent.get('message') or ''))
    txt = '\n'.join(lines) + '\n'
    open(os.path.join(outdir, 'result.txt'), 'w').write(txt)
    open(os.path.join(outdir, 'result.sha256'), 'w').write(hashlib.sha256(txt.encode()).hexdigest() + '\n')
    print('PW TEXT_BEGIN bytes=%d' % len(txt), flush=True)
    for l in lines:
        print('PW| ' + l[:2000], flush=True)
    print('PW TEXT_END', flush=True)


if __name__ == '__main__':
    sys.exit(main() or 0)
