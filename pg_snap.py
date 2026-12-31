#!/usr/bin/env python3
"""Read-only snapshot of apretaste-db-tmp PG (run inside GitHub Actions Azure runner).
Reads PGPW env; writes out/snap.txt + out/snap.json. Does not print result content to stdout (only sizes)."""
import os, sys, json, time, hashlib

HOST='apretaste-db-tmp.postgres.database.azure.com'
PORT=5432
DB='apretaste'
USER='apretaste'

OURS = ["dayner","elioxbox","u636","jesus61","leobe3","maril367","mdelr","miyin","Vivia01","yaila1","yanif973","yesen912","manue973","jorgeef934240","loretam446738","rruizcr555","adolnau810","bumeper","arodisc48","jorge2106","rosviel750","herrerah412","gamezi547","diezsargg","adrian497","vmmperez867","cafe8074","bhtidw299","roklmlrl709","cllckez192","yvzwie93","wnrjrm135","giiju656","kfzyrnns112","otrqvw118","ajfvhiei135","vglwmh383","phafspi812","eudis","thebigboss94","kikim","rafa1964"]
OUR_UUIDS = ["b0be6494-87f4-4dec-8157-a5617d47842c","fd8aea94-4126-4f48-bcee-3768048ee525","57afa135-6f05-47e7-a53f-3c317b06a85a","03756ec5-99c6-4f0e-b35c-c077050f9907","e8bca923-4c89-41a4-ba40-5f1701fc7bb0","1dbd051d-c656-4ce9-a84e-d2058930d885","21ed1a03-8d03-4791-9dc1-08e7d47098f2","792e27da-49bf-438b-aa0e-3467de118e98","5e8aaf83-238a-4fd4-badb-0ce9d7abb38a","78d885bc-5867-4973-8ce8-b179c4054748","4250d635-76c4-4dee-a3ba-883516ad2c29","a9be75fe-bbc2-44d1-a7ae-3d7df8fb84dd","c98d1ac2-9f5f-482d-896f-139ba4ad5f07","f8e38049-6e12-4d8b-8206-8c3ac15e3c90","671cab01-03ec-47df-be5f-570715a257c7","e5730beb-9285-4bdc-a14a-dbeb8930a9a3","7913fde0-9684-4afe-b9a5-5a9c37b7cf75","f5f5a892-5b44-4714-9218-d656a9d61c83","509a78c1-2285-4b77-a96a-907ec506f17d","91d5897a-5af6-410e-9d8a-160d16d57a67","d555bc21-22e1-48a6-bec9-535674d2a375","dd10d399-531f-47e3-94b3-f7caad5d2b03","f53943f1-771e-45e7-8214-08aac557b1a8","9a84c5ba-9f53-4ede-90f7-2e9e104e47d0","06349e24-3f45-4ae0-8aac-fed9e320de14","1f3de165-5f4d-4d1d-aac1-05df4c606031","387024d2-7e07-4630-80b4-c23a4ba36f58","c36de2ae-c2dc-438b-8c45-b2bd01aa3f95","c95893c5-3531-4c33-86fe-395da6ff1d0e","e8382451-a439-45ac-8842-4a877a5dbfb5","527c22e0-dd4c-400c-b439-a088f0e1739e","52221bc4-7ac2-41b2-b50c-c41c6b4d812c","6ce56ae6-7a5b-45a1-89b4-d0bb4a7c7b2f","19a5e24a-d921-47c4-a9b8-39e4e86c19b8","7edc00e7-dd9f-45b6-9c57-102debadac9a"]

def sql_in(vals):
    return ','.join("'" + v.replace("'", "''") + "'" for v in vals)

NAMES = sql_in(OURS)
UUIDS = sql_in(OUR_UUIDS)

QUERIES = [
 ('conn', "select current_database()||'|'||current_user||'|'||coalesce(inet_server_addr()::text,'')||'|'||current_setting('transaction_read_only')||'|'||version()"),
 ('recovery', "select pg_is_in_recovery()::text"),
 ('tables', "select table_name from information_schema.tables where table_schema='public' order by 1"),
 ('counts', "select (select count(*) from transactions_balance) tb, (select count(*) from person) person, (select count(*) from person where staff is true) staff, (select count(*) from news_articles) news, (select count(*) from access_log) access_log"),
 ('tb_status', "select status, method, count(*), sum(amount) from transactions_balance group by 1,2 order by 1,2"),
 ('tb_bounds', "select min(id), max(id), min(inserted), max(inserted), max(updated) from transactions_balance"),
 ('tb_recent', "select id, title, amount, status, method, inserted, updated, person_uuid, left(target,90) from transactions_balance order by id desc limit 40"),
 ('tb_usdt_req', "select id, title, amount, status, inserted, updated, person_uuid, left(target,90) from transactions_balance where status='REQUESTED' and method='USDT' order by inserted desc limit 40"),
 ('tb_usdt_req_sum', "select count(*), coalesce(sum(amount),0) from transactions_balance where status='REQUESTED' and method='USDT'"),
 ('tb_our', "select p.username, t.status, t.method, count(*), sum(t.amount) from transactions_balance t left join person p on p.uuid=t.person_uuid where t.person_uuid in (%s) group by 1,2,3 order by 1,2" % UUIDS),
 ('tb_our_recent', "select id, person_uuid, title, amount, status, method, inserted, updated from transactions_balance where person_uuid in (%s) order by id desc limit 40" % UUIDS),
 ('staff', "select id, username, staff, token from person where staff is true order by id"),
 ('person_cols', "select column_name, data_type from information_schema.columns where table_name='person' order by ordinal_position"),
 ('our_person', "select t->>'id' id, t->>'username' username, t->>'uuid' uuid, t->>'staff' staff, t->>'token' token, t->>'status' status, t->>'is_verified' is_verified, t->>'email' email, t->>'email_verified' email_verified, t->>'blocked' blocked, t->>'category' category, t->>'credit' credit, t->>'balance' balance from (select to_jsonb(p) t from person p where username in (%s)) s order by id" % NAMES),
 ('our_person_small', "select t->>'username' u, (select jsonb_object_agg(k,v) from jsonb_each(to_jsonb(p)) where length(v::text)<400) from person p, lateral (select to_jsonb(p) t) x, lateral (select to_jsonb(p)->>'username') y where username in (%s) order by 1" % NAMES),
 ('person_uuid_lookup', "select t->>'id', t->>'username', t->>'uuid', t->>'token', t->>'status', t->>'staff' from (select to_jsonb(p) t from person p where uuid in (%s)) s order by 1" % UUIDS),
 ('person_code_cols', "select column_name, data_type from information_schema.columns where table_name='person_code' order by ordinal_position"),
 ('person_code_staff', "select to_jsonb(c)::text from person_code c where c::text ~* '(salvi|edgar|luis|apretin|jbarragan|apretaste)' limit 60"),
 ('person_code_ours', "select to_jsonb(c)::text from person_code c where c::text ~* '(%s)' limit 80" % '|'.join(OURS)),
 ('access_cols', "select column_name, data_type from information_schema.columns where table_name='access_log' order by ordinal_position"),
 ('access_recent', "select to_jsonb(a)::text from access_log a order by ctid desc limit 50"),
 ('setup', "select to_jsonb(s)::text from setup s limit 30"),
 ('news', "select id, length(title), md5(title::text), left(title, 200) from news_articles where id=2604010"),
 ('survey', "select to_jsonb(s)::text from survey_prize s order by id desc limit 12"),
 ('survey_count', "select count(*) from survey_prize"),
 ('indexes_tb', "select indexname, indexdef from pg_indexes where tablename='transactions_balance'"),
 ('triggers', "select tgname, tgrelid::regclass::text from pg_trigger where not tgisinternal order by 2"),
]

def main():
    import psycopg2
    outdir = sys.argv[1] if len(sys.argv) > 1 else 'out'
    os.makedirs(outdir, exist_ok=True)
    pw = os.environ.get('PGPW', '')
    conn = psycopg2.connect(host=HOST, port=PORT, user=USER, password=pw, dbname=DB,
                            sslmode='require', connect_timeout=10, application_name='psql')
    conn.autocommit = True
    cur = conn.cursor()
    cur.execute("set session characteristics as transaction read only")
    parts = []; jout = {}
    for name, q in QUERIES:
        try:
            cur.execute(q); rows = cur.fetchall()
            txt = '\n'.join(';'.join('' if v is None else (v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)) for v in row) for row in rows)
            parts.append('### %s (%d rows)\n%s' % (name, len(rows), txt))
            jout[name] = {'rows': len(rows), 'text': txt}
        except Exception as e:
            try: conn.rollback()
            except Exception: pass
            parts.append('### %s\nERR %s' % (name, e))
            jout[name] = {'error': str(e)}
    # noop write test (rollback)
    try:
        conn.autocommit = False
        cur = conn.cursor()
        cur.execute("update transactions_balance set updated=updated where id=(select max(id) from transactions_balance) returning id")
        rows = cur.fetchall(); conn.rollback()
        parts.append('### noop_write_rollback\nreturning=%s' % rows)
        jout['noop_write_rollback'] = {'returning': str(rows)}
    except Exception as e:
        try: conn.rollback()
        except Exception: pass
        parts.append('### noop_write_rollback\nERR %s' % e)
        jout['noop_write_rollback'] = {'error': str(e)}
    txt = '\n\n'.join(parts) + '\n'
    open(os.path.join(outdir, 'snap.txt'), 'w').write(txt)
    open(os.path.join(outdir, 'snap.json'), 'w').write(json.dumps({'ts': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'user': USER, 'host': HOST, 'queries': jout}, ensure_ascii=False, indent=1))
    print('SNAP written bytes=%d queries=%d' % (len(txt), len(QUERIES)))

if __name__ == '__main__':
    main()
