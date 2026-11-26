import argparse
import csv
import json
import os
from pathlib import Path
from store import Store


def data_directory():
    value = os.environ.get('DATA_DIR') or os.environ.get('RAILWAY_VOLUME_MOUNT_PATH')
    if not value or not Path(value).is_absolute():
        raise RuntimeError('Set DATA_DIR to the absolute persistent Volume mount path, e.g. /data')
    mount = os.environ.get('RAILWAY_VOLUME_MOUNT_PATH')
    if any(os.environ.get(k) for k in ('RAILWAY_ENVIRONMENT_ID','RAILWAY_SERVICE_ID','RAILWAY_PROJECT_ID')) and not mount:
        raise RuntimeError('A Railway persistent Volume is required')
    if mount and not Path(value).resolve().is_relative_to(Path(mount).resolve()):
        raise RuntimeError('DATA_DIR must be inside the Railway Volume')
    return Path(value)


def main():
    parser=argparse.ArgumentParser(description='Host administration. Run inside the deployed service container.')
    commands=parser.add_subparsers(dest='action',required=True)
    create=commands.add_parser('create-code');create.add_argument('--days',type=int,required=True);create.add_argument('--count',type=int,default=1);create.add_argument('--label',default='')
    commands.add_parser('list-codes');commands.add_parser('list-certificates')
    revoke=commands.add_parser('revoke-code');revoke.add_argument('--id',type=int,required=True)
    extend=commands.add_parser('extend-code');extend.add_argument('--id',type=int,required=True);extend.add_argument('--days',type=int,required=True)
    cert=commands.add_parser('revoke-certificate');cert.add_argument('--fingerprint',required=True)
    load=commands.add_parser('import-codes');load.add_argument('csv_file',type=Path)
    args=parser.parse_args();store=Store(data_directory())
    if args.action=='create-code':
        if not 1<=args.count<=1000:parser.error('--count must be 1..1000')
        for _ in range(args.count):
            identifier,code=store.create_code(args.days,args.label)
            print(json.dumps(dict(id=identifier,code=code,days=args.days,activation='first_use')))
    elif args.action=='import-codes':
        # Each row: code,days,label. Validate all rows before inserting them atomically.
        rows=list(csv.DictReader(args.csv_file.open(encoding='utf-8-sig',newline='')))
        from store import sha
        values=[]
        import time
        for row in rows:
            code=row['code'];days=int(row['days'])
            if not 16<=len(code)<=256 or code!=code.strip() or not 1<=days<=36500:
                raise ValueError('Invalid code import row')
            values.append((sha(code),days*86400,int(time.time()),row.get('label','')))
        with store.connect() as db:
            db.executemany('INSERT INTO license_codes(code_hash,duration_seconds,created_at,label) VALUES(?,?,?,?)',values)
        print(json.dumps(dict(imported=len(values))))
    else:
        with store.connect() as db:
            if args.action=='list-codes':
                rows=db.execute('SELECT id,label,duration_seconds,created_at,activated_at,expires_at,revoked FROM license_codes ORDER BY id').fetchall()
                print(json.dumps([dict(r) for r in rows],ensure_ascii=False,indent=2))
            elif args.action=='list-certificates':
                rows=db.execute('SELECT c.fingerprint,c.first_seen,c.last_seen,c.revoked,i.license_id,i.installation_id FROM bridge_certificates c LEFT JOIN bridge_installations i USING(fingerprint) ORDER BY c.first_seen').fetchall()
                print(json.dumps([dict(r) for r in rows],indent=2))
            elif args.action=='revoke-code':
                result=db.execute('UPDATE license_codes SET revoked=1 WHERE id=?',(args.id,));print('updated',result.rowcount)
            elif args.action=='revoke-certificate':
                result=db.execute('UPDATE bridge_certificates SET revoked=1 WHERE fingerprint=?',(args.fingerprint,));print('updated',result.rowcount)
            elif args.action=='extend-code':
                if not 1<=args.days<=36500:parser.error('--days must be 1..36500')
                result=db.execute("UPDATE license_codes SET duration_seconds=duration_seconds+?,expires_at=CASE WHEN expires_at IS NULL THEN NULL ELSE max(expires_at,unixepoch())+? END WHERE id=?",(args.days*86400,args.days*86400,args.id));print('updated',result.rowcount)


if __name__=='__main__':
    main()
