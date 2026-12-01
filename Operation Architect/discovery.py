"""Local authorized TCP discovery and TLS service identification."""
import datetime
import json
import socket
import ssl
from pathlib import Path
import config
from protocol import recv_message, send_message

def scan(start=8764, end=8768, port=None, log=True):
    if not (1 <= start <= end <= 65535) or (end-start+1)>30:
        raise ValueError('Invalid range (must be 1 to 30 ports)')
    rows=[]
    for p in range(start,end+1):
        record={'host':config.HOST,'port':p,'state':'CLOSED/UNREACHABLE','service':'unknown'}
        try:
            with socket.create_connection((config.HOST,p),timeout=0.4) as sock:
                record['state']='OPEN'
        except OSError:
            pass
        if record['state']=='OPEN' and p==(port if port is not None else config.PORT) and config.CERT.is_file():
            try:
                context=ssl.create_default_context(cafile=str(config.CERT))
                with socket.create_connection((config.HOST,p),timeout=2) as raw:
                    with context.wrap_socket(raw,server_hostname='localhost') as secure:
                        secure.settimeout(3)
                        send_message(secure, {'cmd':'HELLO'})
                        with secure.makefile('rb') as rd:
                            info=recv_message(rd)
                        if info.get('code')=='HELLO':
                            record['service']=info.get('service','unknown')
                            record['protocol_version']=info.get('protocol','unknown')
                            record['tls_version']=secure.version()
            except (OSError, ssl.SSLError, ValueError, EOFError):
                record['service']='unidentified TCP service'
        rows.append(record)
    if log:
        config.DISCOVERY_LOG.parent.mkdir(parents=True,exist_ok=True)
        with open(config.DISCOVERY_LOG,'a',encoding='utf-8') as f:
            for row in rows:
                f.write(json.dumps({'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(), **row})+'\n')
    return rows
