"""Local discovery, forensic extraction, TLS/MFA login, Fernet evidence delivery."""
import argparse
import getpass
import hashlib
import json
import socket
import ssl
from pathlib import Path
from cryptography.fernet import Fernet
import config
from discovery import scan
from protocol import recv_message,send_message
from stego import EvidenceNotFound,write_recovered

def connect(host=config.HOST,port=config.PORT):
    if host not in ('127.0.0.1','localhost'):
        raise ValueError('Client restricts connections to authorized localhost targets')
    context=ssl.create_default_context(cafile=str(config.CERT))
    raw=socket.create_connection((host,port),timeout=5)
    try:
        secure=context.wrap_socket(raw,server_hostname='localhost')
        secure.settimeout(10)
        return secure
    except Exception:
        raw.close()
        raise

def request(sock,reader,cmd):
    send_message(sock,cmd)
    return recv_message(reader)

def login(sock,reader,username,password,code):
    response=request(sock,reader,{'cmd':'LOGIN','username':username,'password':password})
    if not response.get('ok'):
        return response
    return request(sock,reader,{'cmd':'OTP','otp':code})

def send_file(path,username,password,otp,host=config.HOST,port=config.PORT,key=None):
    payload=Path(path).read_bytes()
    if not payload.endswith(config.SIGNATURE):
        raise ValueError('Missing terminal signature: The Architect. Refusing to send unverified evidence.')
    if len(payload)>config.MAX_PLAINTEXT:
        raise ValueError('Evidence is too large for this demonstration')
    digest=hashlib.sha256(payload).hexdigest()
    secret=config.FERNET_KEY.read_bytes().strip() if key is None else key
    token=Fernet(secret).encrypt(payload).decode('ascii')
    with connect(host,port) as sock:
        with sock.makefile('rb') as rd:
            result=login(sock,rd,username,password,otp)
            if not result.get('ok'):
                return result
            result=request(sock,rd,{'cmd':'SEND_EVIDENCE','token':token,'sha256':digest})
            if result.get('ok') and result.get('sha256')!=digest:
                raise RuntimeError('Server acknowledgement hash does not match local evidence')
            return result

def main():
    parser=argparse.ArgumentParser(description='Operation Architect - local authorized evidence pipeline')
    subs=parser.add_subparsers(dest='action',required=True)
    discovery=subs.add_parser('scan',help='Log reachable localhost ports and service details')
    discovery.add_argument('--start',type=int,default=8764)
    discovery.add_argument('--end',type=int,default=8768)
    extract=subs.add_parser('extract',help='Try documented LSB extraction and verify signature')
    extract.add_argument('image')
    extract.add_argument('--output',default='architect_manifesto.txt')
    send=subs.add_parser('send',help='Authenticate and securely transfer recovered evidence')
    send.add_argument('file',help='Verified architect_manifesto.txt')
    all_steps=subs.add_parser('run',help='Scan, extract, authenticate and send in one workflow')
    all_steps.add_argument('image')
    args=parser.parse_args()
    if args.action in ('scan','run'):
        a,b=(args.start,args.end) if args.action=='scan' else (8764,8768)
        rows=scan(a,b)
        print('LOCAL DISCOVERY (also logged to discovery.jsonl):')
        print(json.dumps(rows,indent=2))
        if args.action=='scan':return
        if not any(x['port']==config.PORT and x['service']=='Operation Architect TLS Receiver' for x in rows):
            raise SystemExit('Receiver is unavailable or its certificate/service is not recognized; stopping.')
    if args.action in ('extract','run'):
        path=args.output if args.action=='extract' else 'architect_manifesto.txt'
        try:
            details=write_recovered(args.image,path)
        except (EvidenceNotFound,FileExistsError) as e:
            raise SystemExit('Extraction not confirmed: '+str(e))
        print('Recovered evidence:',path)
        print('Image SHA256:',details['original_sha256'])
        print('Manifesto SHA256:',details['message_sha256'])
        if args.action=='extract':return
    else:
        path=args.file
    print('Connecting via TLS with certificate validation. Never enter real account credentials.')
    password=getpass.getpass('Test password: ')
    otp=input('Current 6-digit TOTP from your authenticator: ').strip()
    try:
        result=send_file(path,config.USERNAME,password,otp)
    except (OSError,ValueError,ssl.SSLError,EOFError) as ex:
        raise SystemExit('Transfer not confirmed: '+str(ex))
    print('SERVER RESPONSE:',json.dumps(result,indent=2))
    if not result.get('ok'):
        raise SystemExit('Transfer FAILED; server did not accept the evidence')
    print('SUCCESS: receiver confirmed matching SHA-256 and stored verified text.')

if __name__=='__main__':
    main()
