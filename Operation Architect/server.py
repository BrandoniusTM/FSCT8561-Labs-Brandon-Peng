"""Local TLS receiver with password + TOTP gate and authenticated evidence storage."""
import base64
import datetime
import hashlib
import json
import logging
import os
import socketserver
import ssl
import tempfile
import threading
from cryptography.fernet import Fernet, InvalidToken
import config
from protocol import FrameError, recv_message, send_message
from security import verify_password, matching_step

logger=logging.getLogger('operation_architect')

class ThreadedServer(socketserver.ThreadingMixIn,socketserver.TCPServer):
    allow_reuse_address=True
    daemon_threads=True
    def __init__(self, address, handler, home_config=config):
        self.account=json.loads(home_config.ACCOUNT.read_text(encoding='utf-8'))
        self.key=home_config.FERNET_KEY.read_bytes().strip()
        self.used_steps=set()
        self.used_lock=threading.Lock()
        self.fail_count={}
        self.fail_lock=threading.Lock()
        self.context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version=ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(str(home_config.CERT),str(home_config.PRIVATE_KEY))
        home_config.RECEIVED.mkdir(parents=True, exist_ok=True)
        super().__init__(address,handler)

    def get_request(self):
        raw,addr=super().get_request()
        try:
            raw.settimeout(8)
            return self.context.wrap_socket(raw,server_side=True),addr
        except (OSError, ssl.SSLError):
            raw.close()
            raise

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        state='START'
        failures=0
        while True:
            try:
                request=recv_message(self.rfile)
            except EOFError:
                return
            except FrameError as e:
                # Peer may already have disconnected during a partial frame.
                # Avoid a second error by treating reply failures as expected.
                try:
                    send_message(self.request, {'ok': False,
                        'code': 'BAD_FRAME' if 'limit' in str(e) or 'incomplete' in str(e) else 'BAD_JSON'})
                except (OSError, ssl.SSLError):
                    pass
                logger.warning('bad frame from localhost')
                return
            except OSError:
                return
            cmd=request.get('cmd')
            if not isinstance(cmd,str) or len(cmd)>40:
                send_message(self.request,{'ok':False,'code':'BAD_REQUEST'}); continue
            if cmd=='HELLO':
                send_message(self.request,{'ok':True,'code':'HELLO','service':'Operation Architect TLS Receiver','protocol':'OA1'}); continue
            if cmd=='QUIT':
                send_message(self.request,{'ok':True,'code':'BYE'}); return
            if cmd=='LOGIN':
                user=request.get('username')
                password=request.get('password')
                if (not isinstance(user,str) or not isinstance(password,str) or len(user)>64 or len(password)>256):
                    send_message(self.request,{'ok':False,'code':'BAD_REQUEST'}); continue
                with self.server.fail_lock:
                    attempts=self.server.fail_count.get(self.client_address[0],0)
                if attempts>=10:
                    send_message(self.request,{'ok':False,'code':'RATE_LIMITED'});return
                if user==self.server.account['username'] and verify_password(password,self.server.account['password']):
                    state='PASSWORD_OK'
                    logger.info('password verified for local account')
                    send_message(self.request,{'ok':True,'code':'PASSWORD_OK'})
                else:
                    failures+=1
                    with self.server.fail_lock:
                        self.server.fail_count[self.client_address[0]]=self.server.fail_count.get(self.client_address[0],0)+1
                    logger.warning('failed password login')
                    send_message(self.request,{'ok':False,'code':'AUTH_FAILED'})
                    if failures>=3:return
                continue
            if cmd=='OTP':
                if state!='PASSWORD_OK':
                    send_message(self.request,{'ok':False,'code':'PASSWORD_REQUIRED'});continue
                code=request.get('otp')
                step=matching_step(self.server.account['totp_secret'],code)
                with self.server.used_lock:
                    if step is not None and step not in self.server.used_steps:
                        self.server.used_steps.add(step)
                        state='AUTHENTICATED'
                        logger.info('two-factor login complete')
                        send_message(self.request,{'ok':True,'code':'AUTHENTICATED'})
                        continue
                logger.warning('invalid or reused OTP')
                send_message(self.request,{'ok':False,'code':'OTP_FAILED'})
                return
            if cmd=='SEND_EVIDENCE':
                if state!='AUTHENTICATED':
                    logger.warning('unauthenticated transfer attempt denied')
                    send_message(self.request,{'ok':False,'code':'UNAUTHORIZED'})
                    continue
                token=request.get('token')
                digest=request.get('sha256')
                if (not isinstance(token,str) or len(token)>1_500_000 or
                    not isinstance(digest,str) or len(digest)!=64):
                    send_message(self.request,{'ok':False,'code':'BAD_REQUEST'});continue
                try:
                    payload=Fernet(self.server.key).decrypt(token.encode('ascii'))
                except (InvalidToken,ValueError,UnicodeEncodeError):
                    logger.warning('tampered or wrongly encrypted transfer rejected')
                    send_message(self.request,{'ok':False,'code':'INTEGRITY_FAILED'})
                    continue
                if (not payload.endswith(config.SIGNATURE) or len(payload)>config.MAX_PLAINTEXT or
                    hashlib.sha256(payload).hexdigest()!=digest):
                    logger.warning('unsigned/oversize/digest-mismatched evidence rejected')
                    send_message(self.request,{'ok':False,'code':'EVIDENCE_INVALID'});continue
                try:
                    payload.decode('utf-8')
                except UnicodeDecodeError:
                    send_message(self.request,{'ok':False,'code':'EVIDENCE_INVALID'});continue
                dest=config.RECEIVED/'architect_manifesto_received.txt'
                # Nothing is committed until authenticated encryption and digest pass.
                with tempfile.NamedTemporaryFile(dir=config.RECEIVED,delete=False) as tmp:
                    tmp.write(payload); tmp.flush(); os.fsync(tmp.fileno()); tmp_path=tmp.name
                os.replace(tmp_path,dest)
                logger.info('verified evidence stored (sha256=%s)',digest)
                send_message(self.request,{'ok':True,'code':'RECEIVED','sha256':digest,'bytes':len(payload)})
                continue
            send_message(self.request,{'ok':False,'code':'UNKNOWN_COMMAND'})

def configure_logging():
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        h=logging.FileHandler(config.LOGFILE, encoding='utf-8')
        h.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
        logger.addHandler(h)

def run():
    configure_logging()
    with ThreadedServer((config.HOST,config.PORT),Handler) as server:
        print('Operation Architect TLS server listening at',config.HOST,config.PORT)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print('Server stopped')

if __name__=='__main__':
    run()
