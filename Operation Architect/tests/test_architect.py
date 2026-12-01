"""Run controlled local security tests. Synthetic image is NOT instructor evidence."""
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import ssl
import tempfile
import threading
import time
import unittest
from cryptography.fernet import Fernet

import config
from client import connect, login, request, send_file
from discovery import scan
from protocol import recv_message,send_message
from security import current_step, totp_for_step
from server import Handler,ThreadedServer
from setup_lab import initialize
from stego import EvidenceNotFound,extract_bytes,make_fixture,write_recovered

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.old={k:getattr(config,k) for k in ('BASE','CERT','PRIVATE_KEY','ACCOUNT','FERNET_KEY','RECEIVED','LOGFILE','DISCOVERY_LOG')}
        root=Path(cls.temp.name)
        config.BASE=root;config.CERT=root/'server.crt';config.PRIVATE_KEY=root/'server.key'
        config.ACCOUNT=root/'account.json';config.FERNET_KEY=root/'shared_evidence.key'
        config.RECEIVED=root/'received'; config.LOGFILE=root/'security_events.log'
        config.DISCOVERY_LOG=root/'discovery.jsonl'
        cls.password='UnitTestPassword!2026'
        cls.secret=initialize(cls.password)
        cls.known=make_fixture(root/'fixture_practice.png')
        cls.fixture=root/'fixture_practice.png'
        cls.server=ThreadedServer((config.HOST,0),Handler)
        cls.port=cls.server.server_address[1]
        cls.worker=threading.Thread(target=cls.server.serve_forever,kwargs={'poll_interval':0.02},daemon=True)
        cls.worker.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.worker.join(timeout=2)
        for k,v in cls.old.items():setattr(config,k,v)
        cls.temp.cleanup()

    def setUp(self):
        # Isolate ordinary test scenarios; T14 deliberately checks reuse.
        self.server.used_steps.clear()
        self.server.fail_count.clear()
        f=config.RECEIVED/'architect_manifesto_received.txt'
        if f.exists(): f.unlink()

    def otp(self,step=None):
        return totp_for_step(self.secret,current_step() if step is None else step)

    def session(self):
        sock=connect(port=self.port)
        reader=sock.makefile('rb')
        return sock,reader

    def test_T01_reachable_tls_service(self):
        result=scan(self.port,self.port,port=self.port,log=False)
        self.assertEqual(result[0]['state'],'OPEN')
        self.assertEqual(result[0]['service'],'Operation Architect TLS Receiver')
        self.assertIn('tls_version',result[0])

    def test_T02_unreachable_port(self):
        with socket.socket() as s:
            s.bind((config.HOST,0)); closed=s.getsockname()[1]
        result=scan(closed,closed,port=self.port,log=False)
        self.assertEqual(result[0]['state'],'CLOSED/UNREACHABLE')

    def test_T03_image_without_evidence(self):
        from PIL import Image
        image=config.BASE/'blank.png'
        Image.new('RGB',(60,60),(0,0,0)).save(image)
        with self.assertRaises(EvidenceNotFound): extract_bytes(image)
        self.assertFalse((config.BASE/'architect_manifesto.txt').exists())

    def test_T04_synthetic_signed_fixture_only(self):
        data,details=extract_bytes(self.fixture)
        self.assertEqual(data,self.known)
        self.assertTrue(data.endswith(b'The Architect'))
        self.assertEqual(details['message_sha256'],hashlib.sha256(data).hexdigest())
        # WARNING: the instructor's image must be verified separately.

    def test_T05_valid_password_and_otp(self):
        sock,rd=self.session()
        with sock,rd:
            self.assertEqual(login(sock,rd,config.USERNAME,self.password,self.otp())['code'],'AUTHENTICATED')

    def test_T06_wrong_password(self):
        sock,rd=self.session()
        with sock,rd:
            result=login(sock,rd,config.USERNAME,'WrongPassword!',self.otp())
            self.assertEqual(result['code'],'AUTH_FAILED')

    def test_T07_expired_otp(self):
        sock,rd=self.session()
        with sock,rd:
            result=login(sock,rd,config.USERNAME,self.password,self.otp(current_step()-10))
            self.assertEqual(result['code'],'OTP_FAILED')

    def test_T08_unauthorized_evidence_send(self):
        token=Fernet(config.FERNET_KEY.read_bytes().strip()).encrypt(self.known).decode('ascii')
        sock,rd=self.session()
        with sock,rd:
            result=request(sock,rd,{'cmd':'SEND_EVIDENCE','token':token,'sha256':hashlib.sha256(self.known).hexdigest()})
            self.assertEqual(result['code'],'UNAUTHORIZED')
            self.assertFalse((config.RECEIVED/'architect_manifesto_received.txt').exists())

    def test_T09_tls_capture_has_no_plaintext(self):
        """Real on-wire TLS bytes captured by a local transparent TCP proxy."""
        captured=bytearray()
        ready=threading.Event()
        listener=socket.socket()
        listener.bind((config.HOST,0));listener.listen(1)
        proxy_port=listener.getsockname()[1]
        def relay():
            ready.set()
            a=None;b=None
            try:
                a,_=listener.accept()
                b=socket.create_connection((config.HOST,self.port),timeout=5)
                a.settimeout(5);b.settimeout(5)
                while True:
                    readable,_,_=select.select([a,b],[],[],4)
                    if not readable:break
                    for s in readable:
                        data=s.recv(65536)
                        if not data:return
                        captured.extend(data)
                        (b if s is a else a).sendall(data)
            except OSError:
                pass
            finally:
                for s in (a,b,listener):
                    if s:
                        try:s.close()
                        except OSError:pass
        thread=threading.Thread(target=relay,daemon=True)
        thread.start();ready.wait(2)
        file=config.BASE/'fixture_practice.txt'
        file.write_bytes(self.known)
        result=send_file(file,config.USERNAME,self.password,self.otp(),port=proxy_port)
        thread.join(timeout=3)
        self.assertEqual(result['code'],'RECEIVED')
        self.assertGreater(len(captured),100)
        self.assertNotIn(self.known,bytes(captured))
        self.assertNotIn(self.password.encode(),bytes(captured))
        self.assertNotIn(b'BEGIN MANIFESTO',bytes(captured))

    def test_T10_tampered_encrypted_payload(self):
        f=Fernet(config.FERNET_KEY.read_bytes().strip())
        token=f.encrypt(self.known).decode('ascii')
        # Change an authenticated character, without altering the JSON format.
        i=len(token)//2
        token=token[:i]+('A' if token[i]!='A' else 'B')+token[i+1:]
        sock,rd=self.session()
        with sock,rd:
            self.assertTrue(login(sock,rd,config.USERNAME,self.password,self.otp())['ok'])
            ans=request(sock,rd,{'cmd':'SEND_EVIDENCE','token':token,'sha256':hashlib.sha256(self.known).hexdigest()})
            self.assertEqual(ans['code'],'INTEGRITY_FAILED')
            self.assertFalse((config.RECEIVED/'architect_manifesto_received.txt').exists())

    def test_T11_incomplete_frame_not_stored(self):
        sock,rd=self.session()
        self.assertTrue(login(sock,rd,config.USERNAME,self.password,self.otp())['ok'])
        sock.sendall(b'{"cmd":"SEND_EVIDENCE","token":"gAAAAA')
        rd.close();sock.close()
        time.sleep(0.15)
        self.assertFalse((config.RECEIVED/'architect_manifesto_received.txt').exists())

    def test_T12_end_to_end_fixture_hash(self):
        file=config.BASE/'fixture_verified.txt'
        file.write_bytes(self.known)
        ans=send_file(file,config.USERNAME,self.password,self.otp(),port=self.port)
        self.assertTrue(ans['ok'])
        self.assertEqual(ans['sha256'],hashlib.sha256(self.known).hexdigest())
        received=(config.RECEIVED/'architect_manifesto_received.txt').read_bytes()
        self.assertEqual(received,self.known)

    def test_T13_invalid_json_rejected(self):
        sock,rd=self.session()
        with sock,rd:
            sock.sendall(b'{not-valid-json}\n')
            self.assertEqual(recv_message(rd)['code'],'BAD_JSON')

    def test_T14_totp_replay_blocked(self):
        code=self.otp()
        sock,rd=self.session()
        with sock,rd:
            self.assertTrue(login(sock,rd,config.USERNAME,self.password,code)['ok'])
        sock,rd=self.session()
        with sock,rd:
            self.assertEqual(login(sock,rd,config.USERNAME,self.password,code)['code'],'OTP_FAILED')

    def test_T15_wrong_fernet_key_rejected(self):
        wrong=Fernet(Fernet.generate_key()).encrypt(self.known).decode('ascii')
        sock,rd=self.session()
        with sock,rd:
            self.assertTrue(login(sock,rd,config.USERNAME,self.password,self.otp())['ok'])
            ans=request(sock,rd,{'cmd':'SEND_EVIDENCE','token':wrong,'sha256':hashlib.sha256(self.known).hexdigest()})
            self.assertEqual(ans['code'],'INTEGRITY_FAILED')
            self.assertFalse((config.RECEIVED/'architect_manifesto_received.txt').exists())

if __name__=='__main__':unittest.main()
