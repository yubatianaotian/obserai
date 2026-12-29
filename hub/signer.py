"""Isolated local certificate issuer; the web service cannot read the CA key."""
import json, os, re, secrets, socketserver, subprocess, tempfile
from pathlib import Path
BASE=Path('/var/lib/obserai-ca')
SOCKET='/run/obserai-ca/signer.sock'

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            data=json.loads(self.rfile.readline(4096))
            identity=data['identity']
            if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',identity): raise ValueError('invalid identity')
            with tempfile.TemporaryDirectory() as tmp:
                p=Path(tmp)
                subprocess.run(['openssl','req','-newkey','rsa:2048','-nodes','-keyout',str(p/'key.pem'),'-out',str(p/'client.csr'),'-subj','/CN='+identity],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                (p/'ext').write_text('extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\nbasicConstraints=CA:FALSE\n')
                subprocess.run(['openssl','x509','-req','-in',str(p/'client.csr'),'-CA',str(BASE/'ca.crt'),'-CAkey',str(BASE/'ca.key'),'-set_serial',str(secrets.randbits(128)),'-days','90','-out',str(p/'cert.pem'),'-extfile',str(p/'ext')],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                result={'cert':(p/'cert.pem').read_text(),'key':(p/'key.pem').read_text(),'ca':(BASE/'ca.crt').read_text()}
            self.wfile.write(json.dumps(result).encode()+b'\n')
        except Exception:
            self.wfile.write(b'{"error":"certificate issuance failed"}\n')

if __name__=='__main__':
    if Path(SOCKET).exists():Path(SOCKET).unlink()
    server=socketserver.UnixStreamServer(SOCKET,Handler);os.chmod(SOCKET,0o660)
    server.serve_forever()
