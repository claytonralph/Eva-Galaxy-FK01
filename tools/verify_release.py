"""Verify FK-1 v0.1.1 asset manifest and owner signature, without executing assets."""
import argparse, hashlib, os, re, shutil, subprocess, tempfile
from pathlib import Path

ASSETS = {'EVA-FK1-Go-Library-v0.1.1.zip','EVA-FK1-Master-SDK-v0.1.1.zip','eva_fk1-0.1.1-py3-none-any.whl'}

def gpg_path():
    p = shutil.which('gpg') or shutil.which('gpg.exe')
    if not p and os.name == 'nt':
        for base in (os.environ.get('ProgramFiles', ''), os.environ.get('ProgramFiles(x86)', '')):
            if base:
                for rel in ('Git/usr/bin/gpg.exe','GnuPG/bin/gpg.exe'):
                    candidate = Path(base)/rel
                    if candidate.is_file(): return str(candidate)
    if not p: raise ValueError('GnuPG not found; install GnuPG 2.4+ and retry')
    return p

def digest(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda: f.read(1024*1024), b''): h.update(b)
    return h.hexdigest()

def check_hashes(root):
    found = {}
    for line in (root/'SHA256SUMS.txt').read_text(encoding='ascii').splitlines():
        m = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9._-]+)',line)
        if not m or m[2] not in ASSETS or m[2] in found: raise ValueError('Invalid or duplicate manifest entry')
        found[m[2]] = m[1]
    if set(found) != ASSETS: raise ValueError('Manifest asset set incomplete')
    for name,h in found.items():
        p = root/name
        if p.is_symlink() or not p.is_file() or digest(p) != h: raise ValueError('Asset mismatch: '+name)
    return found

def verify(root, fp):
    fp = fp.upper()
    if not re.fullmatch(r'(?:[0-9A-F]{40}|[0-9A-F]{64})',fp): raise ValueError('Full independently trusted fingerprint required')
    gpg = gpg_path()
    with tempfile.TemporaryDirectory(prefix='fk1-verify-') as home:
        base = [gpg,'--no-options','--homedir',home,'--batch','--no-auto-key-retrieve']
        subprocess.run(base+['--import',str(root/'RELEASE-SIGNING-KEY.asc')],check=True,capture_output=True)
        r = subprocess.run(base+['--status-fd','1','--verify',str(root/'SHA256SUMS.txt.asc'),str(root/'SHA256SUMS.txt')],capture_output=True,text=True,check=True)
        status = [l.split() for l in r.stdout.splitlines() if l.startswith('[GNUPG:] ')]
        valid = [s for s in status if s[1]=='VALIDSIG']
        bad = {'BADSIG','ERRSIG','EXPSIG','EXPKEYSIG','REVKEYSIG','KEYEXPIRED','SIGEXPIRED','NO_PUBKEY'}
        if len(valid)!=1 or len(valid[0])<12 or valid[0][-1]!=fp or any(s[1] in bad for s in status): raise ValueError('Signature does not match trusted primary fingerprint or is invalid')
    return check_hashes(root)

if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('directory',type=Path); p.add_argument('fingerprint'); a=p.parse_args()
    try:
        for name in sorted(verify(a.directory.resolve(),a.fingerprint)): print('PASS',name)
        print('PASS: signature and asset integrity')
    except (OSError,ValueError,subprocess.CalledProcessError) as e:
        p.exit(1,'FAIL: '+str(e)+'\n')
