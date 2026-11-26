EXPECTED = 'af1955c328c1849ce276ea204b8e132e55b0d6175c287303871c27220f31b295'
from pathlib import Path
import gzip
import hashlib
import os

root=Path(__file__).resolve().parent/'assets'
source=root/'payload.bin.gz'
temporary=root/'payload.bin.tmp'
with gzip.open(source,'rb') as inp,temporary.open('wb') as out:
    digest=hashlib.sha256()
    while chunk:=inp.read(262144):
        out.write(chunk)
        digest.update(chunk)
if digest.hexdigest()!=EXPECTED:
    raise RuntimeError('Payload checksum mismatch')
os.replace(temporary,root/'payload.bin')
