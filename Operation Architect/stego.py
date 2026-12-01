"""Best-effort steganography investigation. Never invent evidence when extraction fails.

Checks several common row-major RGB LSB layouts and validates the supplied
'The Architect' signature. Extraction is non-destructive.
"""
import argparse
import hashlib
import re
from pathlib import Path
import numpy as np
from PIL import Image
import config

class EvidenceNotFound(Exception):
    pass

def _candidate(raw):
    """Find a signed, readable message. Reject random binary/corrupted results."""
    signature=config.SIGNATURE
    pos=raw.find(signature)
    if pos<0:
        return None
    # Work backwards to a printable text boundary, allowing UTF-8 bytes and newlines.
    left=max(0,pos-8000)
    prior=raw[left:pos]
    stops=[i for i,b in enumerate(prior) if (b<32 and b not in (9,10,13)) or b==127]
    start=(stops[-1]+1) if stops else 0
    candidate=prior[start:]+signature
    # Prefer the natural opening marker if one exists, but don't require it.
    for opener in (b'BEGIN MANIFESTO', b'MANIFESTO:', b'Manifesto:', b'To whom it may concern'):
        off=candidate.find(opener)
        if off>=0:
            candidate=candidate[off:]
            break
    try:
        text=candidate.decode('utf-8')
    except UnicodeDecodeError:
        return None
    # Demand meaningful natural language and that signature is terminal.
    if len(text)<32 or len(text)>8000 or len(text.split())<5 or not text.endswith('The Architect'):
        return None
    if not any(ch in text for ch in (' ', '\n')):
        return None
    return candidate

def extract_bytes(path):
    original=Path(path).read_bytes()
    array=np.asarray(Image.open(path).convert('RGB'))
    # Alphabetical channel labels are not protocol significance; try likely orders.
    orderings = [('R',(0,)),('G',(1,)),('B',(2,)),('RGB',(0,1,2)),('BGR',(2,1,0))]
    # LSB-first is common; also test two-bit-per-component and shifted boundaries.
    for order_name,channels in orderings:
        source=array[:,:,list(channels)]
        for nbits in (1,2):
            for direction in ('forward','reverse'):
                if direction=='reverse':
                    scan=source[::-1,::-1,:]
                else:
                    scan=source
                bits=np.stack([((scan>>b)&1) for b in range(nbits-1,-1,-1)],axis=-1).ravel()
                for byteorder in ('big','little'):
                    # Every possible bit alignment to account for offsets.
                    for offset in range(8):
                        packed=np.packbits(bits[offset:],bitorder=byteorder).tobytes()
                        if config.SIGNATURE not in packed:
                            continue
                        result=_candidate(packed)
                        if result is not None:
                            return result, {'channel_order':order_name, 'bits_per_channel':nbits,
                                 'pixel_direction':direction,'bit_order':byteorder,'bit_offset':offset,
                                 'original_sha256':hashlib.sha256(original).hexdigest(),
                                 'message_sha256':hashlib.sha256(result).hexdigest()}
    raise EvidenceNotFound('No complete signed manifesto was found using the supported LSB layouts. '
                           'Check that you have the ORIGINAL, unmodified PNG; never reconstruct missing evidence by guessing.')

def write_recovered(image_path, output_path):
    data,details=extract_bytes(image_path)
    dest=Path(output_path)
    if dest.exists():
        raise FileExistsError('Output already exists; refusing to overwrite evidence')
    dest.write_bytes(data)
    return details

def make_fixture(path):
    """Create an openly labelled classroom test image (NOT professor evidence)."""
    import secrets
    pixels=np.full((120,120,3), 128, dtype=np.uint8)
    message=(b'BEGIN MANIFESTO\nThis is an invented practice fixture, not the professor evidence.\n'
             b'Always protect evidence and verify it before delivery.\nThe Architect')
    stream=np.unpackbits(np.frombuffer(message,dtype=np.uint8))
    pixels[:,:,0].flat[:len(stream)] = (pixels[:,:,0].flat[:len(stream)] & 0xfe)|stream
    Image.fromarray(pixels).save(path)
    return message

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('image',help='Original supplied PNG (or synthetic fixture)')
    p.add_argument('--output',default='architect_manifesto.txt')
    a=p.parse_args()
    try:
        meta=write_recovered(a.image,a.output)
        print('Recovered signed manifesto:',a.output)
        print('Method:', {k:meta[k] for k in ['channel_order','bits_per_channel','pixel_direction','bit_order','bit_offset']})
        print('Original image SHA-256:',meta['original_sha256'])
        print('Manifesto SHA-256:',meta['message_sha256'])
    except (EvidenceNotFound, FileExistsError) as error:
        raise SystemExit('EXTRACTION NOT CONFIRMED: '+str(error))
