"""Bounded newline-framed JSON protocol."""
import json
import config

class FrameError(Exception):
    pass

def send_message(sock, data):
    packet = json.dumps(data, separators=(',', ':')).encode('utf-8') + b'\n'
    if len(packet)>config.MAX_FRAME:
        raise FrameError('Frame too large')
    sock.sendall(packet)

def recv_message(fileobj):
    raw=fileobj.readline(config.MAX_FRAME+1)
    if not raw:
        raise EOFError('Socket closed during read')
    if len(raw)>config.MAX_FRAME or not raw.endswith(b'\n'):
        raise FrameError('Frame exceeds limit or is incomplete')
    try:
        result=json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as ex:
        raise FrameError('Invalid JSON') from ex
    if not isinstance(result,dict):
        raise FrameError('Top-level JSON must be an object')
    return result
