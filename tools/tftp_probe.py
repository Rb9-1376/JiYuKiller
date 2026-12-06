import socket, sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 6969
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
pkt = b'\x00\x01boot.test\x00octet\x00'
s.sendto(pkt, ('127.0.0.1', port))
try:
    d, a = s.recvfrom(2048)
    print('got', len(d), a, d[:8].hex())
except Exception as e:
    print('ERR', repr(e))
