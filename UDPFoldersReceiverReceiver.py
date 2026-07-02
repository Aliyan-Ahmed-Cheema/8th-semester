#!/usr/bin/env python3
"""
UDP Folder Receiver — Robust, High-Performance
Usage:  python receiver.py <port> [output_dir]
"""

import socket, struct, os, sys, threading, time, json

if len(sys.argv) < 2:
    print("Usage: python receiver.py <port> [output_dir]")
    sys.exit(1)

port       = int(sys.argv[1])
output_dir = sys.argv[2] if len(sys.argv) >= 3 else "received_folder"
os.makedirs(output_dir, exist_ok=True)

# ── Must match sender ─────────────────────────────────────────────────────────
TYPE_DATA = 0
TYPE_ACK  = 1
TYPE_FIN  = 2
TYPE_META = 3

HDR_FMT  = '!BII'
HDR_SIZE = 9

def send_ack(sock, addr, seq):
    try:
        sock.sendto(struct.pack('!BI', TYPE_ACK, seq), addr)
    except Exception:
        pass

def human(b):
    for u in ('B', 'KB', 'MB', 'GB', 'TB'):
        if abs(b) < 1024.0:
            return f"{b:.1f} {u}"
        b /= 1024.0
    return f"{b:.1f} PB"

# ── Socket ────────────────────────────────────────────────────────────────────
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024 * 1024)
sock.bind(('', port))
sock.settimeout(120)   # wait up to 2 min for first packet

print("=" * 65)
print("  UDP Folder Receiver")
print("=" * 65)
print(f"  Port       : {port}")
print(f"  Output dir : {output_dir}")
print()
print("Waiting for sender …")

# ── State ─────────────────────────────────────────────────────────────────────
expected_seq   = 0
reorder_buf    = {}    # seq -> (typ, payload)  out-of-order packets

current_file   = None  # open file handle
current_path   = None  # for display
current_fsize  = 0
current_recv   = 0

filenum     = 0
total_recv  = 0
t_start     = None
sender_addr = None

MAX_REORDER = 4096     # discard reorder buffer entries older than this many seqs
                       # prevents unbounded memory growth on deep packet loss

def safe_path(rel):
    """
    Sanitise relative path so malicious or weird senders cannot write
    outside output_dir.  Also handles Windows-style backslashes.
    """
    rel = rel.replace('\\\\', '/')
    parts = [p for p in rel.split('/') if p and p != '..']
    return os.path.join(output_dir, *parts) if parts else output_dir

def close_current():
    global current_file, current_path, filenum
    if current_file:
        current_file.close()
        current_file = None
        filenum += 1
        spd = current_recv / max(0.001, time.monotonic() - tf_file)
        print(f"\\r        ✅  {human(current_recv)}  @  {human(spd)}/s            ")

tf_file = time.monotonic()   # will be reset per file

def apply(typ, seq, payload):
    """Apply one in-order packet to disk state."""
    global current_file, current_path, current_fsize
    global current_recv, total_recv, t_start, tf_file

    if t_start is None:
        t_start = time.monotonic()

    if typ == TYPE_META:
        try:
            meta = json.loads(payload.decode('utf-8', errors='replace'))
        except json.JSONDecodeError:
            return

        rel    = meta.get('path', f'unknown_{seq}')
        is_dir = meta.get('is_dir', False)
        dest   = safe_path(rel)

        if is_dir:
            close_current()
            os.makedirs(dest, exist_ok=True)
            print(f"  📁  {rel}/")
        else:
            close_current()
            parent = os.path.dirname(dest)
            if parent:
                os.makedirs(parent, exist_ok=True)
            try:
                current_file  = open(dest, 'wb')
                current_path  = rel
                current_fsize = meta.get('size', 0)
                current_recv  = 0
                tf_file       = time.monotonic()
                print(f"  📄  {rel}  ({human(current_fsize)})", flush=True)
            except OSError as e:
                print(f"  ⚠  Cannot open {dest}: {e}")
                current_file = None

    elif typ == TYPE_DATA:
        if current_file:
            try:
                current_file.write(payload)
                current_recv += len(payload)
                total_recv   += len(payload)

                if current_fsize > 0 and current_recv % (4*1024*1024) < len(payload):
                    spd = current_recv / max(0.001, time.monotonic() - tf_file)
                    pct = int(current_recv / current_fsize * 100)
                    print(f"\\r        {pct:3d}%  {human(current_recv)}/{human(current_fsize)}"
                          f"  @ {human(spd)}/s   ", end='', flush=True)
            except OSError as e:
                print(f"\\n  ⚠  Write error: {e}")

    elif typ == TYPE_FIN:
        close_current()
        return True   # signal done

    return False

# ── Main receive loop ─────────────────────────────────────────────────────────
done = False

while not done:
    try:
        packet, addr = sock.recvfrom(70_000)
    except socket.timeout:
        print("\\n⚠  Timeout — no data received. Exiting.")
        break

    if sender_addr is None:
        sender_addr = addr
        sock.settimeout(60)   # tighter once transfer is running
        print(f"  Connection from {addr[0]}:{addr[1]}\\n")

    if len(packet) < HDR_SIZE:
        continue

    try:
        typ, seq, dlen = struct.unpack(HDR_FMT, packet[:HDR_SIZE])
    except struct.error:
        continue

    payload = packet[HDR_SIZE: HDR_SIZE + dlen]

    if seq == expected_seq:
        # ── In-order ─────────────────────────────────────────────────────────
        done = apply(typ, seq, payload) or False
        send_ack(sock, addr, seq)
        expected_seq += 1

        # Drain any buffered out-of-order packets that are now in order
        while expected_seq in reorder_buf:
            t2, p2 = reorder_buf.pop(expected_seq)
            done = apply(t2, expected_seq, p2) or False
            send_ack(sock, addr, expected_seq)
            expected_seq += 1
            if done:
                break

        # Trim stale reorder buffer entries (memory safety)
        stale = [s for s in reorder_buf if s < expected_seq - MAX_REORDER]
        for s in stale:
            del reorder_buf[s]

    elif seq > expected_seq:
        # ── Out of order — buffer it ──────────────────────────────────────────
        if seq not in reorder_buf and len(reorder_buf) < MAX_REORDER:
            reorder_buf[seq] = (typ, payload)
        # Cumulative ACK: tell sender what we last delivered
        send_ack(sock, addr, expected_seq - 1)

    else:
        # ── Duplicate (already processed) ────────────────────────────────────
        send_ack(sock, addr, expected_seq - 1)

# ── Final FIN ACK (send a few times to make sure it gets through) ────────────
if sender_addr:
    for _ in range(5):
        send_ack(sock, addr, expected_seq - 1)
        time.sleep(0.05)

elapsed = max(0.001, time.monotonic() - t_start) if t_start else 0.001
print()
print("=" * 65)
print("  ✅  Transfer complete!")
print(f"     Files   : {filenum}")
print(f"     Data    : {human(total_recv)}")
print(f"     Time    : {elapsed:.1f} s")
print(f"     Speed   : {human(total_recv / elapsed)}/s")
print(f"     Saved to: '{output_dir}'")
print("=" * 65)
sock.close()