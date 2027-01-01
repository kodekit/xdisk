"""Splits an image over the disks of an array, the way Linux md lays them out."""
def stripe(data, level, layout, chunk, n):
    """Split `data` over n disks the way Linux md does; level 5/6 layouts by name."""
    dp = {0: n, 5: n - 1, 6: n - 2}[level]; rows = (len(data) + dp * chunk - 1) // (dp * chunk)
    data = data.ljust(rows * dp * chunk, b"\0"); disks = [bytearray(rows * chunk) for _ in range(n)]
    for r in range(rows):
        c = [data[(r * dp + i) * chunk:(r * dp + i + 1) * chunk] for i in range(dp)]
        if level == 0: where = list(range(n))
        else:
            p = n - 1 - r % n if layout[0] == "l" else r % n
            if level == 5:
                where = [(p + 1 + i) % n for i in range(dp)] if layout[1] == "s" else [d for d in range(n) if d != p]
                q = None
            else:
                q = (p + 1) % n
                where = [(p + 2 + i) % n for i in range(dp)] if layout[1] == "s" else [d for d in range(n) if d not in (p, q)]
            if any(map(any, c)):
                x = 0
                for b in c: x ^= int.from_bytes(b, "little")
                disks[p][r * chunk:(r + 1) * chunk] = x.to_bytes(chunk, "little")
                if q is not None: disks[q][r * chunk:(r + 1) * chunk] = qsum([c[where.index((q + 1 + i) % n)] for i in range(n) if (q + 1 + i) % n in where], chunk)
        for i, d in enumerate(where): disks[d][r * chunk:(r + 1) * chunk] = c[i]
    return disks

M7 = M8 = None
def qsum(c, chunk):
    """Q = sum of g^i * D_i, counted from the disk after Q, by Horner's rule on big integers, eight bits per lane."""
    global M7, M8
    ones = int.from_bytes(b"\x01" * chunk, "little"); q = 0
    for b in reversed(c):
        hi = q >> 7 & ones
        q = ((q & ones * 0x7f) << 1) ^ hi * 0x1d ^ int.from_bytes(b, "little")
    return q.to_bytes(chunk, "little")
