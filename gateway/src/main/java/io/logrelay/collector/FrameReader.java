package io.logrelay.collector;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;

/**
 * LG01 分帧：4 字节魔数 "LG01" + 1 字节版本 + 4 字节大端长度 + 负载。
 */
final class FrameReader {
    static final byte[] MAGIC = {'L', 'G', '0', '1'};
    static final int MAX_FRAME = 1 << 20;

    private final InputStream in;

    FrameReader(InputStream in) {
        this.in = in;
    }

    /** @return 负载字节；在帧边界处收到干净 EOF 时返回 null */
    byte[] next() throws IOException {
        byte[] head = new byte[9];
        int off = 0;
        while (off < head.length) {
            int n = in.read(head, off, head.length - off);
            if (n < 0) {
                if (off == 0) {
                    return null;
                }
                throw new EOFException("truncated frame header");
            }
            off += n;
        }
        if (head[0] != MAGIC[0] || head[1] != MAGIC[1]
                || head[2] != MAGIC[2] || head[3] != MAGIC[3]) {
            throw new IOException("bad frame magic");
        }
        if (head[4] != 1) {
            throw new IOException("unsupported frame version " + head[4]);
        }
        int len = ((head[5] & 0xff) << 24) | ((head[6] & 0xff) << 16)
                | ((head[7] & 0xff) << 8) | (head[8] & 0xff);
        if (len < 0 || len > MAX_FRAME) {
            throw new IOException("frame too large: " + len);
        }
        byte[] payload = new byte[len];
        off = 0;
        while (off < len) {
            int n = in.read(payload, off, len - off);
            if (n < 0) {
                throw new EOFException("truncated frame payload");
            }
            off += n;
        }
        return payload;
    }
}
