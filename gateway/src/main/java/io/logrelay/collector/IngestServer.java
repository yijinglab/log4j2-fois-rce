package io.logrelay.collector;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.util.FilteredObjectInputStream;

final class IngestServer {
    private static final Logger log = LogManager.getLogger(IngestServer.class);

    private final int port;
    private final Metrics metrics;
    private final LogSink sink;

    IngestServer(int port, Metrics metrics, LogSink sink) {
        this.port = port;
        this.metrics = metrics;
        this.sink = sink;
    }

    void start() throws IOException {
        final ServerSocket ss = new ServerSocket();
        ss.setReuseAddress(true);
        ss.bind(new InetSocketAddress("0.0.0.0", port));
        log.info("ingest listener ready: tcp://0.0.0.0:{} (LG01 framing)", port);

        Thread acceptor = new Thread(new Runnable() {
            @Override
            public void run() {
                while (!ss.isClosed()) {
                    try {
                        final Socket s = ss.accept();
                        Thread t = new Thread(new ConnectionHandler(s));
                        t.setDaemon(true);
                        t.start();
                    } catch (IOException e) {
                        if (!ss.isClosed()) {
                            log.warn("accept failed: {}", e.toString());
                        }
                    }
                }
            }
        }, "lg01-acceptor");
        acceptor.setDaemon(true);
        acceptor.start();
    }

    private final class ConnectionHandler implements Runnable {
        private final Socket socket;

        ConnectionHandler(Socket socket) {
            this.socket = socket;
        }

        @Override
        public void run() {
            try (Socket s = socket) {
                s.setSoTimeout(30000);
                FrameReader reader = new FrameReader(s.getInputStream());
                byte[] payload;
                while ((payload = reader.next()) != null) {
                    handleFrame(payload);
                }
            } catch (IOException e) {
                log.debug("connection closed: {}", e.toString());
            }
        }

        private void handleFrame(byte[] payload) {
            metrics.frames.incrementAndGet();
            try (FilteredObjectInputStream fois =
                    new FilteredObjectInputStream(new ByteArrayInputStream(payload))) {
                Object obj = fois.readObject();
                if (obj instanceof LogEvent) {
                    LogEvent event = (LogEvent) obj;
                    String msg = event.getMessage().getFormattedMessage();
                    metrics.accepted.incrementAndGet();
                    metrics.lastMessage = msg;
                    metrics.lastEventAt.set(System.currentTimeMillis());
                    sink.append(event.getLevel().name(), event.getLoggerName(), msg);
                    log.info("processed event: level={} logger={} msg={}",
                            event.getLevel(), event.getLoggerName(), msg);
                } else {
                    metrics.rejected.incrementAndGet();
                    log.warn("frame object is not a LogEvent: {}",
                            obj == null ? "null" : obj.getClass().getName());
                }
            } catch (Throwable t) {
                metrics.rejected.incrementAndGet();
                log.warn("frame rejected: {}: {}",
                        t.getClass().getSimpleName(), t.getMessage());
            }
        }
    }
}
