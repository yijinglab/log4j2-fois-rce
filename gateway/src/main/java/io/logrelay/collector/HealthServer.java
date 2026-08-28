package io.logrelay.collector;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

final class HealthServer {
    private final int port;
    private final Metrics metrics;

    HealthServer(int port, Metrics metrics) {
        this.port = port;
        this.metrics = metrics;
    }

    void start() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/health", new HttpHandler() {
            @Override
            public void handle(HttpExchange ex) throws IOException {
                String json = "{\"status\":\"ok\",\"uptime_ms\":" + metrics.uptimeMillis()
                        + ",\"frames\":" + metrics.frames.get()
                        + ",\"accepted\":" + metrics.accepted.get()
                        + ",\"rejected\":" + metrics.rejected.get()
                        + ",\"last_message\":\"" + esc(metrics.lastMessage) + "\"}";
                byte[] body = json.getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
                ex.sendResponseHeaders(200, body.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(body);
                }
            }
        });
        server.start();
        System.out.println("[logrelay] health http://0.0.0.0:" + port + "/health");
    }

    private static String esc(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }
}
