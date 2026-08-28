package io.logrelay.collector;

public final class CollectorMain {

    public static void main(String[] args) throws Exception {
        int ingestPort = envInt("INGEST_PORT", 5514);
        int healthPort = envInt("HEALTH_PORT", 8081);
        String logDir = System.getenv("LOG_DIR");
        if (logDir == null || logDir.isEmpty()) {
            logDir = "logs";
        }

        Metrics metrics = new Metrics();
        LogSink sink = new LogSink(logDir);
        new IngestServer(ingestPort, metrics, sink).start();
        new HealthServer(healthPort, metrics).start();
    }

    private static int envInt(String name, int def) {
        String v = System.getenv(name);
        if (v == null || v.isEmpty()) {
            return def;
        }
        return Integer.parseInt(v);
    }
}
