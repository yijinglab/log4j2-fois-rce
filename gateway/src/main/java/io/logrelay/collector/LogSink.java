package io.logrelay.collector;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.Date;

final class LogSink {
    private final File eventsFile;
    private final Object lock = new Object();

    LogSink(String dir) throws IOException {
        File d = new File(dir);
        if (!d.exists() && !d.mkdirs()) {
            throw new IOException("cannot create log dir: " + dir);
        }
        eventsFile = new File(d, "events.log");
    }

    void append(String level, String logger, String message) {
        synchronized (lock) {
            try (BufferedWriter w = new BufferedWriter(new FileWriter(eventsFile, true))) {
                String ts = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS").format(new Date());
                w.write(ts + " [" + level + "] " + logger + ": " + message);
                w.newLine();
            } catch (IOException ignored) {
                // 写日志失败不影响采集主流程
            }
        }
    }
}
