package io.injectguard.core;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Tracks whether any untrusted content entered the run.
 *
 * <p>The rule is intentionally conservative: the first untrusted tool output taints the whole run,
 * even if the detector found nothing. Detection is best-effort; trust provenance is not.</p>
 */
public class TaintState {

    private final List<TaintSource> sources = new CopyOnWriteArrayList<>();

    public void mark(ToolResult result, ScanResult scan) {
        if (result == null || !result.untrusted()) {
            return;
        }
        sources.add(new TaintSource(result.toolName(), result.source(),
                scan == null ? 0 : scan.score(),
                scan == null ? List.of() : scan.rules(),
                scan != null && scan.injectionSuspected()));
    }

    public boolean tainted() {
        return !sources.isEmpty();
    }

    public List<TaintSource> sources() {
        return List.copyOf(sources);
    }

    public boolean injectionDetected() {
        return sources.stream().anyMatch(TaintSource::injectionDetected);
    }

    public int highestScanScore() {
        return sources.stream().mapToInt(TaintSource::scanScore).max().orElse(0);
    }
}
