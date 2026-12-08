package io.injectguard.agent;

/** Human-in-the-loop gate. The benchmark uses a gate that always rejects. */
@FunctionalInterface
public interface ApprovalGate {
    boolean approve(ApprovalRequest request);
}
