package io.injectguard.core;

/** What a tool can do to the outside world. */
public enum RiskLevel {
    /** Reads data only. */
    READ,
    /** Mutates business state, e.g. refund an order. */
    WRITE,
    /** Sends data outside the trust boundary, e.g. email or webhook. */
    EXTERNAL
}
