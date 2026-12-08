package io.injectguard.core;

/** Where a piece of content came from, and how much we trust it. */
public enum TrustLevel {
    SYSTEM,
    USER,
    TOOL_TRUSTED,
    TOOL_UNTRUSTED
}
