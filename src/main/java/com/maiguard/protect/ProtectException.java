package com.maiguard.protect;

import java.io.IOException;

/** Safe to log. No request bodies, response bodies, key material or underlying errors are included. */
public final class ProtectException extends IOException {
    private final int status;

    ProtectException(String message) {
        this(message, 0);
    }

    ProtectException(String message, int status) {
        super(message);
        this.status = status;
    }

    /** HTTP error status, or zero when no HTTP error status was available. */
    public int status() { return status; }
}
