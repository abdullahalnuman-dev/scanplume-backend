package com.scanplume.api.common;

import org.springframework.http.HttpStatus;

/** An expected failure. {@code code} is stable and clients switch on it; the message is for people. */
public class ApiException extends RuntimeException {
    public final HttpStatus status;
    public final String code;

    public ApiException(HttpStatus status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }
}
