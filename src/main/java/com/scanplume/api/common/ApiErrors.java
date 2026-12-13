package com.scanplume.api.common;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class ApiErrors {
    public record ErrorBody(String code, String message, String field) {}

    @ExceptionHandler
    ResponseEntity<ErrorBody> api(ApiException e) {
        return ResponseEntity.status(e.status).body(new ErrorBody(e.code, e.getMessage(), null));
    }

    @ExceptionHandler
    ResponseEntity<ErrorBody> invalid(MethodArgumentNotValidException e) {
        var f = e.getBindingResult().getFieldError();
        return ResponseEntity.badRequest().body(new ErrorBody("INVALID_INPUT",
                f == null ? "Check the form and try again." : f.getDefaultMessage(), f == null ? null : f.getField()));
    }

    /** Two sign-ups racing for the same username or email end up here. */
    @ExceptionHandler
    ResponseEntity<ErrorBody> conflict(DataIntegrityViolationException e) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(new ErrorBody("ALREADY_EXISTS", "That username or email is already in use.", null));
    }
}
