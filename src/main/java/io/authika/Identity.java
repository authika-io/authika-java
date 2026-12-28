package io.authika;

/** A verified person. Use issuer and subject together as the account key. */
public record Identity(String issuer, String subject) {}
