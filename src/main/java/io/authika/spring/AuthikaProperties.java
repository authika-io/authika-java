package io.authika.spring;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** A configured issuer with its audience, or a realm of the local demo. */
@ConfigurationProperties("authika")
record AuthikaProperties(String issuer, String audience, String realm, String adminCredential,
        @DefaultValue("3s") Duration timeout, @DefaultValue("100ms") Duration retryDelay) {
    AuthikaProperties {
        if (realm == null ? issuer == null || audience == null : issuer != null || audience != null) {
            throw new IllegalArgumentException(
                "Set either authika.issuer with authika.audience, or authika.realm for the demo");
        }
        if (realm == null && adminCredential != null) {
            throw new IllegalArgumentException("authika.admin-credential works only with authika.realm");
        }
    }

    /** Leave out the credential. */
    @Override
    public String toString() {
        return "AuthikaProperties[issuer=" + issuer + ", audience=" + audience + ", realm=" + realm + "]";
    }
}
