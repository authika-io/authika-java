package io.authika.spring;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** One realm and, optionally, one of its service credentials. */
@ConfigurationProperties("authika")
record AuthikaProperties(String realm, String adminCredential) {
    static String issuer(String realm) {
        return "http://127.0.0.1:8081/" + realm;
    }

    /** Leave out the credential. */
    @Override
    public String toString() {
        return "AuthikaProperties[realm=" + realm + "]";
    }
}
