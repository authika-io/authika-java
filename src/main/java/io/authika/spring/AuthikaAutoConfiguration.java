package io.authika.spring;

import io.authika.Admin;
import io.authika.KeyCache;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

/** Active when authika.realm is set. Beans defined by the application take precedence. */
@AutoConfiguration
@ConditionalOnProperty("authika.realm")
@EnableConfigurationProperties(AuthikaProperties.class)
public class AuthikaAutoConfiguration {
    @Bean
    @ConditionalOnMissingBean
    KeyCache authikaKeyCache(AuthikaProperties properties) {
        return new KeyCache(AuthikaProperties.issuer(properties.realm()));
    }

    @Bean
    @ConditionalOnMissingBean
    LoginFactory authikaLoginFactory(AuthikaProperties properties, KeyCache keys) {
        return new LoginFactory(properties.realm(), keys);
    }

    /** Fails startup for a malformed credential or one of another realm. */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty("authika.admin-credential")
    Admin authikaAdmin(AuthikaProperties properties) throws Admin.Failure {
        return new Admin(properties.realm(), properties.adminCredential());
    }
}
