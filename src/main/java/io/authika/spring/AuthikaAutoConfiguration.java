package io.authika.spring;

import io.authika.Admin;
import io.authika.Client;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.AnyNestedCondition;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;

/**
 * Active when authika.issuer or authika.realm is set. Beans defined by the application take
 * precedence. Invalid settings stop startup.
 */
@AutoConfiguration
@Conditional(AuthikaAutoConfiguration.Configured.class)
@EnableConfigurationProperties(AuthikaProperties.class)
public class AuthikaAutoConfiguration {
    static final class Configured extends AnyNestedCondition {
        Configured() {
            super(ConfigurationPhase.PARSE_CONFIGURATION);
        }

        @ConditionalOnProperty("authika.issuer")
        static class Issuer {}

        @ConditionalOnProperty("authika.realm")
        static class Realm {}
    }

    @Bean
    @ConditionalOnMissingBean
    Client authikaClient(AuthikaProperties properties) {
        if (properties.realm() == null) {
            return new Client(properties.issuer(), properties.audience(), properties.timeout());
        }
        return Client.demo("http://127.0.0.1:8081/" + properties.realm(), properties.realm() + "-web",
            properties.timeout());
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty("authika.admin-credential")
    Admin authikaAdmin(AuthikaProperties properties) throws Admin.Failure {
        return new Admin(properties.realm(), properties.adminCredential(), properties.timeout(),
            properties.retryDelay());
    }
}
