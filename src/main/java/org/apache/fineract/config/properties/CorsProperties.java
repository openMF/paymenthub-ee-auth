package org.apache.fineract.config.properties;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Explicit CORS origin allow-list: {@code cors.allowed-origins}.
 *
 * <p>
 * Defaults to an empty list in {@code application.properties}, which rejects cross-origin browser requests until
 * explicit origins are configured for the deployment. Wildcards are rejected at startup because credentials are
 * enabled on the CORS filter.
 * </p>
 *
 * @param allowedOrigins
 *            explicit origins permitted to make credentialed cross-origin requests
 */
@Validated
@ConfigurationProperties(prefix = "cors")
public record CorsProperties(@NotNull List<String> allowedOrigins) {

    public CorsProperties {
        if (allowedOrigins != null) {
            allowedOrigins = allowedOrigins.stream()
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .toList();
        }
    }

    @AssertTrue(message = "cors.allowed-origins must contain explicit origins without wildcards")
    public boolean isNoWildcardOrigin() {
        return allowedOrigins == null || allowedOrigins.stream().noneMatch(origin -> origin.contains("*"));
    }
}
