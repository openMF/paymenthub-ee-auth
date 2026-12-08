package org.apache.fineract.core.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.apache.fineract.config.CacheConfig;
import org.apache.fineract.organisation.tenant.TenantServerConnection;
import org.apache.fineract.organisation.user.AppUser;
import org.apache.fineract.organisation.user.AppUserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;

class TenantAwareUserDetailsServiceCacheTest {

    @AfterEach
    void tearDown() {
        ThreadLocalContextUtil.clear();
    }

    private ApplicationContextRunner contextRunner(AppUserRepository repository) {
        return new ApplicationContextRunner()
                .withPropertyValues("caching.enabled=true")
                .withBean(AppUserRepository.class, () -> repository)
                .withUserConfiguration(CacheConfig.class, TenantAwareUserDetailsService.class);
    }

    @Test
    void cachesPerTenantSchemaSoSameUsernameDoesNotLeakAcrossTenants() {
        AppUserRepository repository = mock(AppUserRepository.class);
        AppUser tn01User = user("mifos", "hash-tn01");
        AppUser tn02User = user("mifos", "hash-tn02");

        when(repository.findAppUserByName("mifos"))
                .thenReturn(tn01User)
                .thenReturn(tn02User);

        contextRunner(repository).run(context -> {
            assertThat(context).hasNotFailed();
            UserDetailsService service = context.getBean(UserDetailsService.class);

            setTenant("tn01");
            UserDetails firstTn01 = service.loadUserByUsername("mifos");
            UserDetails secondTn01 = service.loadUserByUsername("mifos");

            setTenant("tn02");
            UserDetails firstTn02 = service.loadUserByUsername("mifos");
            UserDetails secondTn02 = service.loadUserByUsername("mifos");

            setTenant("tn01");
            UserDetails thirdTn01 = service.loadUserByUsername("mifos");

            assertThat(firstTn01.getPassword()).isEqualTo("hash-tn01");
            assertThat(secondTn01.getPassword()).isEqualTo("hash-tn01");
            assertThat(thirdTn01.getPassword()).isEqualTo("hash-tn01");
            assertThat(firstTn02.getPassword()).isEqualTo("hash-tn02");
            assertThat(secondTn02.getPassword()).isEqualTo("hash-tn02");
            verify(repository, times(2)).findAppUserByName("mifos");
        });
    }

    @Test
    void compositeKeyDoesNotCollideOnDelimiterBoundaries() {
        AppUserRepository repository = mock(AppUserRepository.class);
        AppUser first = user("c", "hash-ab-c");
        AppUser second = user("b:c", "hash-a-bc");

        when(repository.findAppUserByName("c")).thenReturn(first);
        when(repository.findAppUserByName("b:c")).thenReturn(second);

        contextRunner(repository).run(context -> {
            assertThat(context).hasNotFailed();
            UserDetailsService service = context.getBean(UserDetailsService.class);

            setTenant("a:b");
            assertThat(service.loadUserByUsername("c").getPassword()).isEqualTo("hash-ab-c");

            setTenant("a");
            assertThat(service.loadUserByUsername("b:c").getPassword()).isEqualTo("hash-a-bc");

            verify(repository, times(1)).findAppUserByName("c");
            verify(repository, times(1)).findAppUserByName("b:c");
        });
    }

    @Test
    void skipsCacheWhenNoTenantIsInContext() {
        AppUserRepository repository = mock(AppUserRepository.class);
        when(repository.findAppUserByName("mifos"))
                .thenReturn(user("mifos", "first"))
                .thenReturn(user("mifos", "second"));

        contextRunner(repository).run(context -> {
            assertThat(context).hasNotFailed();
            UserDetailsService service = context.getBean(UserDetailsService.class);

            ThreadLocalContextUtil.clear();
            assertThat(service.loadUserByUsername("mifos").getPassword()).isEqualTo("first");
            assertThat(service.loadUserByUsername("mifos").getPassword()).isEqualTo("second");

            verify(repository, times(2)).findAppUserByName("mifos");
        });
    }

    private static void setTenant(String schemaName) {
        TenantServerConnection tenant = new TenantServerConnection();
        tenant.setSchemaName(schemaName);
        ThreadLocalContextUtil.setTenant(tenant);
    }

    private static AppUser user(String username, String password) {
        AppUser user = new AppUser();
        user.setUsername(username);
        user.setPassword(password);
        return user;
    }
}
