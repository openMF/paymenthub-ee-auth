package org.apache.fineract.api;

import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Optional;

import org.apache.fineract.organisation.role.RoleRepository;
import org.apache.fineract.organisation.user.AppUser;
import org.apache.fineract.organisation.user.AppUserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

class UsersApiTest {

    private static final String BCRYPT_HASH = "$2a$10$7EqJtq98hPqEX7fNZaFWoOHi6e9F9m1K2l9Q5h8z5p8b6N5V5K5W";

    private MockMvc mvc;
    private PasswordEncoder passwordEncoder;
    private AppUserRepository appUserRepository;

    @BeforeEach
    void setUp() {
        passwordEncoder = mock(PasswordEncoder.class);
        appUserRepository = mock(AppUserRepository.class);
        RoleRepository roleRepository = mock(RoleRepository.class);

        UsersApi controller = new UsersApi();
        ReflectionTestUtils.setField(controller, "passwordEncoder", passwordEncoder);
        ReflectionTestUtils.setField(controller, "appuserRepository", appUserRepository);
        ReflectionTestUtils.setField(controller, "roleRepository", roleRepository);

        mvc = MockMvcBuilders.standaloneSetup(controller).build();
    }

    @Test
    void retrieveAllOmitsPasswordHash() throws Exception {
        AppUser user = sampleUser(1L, "mifos");
        when(appUserRepository.findAll()).thenReturn(List.of(user));

        mvc.perform(get("/api/v1/users"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].username").value("mifos"))
                .andExpect(jsonPath("$[0].email").value("mifos@example.com"))
                .andExpect(jsonPath("$[0].firstname").value("App"))
                .andExpect(jsonPath("$[0].lastname").value("Administrator"))
                .andExpect(jsonPath("$[0].password").doesNotExist())
                .andExpect(content().string(not(containsString(BCRYPT_HASH))));
    }

    @Test
    void retrieveOneOmitsPasswordHash() throws Exception {
        AppUser user = sampleUser(1L, "mifos");
        when(appUserRepository.findById(1L)).thenReturn(Optional.of(user));

        mvc.perform(get("/api/v1/user/1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("mifos"))
                .andExpect(jsonPath("$.email").value("mifos@example.com"))
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(content().string(not(containsString(BCRYPT_HASH))));
    }

    @Test
    void createStillDeserializesPasswordAndEncodesIt() throws Exception {
        when(appUserRepository.findAppUserByName("alice")).thenReturn(null);
        when(passwordEncoder.encode("s3cr3t")).thenReturn("encoded-s3cr3t");

        String body = """
                {
                  "username": "alice",
                  "email": "alice@example.com",
                  "firstname": "Alice",
                  "lastname": "Smith",
                  "password": "s3cr3t"
                }
                """;

        mvc.perform(post("/api/v1/user")
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isOk());

        verify(passwordEncoder).encode("s3cr3t");
        ArgumentCaptor<AppUser> savedCaptor = ArgumentCaptor.forClass(AppUser.class);
        verify(appUserRepository).saveAndFlush(savedCaptor.capture());
        assertEquals("encoded-s3cr3t", savedCaptor.getValue().getPassword());
    }

    @Test
    void updateStillDeserializesPasswordAndEncodesIt() throws Exception {
        AppUser existing = sampleUser(7L, "alice");
        existing.setRoles(List.of());
        when(appUserRepository.findById(7L)).thenReturn(Optional.of(existing));
        when(passwordEncoder.encode("n3w-pass")).thenReturn("encoded-n3w-pass");

        String body = """
                {
                  "username": "alice",
                  "email": "alice@example.com",
                  "firstname": "Alice",
                  "lastname": "Smith",
                  "password": "n3w-pass"
                }
                """;

        mvc.perform(put("/api/v1/user/7")
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isOk());

        verify(passwordEncoder).encode("n3w-pass");
        ArgumentCaptor<AppUser> savedCaptor = ArgumentCaptor.forClass(AppUser.class);
        verify(appUserRepository).saveAndFlush(savedCaptor.capture());
        assertEquals(7L, savedCaptor.getValue().getId());
        assertEquals("encoded-n3w-pass", savedCaptor.getValue().getPassword());
    }

    private static AppUser sampleUser(Long id, String username) {
        AppUser user = new AppUser();
        user.setId(id);
        user.setUsername(username);
        user.setEmail(username + "@example.com");
        user.setFirstname("App");
        user.setLastname("Administrator");
        user.setPassword(BCRYPT_HASH);
        user.setAccountNonExpired(true);
        user.setAccountNonLocked(true);
        user.setCredentialsNonExpired(true);
        user.setEnabled(true);
        return user;
    }
}
