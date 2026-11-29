/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.WebGoat;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Negative security tests for {@code POST /service/admin/users/{username}/reset-password}.
 *
 * <p>Runs against the real Spring Security filter chain and the real (in-memory) database, so
 * each test fails when the corresponding control is removed:
 *
 * <ul>
 *   <li>Authentication – {@code anyRequest().authenticated()} / admin matcher in {@code
 *       WebSecurityConfig}
 *   <li>Authorization – {@code hasAuthority("WEBGOAT_ADMIN")} matcher + {@code @PreAuthorize}
 *   <li>Input validation – {@code @Pattern} on the {@code username} path variable
 *   <li>Error handling – try/catch in {@link AdminController#resetPassword} mapping failures to a
 *       bare 404 without leaking exception details
 * </ul>
 */
@SpringBootTest(classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminResetPasswordNegativeTest {

  private static final String TARGET_USER = "webgoat-user";
  private static final String RESET_URL = "/service/admin/users/{username}/reset-password";

  @Autowired private WebApplicationContext wac;
  @Autowired private UserRepository userRepository;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  private MockMvc mockMvc;

  @BeforeEach
  void setUp() {
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
  }

  private String currentPassword() {
    return userRepository.findByUsername(TARGET_USER).getPassword();
  }

  /** Authentication: an anonymous caller must get 401 and the password must stay unchanged. */
  @Test
  void anonymousRequest_isRejectedWith401() throws Exception {
    String before = currentPassword();

    mockMvc
        .perform(post(RESET_URL, TARGET_USER).header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());

    assertThat(currentPassword()).isEqualTo(before);
  }

  /** Authorization: an authenticated non-admin user must get 403 and cannot reset passwords. */
  @Test
  @WithMockUser(username = "attacker", authorities = WebGoatUser.ROLE_USER)
  void regularUser_isForbidden() throws Exception {
    String before = currentPassword();

    mockMvc.perform(post(RESET_URL, TARGET_USER)).andExpect(status().isForbidden());

    assertThat(currentPassword()).isEqualTo(before);
  }

  /** Input validation: a malformed username must be rejected with 400 before any lookup. */
  @Test
  @WithMockUser(username = "webgoat-admin", authorities = WebGoatUser.ROLE_ADMIN)
  void maliciousUsername_isRejectedWith400() throws Exception {
    mockMvc
        .perform(post(RESET_URL, "admin' OR '1'='1"))
        .andExpect(status().isBadRequest());

    mockMvc.perform(post(RESET_URL, "a".repeat(101))).andExpect(status().isBadRequest());
  }

  /**
   * Error handling: when the service fails (unknown user) the endpoint must answer a clean 404
   * without leaking the exception type, message or stack trace.
   */
  @Test
  @WithMockUser(username = "webgoat-admin", authorities = WebGoatUser.ROLE_ADMIN)
  void unknownUser_returns404WithoutLeakingDetails() throws Exception {
    mockMvc
        .perform(post(RESET_URL, "ghost-user"))
        .andExpect(status().isNotFound())
        .andExpect(content().string(not(containsString("UsernameNotFoundException"))))
        .andExpect(content().string(not(containsString("User not found"))))
        .andExpect(content().string(not(containsString("at org.owasp"))));
  }
}
