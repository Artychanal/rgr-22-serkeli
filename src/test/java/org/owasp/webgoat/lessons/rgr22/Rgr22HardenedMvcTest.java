/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.rgr22;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.net.URI;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;

/** Verifies property injection, actual argument resolvers and the lesson database together. */
@TestPropertySource(properties = "rgr22.hardened=true")
class Rgr22HardenedMvcTest extends LessonTest {
  @Test void fiveFindingsAreDeniedInSpringContext() throws Exception {
    mockMvc = org.springframework.test.web.servlet.setup.MockMvcBuilders.webAppContextSetup(wac)
        .defaultRequest(get("/").session(new org.springframework.mock.web.MockHttpSession())).build();
    mockMvc.perform(post("/IDOR/login").param("username", "tom").param("password", "cat"))
        .andExpect(status().isOk());
    mockMvc.perform(get("/IDOR/profile/2342384")).andExpect(status().isOk());
    mockMvc.perform(get("/IDOR/profile/2342388")).andExpect(status().isForbidden());
    mockMvc.perform(put("/IDOR/profile/2342388").contentType(MediaType.APPLICATION_JSON)
        .content("{\"userId\":\"2342388\",\"color\":\"red\",\"role\":1}"))
        .andExpect(status().isForbidden());
    mockMvc.perform(get("/access-control/users").contentType(MediaType.APPLICATION_JSON))
        .andExpect(status().isForbidden());
    mockMvc.perform(post("/access-control/users").contentType(MediaType.APPLICATION_JSON)
        .content("{\"username\":\"rgr22-denied\",\"password\":\"synthetic\",\"admin\":false}"))
        .andExpect(status().isForbidden());
    mockMvc.perform(get(new URI("/PathTraversal/random-picture?id=%2E%2E%2F%2E%2E%2Fpath-traversal-secret")))
        .andExpect(status().isBadRequest());
    mockMvc.perform(get("/PathTraversal/random-picture?id=1")).andExpect(status().isOk());
  }
}
